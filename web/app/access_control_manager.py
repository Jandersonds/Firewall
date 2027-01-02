"""Zero-config LAN/VLAN Access Control: MAC Whitelist, Captive Portal web login, and transparent DNS Filter."""

from __future__ import annotations

import html
import ipaddress
import json
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import AccessControlSettingsUpdate, AllowedMacCreate
from .network_manager import NetworkManager
from .proxy_manager import DEFAULT_CATEGORIES, ProxyManager
from .vlan_manager import VlanManager
from .zones_manager import ZonesManager

DNS_FILTER_CONF_DROPIN = Path("/etc/dnsmasq.d/98-fw-dns-filter.conf")
DNSMASQ_MAIN_CONF = Path("/etc/dnsmasq.conf")

CHAIN_ACCESS_FWD = "FW_ACCESS_FWD"
CHAIN_PORTAL_NAT = "FW_PORTAL_NAT"
CHAIN_DNS_NAT = "FW_DNS_NAT"


class AccessControlError(RuntimeError):
    """Raised when Access Control / Captive Portal / DNS Filter configuration fails."""


class AccessControlManager:
    def __init__(
        self,
        settings: Settings,
        network: NetworkManager,
        firewall: IptablesManager,
        zones: ZonesManager,
        vlans: VlanManager,
        dhcp: Any,
        proxy: ProxyManager,
        dns_filter_conf: Path = DNS_FILTER_CONF_DROPIN,
    ):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.zones = zones
        self.vlans = vlans
        self.dhcp = dhcp
        self.proxy = proxy
        self.dns_filter_conf = dns_filter_conf
        self.config_file = settings.data_dir / "access_control.json"
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._expiry_thread: Optional[threading.Thread] = None

    def _run(self, args: list[str], timeout: int = 8) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))

    # --- Persistence (/etc/fw/access_control.json) ---

    def _default_config(self) -> dict[str, Any]:
        return {
            "enabled": False,
            "mode": "mac_and_portal",
            "session_timeout_minutes": 480,
            "portal_title": "FW — Acesso à Internet",
            "portal_message": "Informe seu usuário e senha para liberar o acesso à rede.",
            "protected_interfaces": [],
            "allowed_macs": [],
            "sessions": [],
            "dns_filter_enabled": False,
            "force_dns_redirect": True,
            "dns_upstream_servers": ["1.1.1.1", "8.8.8.8"],
            "dns_blocked_categories": ["adulto", "apostas"],
            "dns_blocked_domains": [],
            "dns_allowed_domains": [],
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            defaults = self._default_config()
            if self.config_file.exists():
                try:
                    data = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        for k, v in defaults.items():
                            data.setdefault(k, v)
                        return data
                except (OSError, json.JSONDecodeError):
                    pass
            return defaults

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    # --- Background Session Expiry Watcher ---

    def start_expiry_monitor(self, interval: int = 30) -> None:
        if self._expiry_thread and self._expiry_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self._stop_event.wait(max(10, interval))
                if self._stop_event.is_set():
                    break
                try:
                    self.prune_expired_sessions()
                except Exception:
                    pass

        self._expiry_thread = threading.Thread(target=_loop, name="fw-portal-expiry", daemon=True)
        self._expiry_thread.start()

    def stop_expiry_monitor(self) -> None:
        self._stop_event.set()

    def prune_expired_sessions(self) -> int:
        with self._lock:
            cfg = self.load_config()
            sessions = cfg.get("sessions") or []
            if not sessions:
                return 0
            now = datetime.now(timezone.utc)
            kept: list[dict[str, Any]] = []
            removed = 0
            for s in sessions:
                exp = s.get("expires_at")
                if exp:
                    try:
                        exp_dt = datetime.fromisoformat(exp)
                        if exp_dt <= now:
                            removed += 1
                            continue
                    except ValueError:
                        pass
                kept.append(s)
            if removed > 0:
                cfg["sessions"] = kept
                self.save_config(cfg)
                if cfg.get("enabled"):
                    try:
                        self.sync_firewall(cfg)
                    except IptablesError:
                        pass
        if removed > 0:
            self._notify_proxy_identities()
        return removed

    def _notify_proxy_identities(self) -> None:
        """Hot-reload Transparent HTTP/HTTPS SNI ACLs & NAT rules if Transparent Proxy is enabled."""
        if self.proxy is None:
            return
        sync_fn = getattr(self.proxy, "sync_transparent_identities", None)
        if callable(sync_fn):
            try:
                sync_fn()
            except Exception:
                pass

    def get_active_identities(self) -> list[dict[str, Any]]:
        """Resolve all active LAN/VLAN client IPs to their person/device and filtering group.

        Precedence:
        1. Active Captive Portal sessions (logged-in user -> user's group & personal exceptions)
        2. Authorized MACs (resolved via live ARP table, DHCP leases, and optional ip_hint -> MAC's group)
        """
        cfg = self.load_config()
        by_ip: dict[str, dict[str, Any]] = {}

        # 1. Active Captive Portal logins (highest priority — real user identity)
        for s in cfg.get("sessions") or []:
            ip = (s.get("ip") or "").strip()
            if not ip:
                continue
            by_ip[ip] = {
                "ip": ip,
                "mac": (s.get("mac") or "").lower(),
                "username": s.get("username") or "",
                "label": s.get("full_name") or s.get("username") or ip,
                "group": s.get("group") or "padrao",
                "source": "portal",
            }

        # 2. Authorized MACs -> resolve current IP(s) via ARP, DHCP leases, and ip_hint
        ips_by_mac: dict[str, list[str]] = {}
        try:
            for n in self.dhcp.read_arp_neighbors():
                mac = (n.get("mac") or "").lower()
                ip = (n.get("ip") or "").strip()
                if mac and ip:
                    ips_by_mac.setdefault(mac, [])
                    if ip not in ips_by_mac[mac]:
                        ips_by_mac[mac].append(ip)
            for l in self.dhcp.read_leases():
                mac = (l.get("mac") or "").lower()
                ip = (l.get("ip") or "").strip()
                if mac and ip:
                    ips_by_mac.setdefault(mac, [])
                    if ip not in ips_by_mac[mac]:
                        ips_by_mac[mac].append(ip)
        except Exception:
            pass

        for m in cfg.get("allowed_macs") or []:
            if not m.get("enabled", True):
                continue
            mac = (m.get("mac") or "").lower()
            group = m.get("group") or "padrao"
            label = m.get("label") or mac
            candidate_ips = list(ips_by_mac.get(mac, []))
            hint = (m.get("ip_hint") or "").strip()
            if hint and hint not in candidate_ips:
                candidate_ips.append(hint)
            for ip in candidate_ips:
                if ip not in by_ip:
                    by_ip[ip] = {
                        "ip": ip,
                        "mac": mac,
                        "username": "",
                        "label": label,
                        "group": group,
                        "source": "mac",
                    }

        return list(by_ip.values())

    # --- Local Interfaces & Client Identity ---

    def _get_local_and_wan_ifaces(self, cfg: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
        local_ifaces: list[str] = []
        wan_ifaces: list[str] = []
        local_ips: list[str] = []

        try:
            for p in self.zones.get_zones_status().get("ports", []):
                iface = p.get("interface")
                if not iface:
                    continue
                if p.get("role") in ("WAN1", "WAN2"):
                    wan_ifaces.append(iface)
                elif p.get("role") in ("LAN", "LAN_BACKUP"):
                    local_ifaces.append(iface)
                    cidr = (p.get("live_ipv4") or [None])[0] or p.get("address")
                    if cidr:
                        try:
                            local_ips.append(str(ipaddress.IPv4Interface(cidr).ip))
                        except ValueError:
                            pass
            for v in self.vlans.list_status().get("vlans", []):
                ifname = v.get("ifname")
                if ifname:
                    local_ifaces.append(ifname)
                    cidr = (v.get("live_ipv4") or [None])[0] or v.get("address")
                    if cidr:
                        try:
                            local_ips.append(str(ipaddress.IPv4Interface(cidr).ip))
                        except ValueError:
                            pass
        except Exception:
            pass

        protected = cfg.get("protected_interfaces") or []
        if protected:
            local_ifaces = [i for i in protected if i not in wan_ifaces]

        return (
            list(dict.fromkeys(local_ifaces)),
            list(dict.fromkeys(wan_ifaces)),
            list(dict.fromkeys(local_ips)),
        )

    def get_firewall_local_ips(self) -> set[str]:
        ips: set[str] = {"127.0.0.1", "localhost", "::1"}
        try:
            for iface in self.network.get_interfaces():
                for cidr in iface.get("ipv4", []):
                    try:
                        ips.add(str(ipaddress.IPv4Interface(cidr).ip))
                    except ValueError:
                        pass
        except Exception:
            pass
        return ips

    def get_preferred_portal_ip(self, client_ip: str = "") -> str:
        """Pick the FW LAN/VLAN IP in the same subnet as client_ip (fallback to primary LAN IP)."""
        try:
            addr = ipaddress.IPv4Address(client_ip) if client_ip else None
        except ValueError:
            addr = None

        candidates: list[tuple[ipaddress.IPv4Network, str]] = []
        try:
            for iface in self.network.get_interfaces():
                for cidr in iface.get("ipv4", []):
                    try:
                        ii = ipaddress.IPv4Interface(cidr)
                        if not ii.ip.is_loopback:
                            candidates.append((ii.network, str(ii.ip)))
                    except ValueError:
                        pass
        except Exception:
            pass

        if addr:
            for net, ip_str in candidates:
                if addr in net:
                    return ip_str

        _, _, local_ips = self._get_local_and_wan_ifaces(self.load_config())
        if local_ips:
            return local_ips[0]
        return candidates[0][1] if candidates else "10.10.20.1"

    def lookup_client_mac(self, client_ip: str) -> str:
        if not client_ip:
            return ""
        try:
            for n in self.dhcp.read_arp_neighbors():
                if n.get("ip") == client_ip and n.get("mac"):
                    return str(n["mac"]).lower()
            for l in self.dhcp.read_leases():
                if l.get("ip") == client_ip and l.get("mac"):
                    return str(l["mac"]).lower()
        except Exception:
            pass
        return ""

    # --- IPTables Enforcement (MAC Whitelist + Captive Portal Redirect + Forced DNS) ---

    def _delete_tagged_rules(self, table: str, chains: tuple[str, ...], prefix: str) -> None:
        try:
            data = self.firewall.list_table(table)
        except IptablesError:
            return
        for ch in data["chains"]:
            if ch["name"] not in chains:
                continue
            nums = [
                r["num"]
                for r in ch["rules"]
                if (r.get("comment") or "").startswith(prefix)
            ]
            for num in sorted(nums, reverse=True):
                try:
                    self.firewall._exec_iptables(table, ["-D", ch["name"], str(num)])
                except IptablesError:
                    pass

    def _reset_custom_chain(self, table: str, chain: str) -> None:
        try:
            self.firewall._exec_iptables(table, ["-F", chain])
        except IptablesError:
            try:
                self.firewall._exec_iptables(table, ["-N", chain])
            except IptablesError:
                pass

    def _remove_custom_chain(self, table: str, chain: str) -> None:
        try:
            self.firewall._exec_iptables(table, ["-F", chain])
            self.firewall._exec_iptables(table, ["-X", chain])
        except IptablesError:
            pass

    def sync_firewall(self, cfg: dict[str, Any]) -> list[str]:
        executed: list[str] = []
        local_ifaces, wan_ifaces, local_ips = self._get_local_and_wan_ifaces(cfg)
        panel_port = str(self.settings.port)

        # Clean up previous jump/input rules tagged fw-ac-
        self._delete_tagged_rules("filter", ("INPUT", "FORWARD"), "fw-ac-")
        self._delete_tagged_rules("nat", ("PREROUTING",), "fw-ac-")

        # 1. MAC Whitelist + Captive Portal Enforcement
        if cfg.get("enabled") and local_ifaces:
            self._reset_custom_chain("filter", CHAIN_ACCESS_FWD)
            self._reset_custom_chain("nat", CHAIN_PORTAL_NAT)

            # Allow Portal HTTP port + DNS on INPUT from local interfaces so portal & DNS always respond
            for lif in local_ifaces:
                for proto, dport, label in (
                    ("tcp", panel_port, "portal"),
                    ("udp", "53", "dnsu"),
                    ("tcp", "53", "dnst"),
                ):
                    in_args = [
                        "-I",
                        "INPUT",
                        "1",
                        "-i",
                        lif,
                        "-p",
                        proto,
                        "--dport",
                        dport,
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-ac-in-{label}-{lif}",
                        "-j",
                        "ACCEPT",
                    ]
                    self.firewall._exec_iptables("filter", in_args)
                    executed.append(f"iptables -t filter {' '.join(in_args)}")

            # Skip portal redirect for traffic already destined to the FW's own local IPs
            for lip in local_ips:
                skip_fw = [
                    "-A",
                    CHAIN_PORTAL_NAT,
                    "-d",
                    lip,
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-self-{lip}",
                    "-j",
                    "RETURN",
                ]
                self.firewall._exec_iptables("nat", skip_fw)

            # Authorized MACs (VIP whitelist — bypass both FORWARD block and Portal redirect)
            arp_ip_by_mac: dict[str, str] = {}
            try:
                for n in self.dhcp.read_arp_neighbors():
                    if n.get("mac") and n.get("ip"):
                        arp_ip_by_mac[str(n["mac"]).lower()] = n["ip"]
                for l in self.dhcp.read_leases():
                    if l.get("mac") and l.get("ip"):
                        arp_ip_by_mac.setdefault(str(l["mac"]).lower(), l["ip"])
            except Exception:
                pass

            for m in cfg.get("allowed_macs") or []:
                if not m.get("enabled", True):
                    continue
                mac = m["mac"]
                fallback_ip = arp_ip_by_mac.get(mac) or m.get("ip_hint") or ""
                fwd_mac = [
                    "-A",
                    CHAIN_ACCESS_FWD,
                    "-m",
                    "mac",
                    "--mac-source",
                    mac,
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-mac-{mac}",
                    "-j",
                    "RETURN",
                ]
                try:
                    self.firewall._exec_iptables("filter", fwd_mac)
                    executed.append(f"iptables -t filter {' '.join(fwd_mac)}")
                except IptablesError:
                    if fallback_ip:
                        fb_fwd = ["-A", CHAIN_ACCESS_FWD, "-s", fallback_ip, "-m", "comment", "--comment", f"fw-ac-macip-{mac}", "-j", "RETURN"]
                        self.firewall._exec_iptables("filter", fb_fwd)
                        executed.append(f"iptables -t filter {' '.join(fb_fwd)}")
                    else:
                        raise

                nat_mac = [
                    "-A",
                    CHAIN_PORTAL_NAT,
                    "-m",
                    "mac",
                    "--mac-source",
                    mac,
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-natmac-{mac}",
                    "-j",
                    "RETURN",
                ]
                try:
                    self.firewall._exec_iptables("nat", nat_mac)
                except IptablesError:
                    if fallback_ip:
                        fb_nat = ["-A", CHAIN_PORTAL_NAT, "-s", fallback_ip, "-m", "comment", "--comment", f"fw-ac-natmacip-{mac}", "-j", "RETURN"]
                        self.firewall._exec_iptables("nat", fb_nat)

            # Active Captive Portal sessions (when mode == mac_and_portal)
            if cfg.get("mode", "mac_and_portal") == "mac_and_portal":
                for s in cfg.get("sessions") or []:
                    sip = s.get("ip")
                    smac = s.get("mac") or ""
                    if not sip:
                        continue
                    fwd_sess = ["-A", CHAIN_ACCESS_FWD, "-s", sip]
                    if smac:
                        fwd_sess.extend(["-m", "mac", "--mac-source", smac])
                    fwd_sess.extend(["-m", "comment", "--comment", f"fw-ac-sess-{sip}", "-j", "RETURN"])
                    try:
                        self.firewall._exec_iptables("filter", fwd_sess)
                        executed.append(f"iptables -t filter {' '.join(fwd_sess)}")
                    except IptablesError:
                        fb_sess = ["-A", CHAIN_ACCESS_FWD, "-s", sip, "-m", "comment", "--comment", f"fw-ac-sess-{sip}", "-j", "RETURN"]
                        self.firewall._exec_iptables("filter", fb_sess)
                        executed.append(f"iptables -t filter {' '.join(fb_sess)}")

                    nat_sess = ["-A", CHAIN_PORTAL_NAT, "-s", sip]
                    if smac:
                        nat_sess.extend(["-m", "mac", "--mac-source", smac])
                    nat_sess.extend(["-m", "comment", "--comment", f"fw-ac-natsess-{sip}", "-j", "RETURN"])
                    try:
                        self.firewall._exec_iptables("nat", nat_sess)
                    except IptablesError:
                        fb_nsess = ["-A", CHAIN_PORTAL_NAT, "-s", sip, "-m", "comment", "--comment", f"fw-ac-natsess-{sip}", "-j", "RETURN"]
                        self.firewall._exec_iptables("nat", fb_nsess)

            # Allow DNS outbound so unauthenticated clients can resolve domains and trigger Captive Portal
            for proto in ("udp", "tcp"):
                dns_pass = [
                    "-A",
                    CHAIN_ACCESS_FWD,
                    "-p",
                    proto,
                    "--dport",
                    "53",
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-dns-{proto}",
                    "-j",
                    "RETURN",
                ]
                self.firewall._exec_iptables("filter", dns_pass)

            # Default block for unauthorized LAN/VLAN clients in FW_ACCESS_FWD (instant REJECT)
            rej_tcp = [
                "-A",
                CHAIN_ACCESS_FWD,
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                "fw-ac-deny-tcp",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]
            rej_all = [
                "-A",
                CHAIN_ACCESS_FWD,
                "-m",
                "comment",
                "--comment",
                "fw-ac-deny-all",
                "-j",
                "REJECT",
                "--reject-with",
                "icmp-port-unreachable",
            ]
            self.firewall._exec_iptables("filter", rej_tcp)
            self.firewall._exec_iptables("filter", rej_all)

            # Redirect unauthorized HTTP port 80 to our Captive Portal web server
            redir_args = [
                "-A",
                CHAIN_PORTAL_NAT,
                "-p",
                "tcp",
                "--dport",
                "80",
                "-m",
                "comment",
                "--comment",
                "fw-ac-portal-redir",
                "-j",
                "REDIRECT",
                "--to-ports",
                panel_port,
            ]
            self.firewall._exec_iptables("nat", redir_args)
            executed.append(f"iptables -t nat {' '.join(redir_args)}")

            # Hook FW_ACCESS_FWD in filter/FORWARD for each LAN/VLAN -> WAN pair
            if wan_ifaces:
                for lif in local_ifaces:
                    for wif in wan_ifaces:
                        j_args = [
                            "-I",
                            "FORWARD",
                            "1",
                            "-i",
                            lif,
                            "-o",
                            wif,
                            "-m",
                            "comment",
                            "--comment",
                            f"fw-ac-jump-{lif}-{wif}",
                            "-j",
                            CHAIN_ACCESS_FWD,
                        ]
                        self.firewall._exec_iptables("filter", j_args)
                        executed.append(f"iptables -t filter {' '.join(j_args)}")
            else:
                for lif in local_ifaces:
                    j_args = [
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        lif,
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-ac-jump-{lif}",
                        "-j",
                        CHAIN_ACCESS_FWD,
                    ]
                    self.firewall._exec_iptables("filter", j_args)
                    executed.append(f"iptables -t filter {' '.join(j_args)}")

            # Hook FW_PORTAL_NAT in nat/PREROUTING for each local interface on TCP 80
            for lif in local_ifaces:
                nat_j = [
                    "-I",
                    "PREROUTING",
                    "1",
                    "-i",
                    lif,
                    "-p",
                    "tcp",
                    "--dport",
                    "80",
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-portal-{lif}",
                    "-j",
                    CHAIN_PORTAL_NAT,
                ]
                self.firewall._exec_iptables("nat", nat_j)
                executed.append(f"iptables -t nat {' '.join(nat_j)}")
        else:
            self._remove_custom_chain("filter", CHAIN_ACCESS_FWD)
            self._remove_custom_chain("nat", CHAIN_PORTAL_NAT)

        # 2. Forced DNS Redirect (port 53 -> local dnsmasq DNS filter) so clients cannot bypass with 8.8.8.8
        if cfg.get("dns_filter_enabled") and cfg.get("force_dns_redirect", True) and local_ifaces:
            self._reset_custom_chain("nat", CHAIN_DNS_NAT)
            for proto in ("udp", "tcp"):
                r_dns = [
                    "-A",
                    CHAIN_DNS_NAT,
                    "-p",
                    proto,
                    "--dport",
                    "53",
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-ac-dns-redir-{proto}",
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    "53",
                ]
                self.firewall._exec_iptables("nat", r_dns)
                executed.append(f"iptables -t nat {' '.join(r_dns)}")

            for lif in local_ifaces:
                # Ensure INPUT allows UDP/TCP 53 even if MAC/Portal itself is disabled
                for proto, lbl in (("udp", "dnsf-u"), ("tcp", "dnsf-t")):
                    in_dns = [
                        "-I",
                        "INPUT",
                        "1",
                        "-i",
                        lif,
                        "-p",
                        proto,
                        "--dport",
                        "53",
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-ac-{lbl}-{lif}",
                        "-j",
                        "ACCEPT",
                    ]
                    self.firewall._exec_iptables("filter", in_dns)
                for proto in ("udp", "tcp"):
                    j_dns = [
                        "-I",
                        "PREROUTING",
                        "1",
                        "-i",
                        lif,
                        "-p",
                        proto,
                        "--dport",
                        "53",
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-ac-dnsj-{proto}-{lif}",
                        "-j",
                        CHAIN_DNS_NAT,
                    ]
                    self.firewall._exec_iptables("nat", j_dns)
                    executed.append(f"iptables -t nat {' '.join(j_dns)}")
        else:
            self._remove_custom_chain("nat", CHAIN_DNS_NAT)

        return executed

    # --- Transparent DNS Sinkhole Filter (dnsmasq drop-in /etc/dnsmasq.d/98-fw-dns-filter.conf) ---

    def _collect_blocked_dns_domains(self, cfg: dict[str, Any]) -> list[str]:
        categories = (self.proxy.load_config().get("categories") or DEFAULT_CATEGORIES)
        allowed = {d.lstrip(".").lower() for d in (cfg.get("dns_allowed_domains") or [])}
        blocked: list[str] = []
        seen: set[str] = set()

        def add_dom(raw: str) -> None:
            dom = raw.strip().lstrip(".").lower()
            if not dom or dom in allowed or dom in seen:
                return
            seen.add(dom)
            blocked.append(dom)

        for cat_id in cfg.get("dns_blocked_categories") or []:
            cat = categories.get(cat_id)
            if cat:
                for d in cat.get("domains") or []:
                    add_dom(d)
        for d in cfg.get("dns_blocked_domains") or []:
            add_dom(d)
        return blocked

    def render_dns_filter_config(self, cfg: dict[str, Any]) -> tuple[str, int]:
        _, _, local_ips = self._get_local_and_wan_ifaces(cfg)
        upstreams = cfg.get("dns_upstream_servers") or ["1.1.1.1", "8.8.8.8"]
        blocked = self._collect_blocked_dns_domains(cfg)

        lines = [
            "# Gerado automaticamente pelo FW (Filtro DNS Transparente - sem proxy no Windows)",
            "# Nao edite manualmente se gerenciar o filtro DNS pelo painel web.",
            "",
            "domain-needed",
            "bogus-priv",
            "no-resolv",
            "bind-dynamic",
            "min-cache-ttl=300",
            "listen-address=127.0.0.1",
        ]
        for lip in local_ips:
            lines.append(f"listen-address={lip}")
        lines.append("")

        for srv in upstreams:
            lines.append(f"server={srv}")
        lines.append("")

        if blocked:
            lines.append(f"# Dominios bloqueados ({len(blocked)} entradas)")
            for dom in blocked:
                lines.append(f"address=/{dom}/0.0.0.0")
                lines.append(f"address=/{dom}/::")
            lines.append("")

        return "\n".join(lines), len(blocked)

    def _apply_dns_filter(self, cfg: dict[str, Any]) -> list[str]:
        notes: list[str] = []
        enabled = bool(cfg.get("dns_filter_enabled", False))

        if not enabled:
            if self.dns_filter_conf.exists():
                try:
                    self.dns_filter_conf.unlink()
                except OSError:
                    pass
            # Re-sync DHCP config (restores port=0 if DHCP DNS is off)
            try:
                self.dhcp.sync_wpad_from_proxy()
            except Exception:
                pass
            notes.append("Filtro DNS desativado.")
            return notes

        content, blocked_count = self.render_dns_filter_config(cfg)
        try:
            self.dns_filter_conf.parent.mkdir(parents=True, exist_ok=True)
            self.dns_filter_conf.write_text(content, encoding="utf-8")
            if DNSMASQ_MAIN_CONF.exists():
                main_txt = DNSMASQ_MAIN_CONF.read_text(encoding="utf-8", errors="ignore")
                if "conf-dir=/etc/dnsmasq.d" not in main_txt:
                    with DNSMASQ_MAIN_CONF.open("a", encoding="utf-8") as fh:
                        fh.write("\nconf-dir=/etc/dnsmasq.d/,*.conf\n")
        except OSError as exc:
            raise AccessControlError(f"Falha ao gravar filtro DNS em {self.dns_filter_conf}: {exc}") from exc

        # Re-sync DHCP drop-in first so port=0 is removed when DNS filter is active
        try:
            self.dhcp.sync_wpad_from_proxy()
        except Exception:
            pass

        # Validate dnsmasq syntax
        test_res = self._run(["dnsmasq", "--test", f"--conf-file={self.dns_filter_conf}"])
        if test_res.returncode != 0:
            raise AccessControlError(
                f"Erro na configuração do Filtro DNS (dnsmasq): {(test_res.stderr or test_res.stdout).strip()}"
            )
        notes.append(f"Filtro DNS validado ({blocked_count} domínios bloqueados em {self.dns_filter_conf}).")

        if Path("/run/systemd/system").is_dir():
            self._run(["systemctl", "enable", "dnsmasq"])
            rst = self._run(["systemctl", "restart", "dnsmasq"])
            if rst.returncode != 0:
                raise AccessControlError(
                    f"Falha ao iniciar dnsmasq para Filtro DNS: {(rst.stderr or rst.stdout).strip()}"
                )
            notes.append("Serviço dnsmasq reiniciado com Filtro DNS ativo.")
        return notes

    # --- Public Admin API ---

    def get_status(self) -> dict[str, Any]:
        self.prune_expired_sessions()
        cfg = self.load_config()
        proxy_cfg = self.proxy.load_config()
        categories = proxy_cfg.get("categories") or DEFAULT_CATEGORIES
        groups = proxy_cfg.get("groups") or []
        active_users = [u for u in (proxy_cfg.get("users") or []) if u.get("enabled", True)]
        local_ifaces, wan_ifaces, local_ips = self._get_local_and_wan_ifaces(cfg)
        blocked_dns = self._collect_blocked_dns_domains(cfg)
        macs = [
            {**m, "group": m.get("group") or "padrao"}
            for m in (cfg.get("allowed_macs") or [])
        ]

        return {
            "enabled": bool(cfg.get("enabled", False)),
            "mode": cfg.get("mode", "mac_and_portal"),
            "session_timeout_minutes": int(cfg.get("session_timeout_minutes", 480)),
            "portal_title": cfg.get("portal_title", "FW — Acesso à Internet"),
            "portal_message": cfg.get("portal_message", ""),
            "protected_interfaces": cfg.get("protected_interfaces") or [],
            "effective_local_interfaces": local_ifaces,
            "wan_interfaces": wan_ifaces,
            "portal_url": f"http://{local_ips[0] if local_ips else '10.10.20.1'}:{self.settings.port}/portal",
            "allowed_macs": macs,
            "sessions": cfg.get("sessions") or [],
            "dns_filter_enabled": bool(cfg.get("dns_filter_enabled", False)),
            "force_dns_redirect": bool(cfg.get("force_dns_redirect", True)),
            "dns_upstream_servers": cfg.get("dns_upstream_servers") or ["1.1.1.1", "8.8.8.8"],
            "dns_blocked_categories": cfg.get("dns_blocked_categories") or [],
            "dns_blocked_domains": cfg.get("dns_blocked_domains") or [],
            "dns_allowed_domains": cfg.get("dns_allowed_domains") or [],
            "dns_blocked_count": len(blocked_dns),
            "categories": categories,
            "groups": groups,
            "portal_users_count": len(active_users),
        }

    def update_settings(self, req: AccessControlSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg["enabled"] = req.enabled
            cfg["mode"] = req.mode
            cfg["session_timeout_minutes"] = req.session_timeout_minutes
            cfg["portal_title"] = req.portal_title
            cfg["portal_message"] = req.portal_message
            cfg["protected_interfaces"] = req.protected_interfaces
            cfg["dns_filter_enabled"] = req.dns_filter_enabled
            cfg["force_dns_redirect"] = req.force_dns_redirect
            cfg["dns_upstream_servers"] = req.dns_upstream_servers
            cfg["dns_blocked_categories"] = req.dns_blocked_categories
            cfg["dns_blocked_domains"] = req.dns_blocked_domains
            cfg["dns_allowed_domains"] = req.dns_allowed_domains
            self.save_config(cfg)

            dns_notes = self._apply_dns_filter(cfg)
            fw_cmds = self.sync_firewall(cfg)
            notes = list(dns_notes)
            if req.enabled:
                notes.append(
                    f"Controle de Acesso ativo (modo: {'MAC + Portal Cativo' if req.mode == 'mac_and_portal' else 'Somente MACs Autorizados'})."
                )
            else:
                notes.append("Controle de Acesso (MAC/Portal) desativado.")

            self.firewall.log_audit(
                actor,
                "access_control_update",
                f"enabled={req.enabled} mode={req.mode} dns_filter={req.dns_filter_enabled} force_dns={req.force_dns_redirect}",
            )
        self._notify_proxy_identities()
        return {"saved": True, "notes": notes, "firewall_commands": fw_cmds, "status": self.get_status()}

    def upsert_allowed_mac(self, req: AllowedMacCreate, actor: str) -> dict[str, Any]:
        group_names = {g["name"] for g in (self.proxy.load_config().get("groups") or [])}
        with self._lock:
            cfg = self.load_config()
            macs = cfg.get("allowed_macs") or []
            existing = next((m for m in macs if m["mac"] == req.mac), None)
            group = req.group or (existing.get("group") if existing else "padrao") or "padrao"
            if group_names and group not in group_names:
                raise AccessControlError(f"Grupo de regras '{group}' não existe no Proxy.")
            record = {
                "mac": req.mac,
                "label": req.label or (existing.get("label") if existing else "") or "",
                "ip_hint": req.ip_hint or (existing.get("ip_hint") if existing else "") or "",
                "group": group,
                "enabled": req.enabled,
                "created_at": (existing.get("created_at") if existing else None)
                or datetime.now(timezone.utc).isoformat(),
            }
            updated = [m for m in macs if m["mac"] != req.mac]
            updated.append(record)
            updated.sort(key=lambda x: x["mac"])
            cfg["allowed_macs"] = updated
            self.save_config(cfg)

            fw_cmds = self.sync_firewall(cfg) if cfg.get("enabled") else []
            self.firewall.log_audit(
                actor,
                "access_control_allow_mac",
                f"MAC {req.mac} ({record['label'] or 'sem nome'}, grupo={group}) ativo={req.enabled}",
            )
        self._notify_proxy_identities()
        return {"mac": record, "firewall_commands": fw_cmds, "status": self.get_status()}

    def delete_allowed_mac(self, mac: str, actor: str) -> dict[str, Any]:
        cleaned = mac.strip().lower().replace("-", ":")
        with self._lock:
            cfg = self.load_config()
            macs = cfg.get("allowed_macs") or []
            remaining = [m for m in macs if m["mac"] != cleaned]
            if len(remaining) == len(macs):
                raise AccessControlError(f"MAC '{cleaned}' não encontrado na lista de liberados.")
            cfg["allowed_macs"] = remaining
            self.save_config(cfg)
            if cfg.get("enabled"):
                self.sync_firewall(cfg)
            self.firewall.log_audit(actor, "access_control_remove_mac", f"MAC removido: {cleaned}")
        self._notify_proxy_identities()
        return {"deleted": cleaned, "status": self.get_status()}

    def disconnect_session(self, ip: str, actor: str) -> dict[str, Any]:
        cleaned = ip.strip()
        with self._lock:
            cfg = self.load_config()
            sessions = cfg.get("sessions") or []
            remaining = [s for s in sessions if s.get("ip") != cleaned]
            if len(remaining) == len(sessions):
                raise AccessControlError(f"Sessão ativa para IP '{cleaned}' não encontrada.")
            cfg["sessions"] = remaining
            self.save_config(cfg)
            if cfg.get("enabled"):
                self.sync_firewall(cfg)
            self.firewall.log_audit(actor, "portal_disconnect", f"Sessão encerrada para IP {cleaned}")
        self._notify_proxy_identities()
        return {"disconnected": cleaned, "status": self.get_status()}

    # --- Captive Portal Client Endpoints & Standalone HTML ---

    def get_client_portal_state(self, client_ip: str) -> dict[str, Any]:
        self.prune_expired_sessions()
        cfg = self.load_config()
        client_mac = self.lookup_client_mac(client_ip)
        allowed_mac = next(
            (m for m in (cfg.get("allowed_macs") or []) if m.get("enabled", True) and m["mac"] == client_mac),
            None,
        )
        session = next(
            (s for s in (cfg.get("sessions") or []) if s.get("ip") == client_ip),
            None,
        )
        authorized = (not cfg.get("enabled", False)) or (allowed_mac is not None) or (
            cfg.get("mode", "mac_and_portal") == "mac_and_portal" and session is not None
        )
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "mode": cfg.get("mode", "mac_and_portal"),
            "portal_title": cfg.get("portal_title", "FW — Acesso à Internet"),
            "portal_message": cfg.get("portal_message", ""),
            "client_ip": client_ip,
            "client_mac": client_mac,
            "authorized": authorized,
            "auth_reason": (
                "mac_whitelist"
                if allowed_mac
                else "portal_session"
                if session
                else "open"
                if not cfg.get("enabled")
                else "blocked"
            ),
            "mac_label": allowed_mac.get("label") if allowed_mac else "",
            "session": session,
        }

    def portal_login(self, client_ip: str, username: str, password: str) -> dict[str, Any]:
        # Verify credentials before acquiring ac._lock to avoid cross-lock ordering with proxy._lock
        user = self.proxy.verify_user_credentials(username, password)
        with self._lock:
            cfg = self.load_config()
            if cfg.get("enabled") and cfg.get("mode") == "mac_only":
                raise AccessControlError(
                    "Modo 'Somente MACs Autorizados' ativo — solicite ao administrador a liberação do seu endereço MAC."
                )

            if not user:
                self.firewall.log_audit(
                    username,
                    "portal_login_failed",
                    f"Credenciais inválidas do IP {client_ip}",
                    status="denied",
                )
                raise AccessControlError("Usuário ou senha inválidos (ou usuário desativado).")

            client_mac = self.lookup_client_mac(client_ip)
            now = datetime.now(timezone.utc)
            timeout_min = int(cfg.get("session_timeout_minutes", 480))
            expires_at = (now + timedelta(minutes=timeout_min)).isoformat() if timeout_min > 0 else None

            session = {
                "ip": client_ip,
                "mac": client_mac,
                "username": user["username"],
                "full_name": user.get("full_name") or "",
                "group": user.get("group", "padrao"),
                "login_at": now.isoformat(),
                "expires_at": expires_at,
            }
            sessions = [s for s in (cfg.get("sessions") or []) if s.get("ip") != client_ip]
            sessions.append(session)
            cfg["sessions"] = sessions
            self.save_config(cfg)

            if cfg.get("enabled"):
                self.sync_firewall(cfg)

            self.firewall.log_audit(
                user["username"],
                "portal_login",
                f"Internet liberada no Portal Cativo para {client_ip} (MAC {client_mac or 'N/A'}, grupo={session['group']})",
            )
        self._notify_proxy_identities()
        return {"authorized": True, "session": session}

    def portal_logout(self, client_ip: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            sessions = cfg.get("sessions") or []
            remaining = [s for s in sessions if s.get("ip") != client_ip]
            cfg["sessions"] = remaining
            self.save_config(cfg)
            if cfg.get("enabled"):
                self.sync_firewall(cfg)
            self.firewall.log_audit("portal", "portal_logout", f"Desconectado pelo portal: {client_ip}")
        self._notify_proxy_identities()
        return {"authorized": False, "ip": client_ip}

    def render_portal_html(self, client_ip: str) -> str:
        st = self.get_client_portal_state(client_ip)
        title = html.escape(st["portal_title"])
        msg = html.escape(st["portal_message"])
        ip_esc = html.escape(st["client_ip"] or "desconhecido")
        mac_esc = html.escape(st["client_mac"] or "não detectado")

        if st["authorized"]:
            if st["auth_reason"] == "mac_whitelist":
                detail = f"Dispositivo liberado permanentemente por MAC ({html.escape(st['mac_label'] or mac_esc)})."
                action_html = ""
            elif st["auth_reason"] == "portal_session" and st["session"]:
                u = html.escape(st["session"]["username"])
                exp = html.escape((st["session"].get("expires_at") or "Sem expiração").replace("T", " ")[:19])
                detail = f"Conectado como <strong>{u}</strong> · Expira: <code>{exp}</code>"
                action_html = '<button id="btn-portal-logout" class="btn btn-danger">Desconectar</button>'
            else:
                detail = "Acesso livre — o controle de acesso está desativado no firewall."
                action_html = ""
            body_card = f"""
              <div class="status-box ok">
                <div class="status-title">Internet Liberada</div>
                <p>{detail}</p>
              </div>
              {action_html}
            """
        elif st["mode"] == "mac_only":
            body_card = f"""
              <div class="status-box warn">
                <div class="status-title">Dispositivo Não Autorizado</div>
                <p>A rede está operando em modo <strong>Somente MACs Autorizados</strong>. Informe o endereço MAC abaixo ao administrador para liberar seu acesso:</p>
                <div class="mac-box">{mac_esc}</div>
              </div>
            """
        else:
            body_card = f"""
              <p class="subtitle">{msg}</p>
              <form id="portal-form">
                <label>Usuário</label>
                <input id="p-user" type="text" required autocomplete="username" placeholder="Digite seu usuário" />
                <label>Senha</label>
                <input id="p-pass" type="password" required autocomplete="current-password" placeholder="Digite sua senha" />
                <div id="p-err" class="err hidden"></div>
                <button type="submit" id="p-submit" class="btn btn-primary">Liberar Acesso à Internet</button>
              </form>
            """

        return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 20px; background: radial-gradient(circle at 50% 0%, #15202e 0%, #0c1015 65%);
      color: #e6edf3; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      width: 100%; max-width: 420px; background: #121820; border: 1px solid #222d3b;
      border-radius: 12px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.55);
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; margin-bottom: 18px; }}
    .shield {{
      width: 42px; height: 42px; border-radius: 8px; background: rgba(47,129,247,0.15);
      border: 1px solid rgba(47,129,247,0.4); color: #2f81f7; display: flex;
      align-items: center; justify-content: center; font-weight: 700; font-size: 16px;
    }}
    h1 {{ margin: 0; font-size: 18px; }}
    .subtitle {{ color: #9aa7b8; font-size: 13.5px; margin: 0 0 18px; }}
    label {{ display: block; font-size: 12.5px; color: #9aa7b8; margin: 12px 0 5px; }}
    input {{
      width: 100%; padding: 10px 12px; border-radius: 6px; border: 1px solid #324256;
      background: #0e141b; color: #e6edf3; font-size: 14px; outline: none;
    }}
    input:focus {{ border-color: #2f81f7; }}
    .btn {{
      width: 100%; margin-top: 18px; padding: 11px 14px; border: 0; border-radius: 6px;
      font-size: 14px; font-weight: 600; cursor: pointer;
    }}
    .btn-primary {{ background: #2f81f7; color: #fff; }}
    .btn-primary:hover {{ background: #4791ff; }}
    .btn-danger {{ background: rgba(248,81,73,0.16); color: #f85149; border: 1px solid rgba(248,81,73,0.4); }}
    .meta {{
      margin-top: 20px; padding-top: 14px; border-top: 1px solid #222d3b;
      font-size: 12px; color: #6c7a8c; font-family: ui-monospace, Menlo, Consolas, monospace;
      display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    }}
    .status-box {{ padding: 14px; border-radius: 8px; margin-bottom: 12px; font-size: 13.5px; }}
    .status-box.ok {{ background: rgba(63,185,80,0.14); border: 1px solid rgba(63,185,80,0.4); }}
    .status-box.warn {{ background: rgba(210,153,34,0.14); border: 1px solid rgba(210,153,34,0.4); }}
    .status-title {{ font-weight: 700; font-size: 15px; margin-bottom: 6px; }}
    .mac-box {{
      margin-top: 10px; padding: 10px; text-align: center; font-size: 16px; font-weight: 700;
      background: #0c1015; border-radius: 6px; border: 1px solid #324256;
      font-family: ui-monospace, Menlo, Consolas, monospace; color: #39c5cf;
    }}
    .err {{
      margin-top: 12px; padding: 9px 11px; border-radius: 6px; font-size: 12.5px;
      background: rgba(248,81,73,0.15); border: 1px solid rgba(248,81,73,0.4); color: #ff7b72;
    }}
    .hidden {{ display: none; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <div class="shield">FW</div>
      <div>
        <h1>{title}</h1>
        <div style="font-size:12px;color:#6c7a8c;">Portal de Autenticação da Rede Local</div>
      </div>
    </div>
    {body_card}
    <div class="meta">
      <span>IP: {ip_esc}</span>
      <span>MAC: {mac_esc}</span>
    </div>
  </div>
  <script>
    const form = document.getElementById("portal-form");
    if (form) {{
      form.addEventListener("submit", async (e) => {{
        e.preventDefault();
        const err = document.getElementById("p-err");
        const btn = document.getElementById("p-submit");
        err.classList.add("hidden");
        btn.disabled = true;
        btn.textContent = "Autenticando...";
        try {{
          const res = await fetch("/portal/login", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              username: document.getElementById("p-user").value.trim(),
              password: document.getElementById("p-pass").value,
            }}),
          }});
          const data = await res.json();
          if (!res.ok) throw new Error(data.detail || "Falha na autenticação.");
          window.location.reload();
        }} catch (ex) {{
          err.textContent = ex.message;
          err.classList.remove("hidden");
          btn.disabled = false;
          btn.textContent = "Liberar Acesso à Internet";
        }}
      }});
    }}
    const lo = document.getElementById("btn-portal-logout");
    if (lo) {{
      lo.addEventListener("click", async () => {{
        await fetch("/portal/logout", {{ method: "POST" }});
        window.location.reload();
      }});
    }}
  </script>
</body>
</html>"""
