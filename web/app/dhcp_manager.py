"""Local DHCP server manager (dnsmasq) and LAN/VLAN host monitoring with iptables blocking."""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import DhcpPoolConfig, DhcpPoolsUpdateRequest, DhcpReservation
from .network_manager import NetworkManager
from .vlan_manager import VlanManager
from .zones_manager import ZonesManager

DNSMASQ_CONF_DROPIN = Path("/etc/dnsmasq.d/99-fw-dhcp.conf")
DNSMASQ_MAIN_CONF = Path("/etc/dnsmasq.conf")
DNSMASQ_LEASES_FILE = Path("/var/lib/misc/dnsmasq.leases")

HOST_BLOCK_PREFIX = "fw-host-block-"


class DhcpError(RuntimeError):
    """Raised when DHCP configuration or service control fails."""


def suggest_pool_from_cidr(cidr: str) -> Optional[dict[str, str]]:
    """Given an interface IP/prefix like 10.10.20.1/24, suggest a safe DHCP range."""
    try:
        iface = ipaddress.IPv4Interface(cidr)
    except ValueError:
        return None
    net = iface.network
    if net.num_addresses < 8:
        return None

    hosts = list(net.hosts())
    if len(hosts) >= 200:
        start_ip = hosts[99]   # .100 on /24
        end_ip = hosts[199]    # .200 on /24
    else:
        # Smaller subnet (/25, /26, /27, /28): pick upper half excluding gateway
        mid = max(1, len(hosts) // 2)
        candidates = [h for h in hosts[mid:] if h != iface.ip]
        if not candidates:
            candidates = [h for h in hosts if h != iface.ip]
        if not candidates:
            return None
        start_ip = candidates[0]
        end_ip = candidates[-1]

    return {
        "range_start": str(start_ip),
        "range_end": str(end_ip),
        "netmask": str(net.netmask),
        "gateway": str(iface.ip),
    }


class DhcpHostManager:
    def __init__(
        self,
        settings: Settings,
        network: NetworkManager,
        firewall: IptablesManager,
        zones: ZonesManager,
        vlans: VlanManager,
        leases_file: Path = DNSMASQ_LEASES_FILE,
        conf_file: Path = DNSMASQ_CONF_DROPIN,
    ):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.zones = zones
        self.vlans = vlans
        self.leases_file = leases_file
        self.conf_file = conf_file
        self.config_file = settings.data_dir / "dhcp.json"
        self._lock = threading.RLock()
        self._ping_cache: dict[str, dict[str, Any]] = {}
        self._last_scan_at: Optional[str] = None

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

    # --- Persistence (/etc/fw/dhcp.json) ---

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            if self.config_file.exists():
                try:
                    data = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        data.setdefault("dns_enabled", False)
                        data.setdefault("pools", [])
                        data.setdefault("reservations", [])
                        return data
                except (OSError, json.JSONDecodeError):
                    pass
            return {"dns_enabled": False, "pools": [], "reservations": []}

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    # --- dnsmasq config rendering & control ---

    def _get_wan_interfaces(self) -> list[str]:
        zones_cfg = self.zones.load_config()
        return [
            p["interface"]
            for p in zones_cfg.get("ports", [])
            if p.get("role") in ("WAN1", "WAN2") and p.get("interface")
        ]

    def _get_local_networks(self) -> list[dict[str, Any]]:
        """Return all eligible local networks (LAN, LAN_BACKUP, and all 802.1Q VLANs)."""
        zones_st = self.zones.get_zones_status()
        vlans_st = self.vlans.list_status()
        live_by_name = {i["name"]: i for i in self.network.get_interfaces()}

        nets: list[dict[str, Any]] = []
        seen: set[str] = set()

        for p in zones_st.get("ports", []):
            if p.get("role") not in ("LAN", "LAN_BACKUP"):
                continue
            iface = p.get("interface")
            if not iface or iface in seen:
                continue
            seen.add(iface)
            live = live_by_name.get(iface, {})
            cidr = (live.get("ipv4") or [None])[0] or p.get("address")
            nets.append(
                {
                    "interface": iface,
                    "role": p["role"],
                    "label": p.get("label") or p["role"],
                    "cidr": cidr,
                    "state": live.get("state", "UNKNOWN"),
                    "suggestion": suggest_pool_from_cidr(cidr) if cidr else None,
                }
            )

        for v in vlans_st.get("vlans", []):
            iface = v.get("ifname")
            if not iface or iface in seen:
                continue
            seen.add(iface)
            live = live_by_name.get(iface, {})
            cidr = (live.get("ipv4") or [None])[0] or v.get("address")
            nets.append(
                {
                    "interface": iface,
                    "role": f"VLAN {v.get('vlan_id')}",
                    "label": f"VLAN {v.get('vlan_id')} — {v.get('name') or iface}",
                    "cidr": cidr,
                    "state": live.get("state", "UNKNOWN"),
                    "suggestion": suggest_pool_from_cidr(cidr) if cidr else None,
                }
            )

        return nets

    def render_dnsmasq_config(self, cfg: dict[str, Any]) -> str:
        pools = [p for p in cfg.get("pools", []) if p.get("enabled")]
        reservations = cfg.get("reservations", [])
        dns_enabled = bool(cfg.get("dns_enabled", False))
        wan_ifaces = self._get_wan_interfaces()

        lines = [
            "# Gerado automaticamente pelo FW (Servidor DHCP Local)",
            "# Nao edite manualmente se gerenciar o DHCP pelo painel web.",
            "",
            "bind-dynamic",
            "dhcp-authoritative",
            f"dhcp-leasefile={self.leases_file}",
        ]
        if not dns_enabled:
            lines.append("port=0")
        lines.append("")

        for wan_if in wan_ifaces:
            lines.append(f"no-dhcp-interface={wan_if}")
        if wan_ifaces:
            lines.append("")

        for p in pools:
            iface = p["interface"]
            tag = re.sub(r"[^a-zA-Z0-9]", "_", iface)
            lines.append(f"# Pool DHCP para {iface}")
            lines.append(f"interface={iface}")
            if p.get("netmask"):
                lines.append(
                    f"dhcp-range=set:{tag},{p['range_start']},{p['range_end']},{p['netmask']},{p.get('lease_time', '12h')}"
                )
            else:
                lines.append(
                    f"dhcp-range=set:{tag},{p['range_start']},{p['range_end']},{p.get('lease_time', '12h')}"
                )
            if p.get("gateway"):
                lines.append(f"dhcp-option=tag:{tag},option:router,{p['gateway']}")
            dns_list = p.get("dns_servers") or []
            if dns_list:
                lines.append(f"dhcp-option=tag:{tag},option:dns-server,{','.join(dns_list)}")
            if p.get("domain"):
                lines.append(f"dhcp-option=tag:{tag},option:domain-name,{p['domain']}")
            lines.append("")

        if reservations:
            lines.append("# Reservas Estaticas (MAC -> IP Fixo)")
            for r in reservations:
                if r.get("hostname"):
                    lines.append(f"dhcp-host={r['mac']},{r['hostname']},{r['ip']}")
                else:
                    lines.append(f"dhcp-host={r['mac']},{r['ip']}")
            lines.append("")

        return "\n".join(lines)

    def _get_dnsmasq_status(self) -> dict[str, Any]:
        ver_res = self._run(["dnsmasq", "--version"])
        installed = ver_res.returncode == 0
        version = (ver_res.stdout.splitlines()[0].strip() if installed and ver_res.stdout else "não instalado")

        active = False
        if Path("/run/systemd/system").is_dir():
            st = self._run(["systemctl", "is-active", "dnsmasq"])
            active = st.returncode == 0 and st.stdout.strip() == "active"
        else:
            pg = self._run(["pgrep", "-x", "dnsmasq"])
            active = pg.returncode == 0

        return {
            "installed": installed,
            "active": active,
            "version": version,
            "config_file": str(self.conf_file),
            "leases_file": str(self.leases_file),
        }

    def _sync_dhcp_input_rules(self, enabled_ifaces: list[str]) -> list[str]:
        """Allow UDP/67-68 on local DHCP interfaces so INPUT=DROP never breaks DHCP."""
        data = self.firewall.list_table("filter")
        for chain in data["chains"]:
            if chain["name"] != "INPUT":
                continue
            nums = [
                r["num"]
                for r in chain["rules"]
                if (r.get("comment") or "").startswith("fw-dhcp-allow-")
            ]
            for num in sorted(nums, reverse=True):
                try:
                    self.firewall._exec_iptables("filter", ["-D", "INPUT", str(num)])
                except IptablesError:
                    pass

        executed: list[str] = []
        for iface in enabled_ifaces:
            args = [
                "-I",
                "INPUT",
                "1",
                "-i",
                iface,
                "-p",
                "udp",
                "--dport",
                "67:68",
                "-m",
                "comment",
                "--comment",
                f"fw-dhcp-allow-{iface}",
                "-j",
                "ACCEPT",
            ]
            self.firewall._exec_iptables("filter", args)
            executed.append(f"iptables -t filter {' '.join(args)}")
        return executed

    def _apply_dnsmasq(self, cfg: dict[str, Any], ensure_firewall_rules: bool = True) -> dict[str, Any]:
        enabled_pools = [p for p in cfg.get("pools", []) if p.get("enabled")]
        notes: list[str] = []
        fw_cmds: list[str] = []

        if ensure_firewall_rules:
            fw_cmds = self._sync_dhcp_input_rules([p["interface"] for p in enabled_pools])

        if not enabled_pools:
            # Stop dnsmasq cleanly if no pools are active
            if self.conf_file.exists():
                try:
                    self.conf_file.unlink()
                except OSError:
                    pass
            if Path("/run/systemd/system").is_dir():
                self._run(["systemctl", "stop", "dnsmasq"])
                self._run(["systemctl", "disable", "dnsmasq"])
            notes.append("Nenhum pool DHCP ativo — serviço dnsmasq pausado.")
            return {"notes": notes, "firewall_commands": fw_cmds}

        content = self.render_dnsmasq_config(cfg)
        try:
            self.conf_file.parent.mkdir(parents=True, exist_ok=True)
            self.leases_file.parent.mkdir(parents=True, exist_ok=True)
            self.conf_file.write_text(content, encoding="utf-8")
            # Ensure /etc/dnsmasq.conf loads /etc/dnsmasq.d/*.conf
            if DNSMASQ_MAIN_CONF.exists():
                main_txt = DNSMASQ_MAIN_CONF.read_text(encoding="utf-8", errors="ignore")
                if not re.search(r"^\s*conf-dir=/etc/dnsmasq\.d", main_txt, re.MULTILINE):
                    with DNSMASQ_MAIN_CONF.open("a", encoding="utf-8") as fh:
                        fh.write("\nconf-dir=/etc/dnsmasq.d/,*.conf\n")
        except OSError as exc:
            raise DhcpError(f"Falha ao gravar configuração do dnsmasq: {exc}") from exc

        # Validate syntax before restarting
        test_res = self._run(["dnsmasq", "--test", f"--conf-file={self.conf_file}"])
        if test_res.returncode != 0:
            raise DhcpError(
                f"Erro na configuração do dnsmasq: {(test_res.stderr or test_res.stdout).strip()}"
            )
        notes.append(f"Configuração validada e gravada em {self.conf_file}.")

        if Path("/run/systemd/system").is_dir():
            self._run(["systemctl", "enable", "dnsmasq"])
            rst = self._run(["systemctl", "restart", "dnsmasq"])
            if rst.returncode != 0:
                raise DhcpError(
                    f"Falha ao reiniciar serviço dnsmasq: {(rst.stderr or rst.stdout).strip()}"
                )
            notes.append("Serviço dnsmasq reiniciado com sucesso.")
        else:
            notes.append("Configuração pronta (systemd indisponível neste ambiente).")

        return {"notes": notes, "firewall_commands": fw_cmds}

    def get_dhcp_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        leases = self.read_leases()
        return {
            "service": self._get_dnsmasq_status(),
            "dns_enabled": bool(cfg.get("dns_enabled", False)),
            "pools": cfg.get("pools", []),
            "reservations": cfg.get("reservations", []),
            "local_networks": self._get_local_networks(),
            "active_leases_count": len(leases),
            "leases": leases,
        }

    def update_pools(self, req: DhcpPoolsUpdateRequest, actor: str) -> dict[str, Any]:
        with self._lock:
            wan_set = set(self._get_wan_interfaces())
            for pool in req.pools:
                if pool.interface in wan_set:
                    raise DhcpError(
                        f"Não é permitido ativar servidor DHCP na porta WAN '{pool.interface}'."
                    )

            cfg = self.load_config()
            cfg["dns_enabled"] = req.dns_enabled
            cfg["pools"] = [p.model_dump() for p in req.pools]
            self.save_config(cfg)

            apply_res = self._apply_dnsmasq(cfg, ensure_firewall_rules=req.ensure_firewall_rules)
            enabled_count = sum(1 for p in req.pools if p.enabled)
            self.firewall.log_audit(
                actor,
                "dhcp_update_pools",
                f"{enabled_count}/{len(req.pools)} pools DHCP ativos (dns={'on' if req.dns_enabled else 'off'})",
            )
            return {
                "saved": True,
                **apply_res,
                "status": self.get_dhcp_status(),
            }

    def upsert_reservation(self, resv: DhcpReservation, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            existing = cfg.get("reservations", [])
            # Reject IP conflict with another MAC
            for item in existing:
                if item["ip"] == resv.ip and item["mac"] != resv.mac:
                    raise DhcpError(
                        f"O IP {resv.ip} já está reservado para o MAC {item['mac']}."
                    )
            updated = [item for item in existing if item["mac"] != resv.mac]
            updated.append(resv.model_dump())
            updated.sort(key=lambda r: tuple(int(o) for o in r["ip"].split(".")))
            cfg["reservations"] = updated
            self.save_config(cfg)

            apply_res = self._apply_dnsmasq(cfg, ensure_firewall_rules=False)
            self.firewall.log_audit(
                actor,
                "dhcp_add_reservation",
                f"{resv.mac} -> {resv.ip} ({resv.hostname or 'sem hostname'})",
            )
            return {
                "reservation": resv.model_dump(),
                **apply_res,
                "status": self.get_dhcp_status(),
            }

    def delete_reservation(self, mac: str, actor: str) -> dict[str, Any]:
        cleaned = mac.strip().lower().replace("-", ":")
        with self._lock:
            cfg = self.load_config()
            existing = cfg.get("reservations", [])
            remaining = [r for r in existing if r["mac"] != cleaned]
            if len(remaining) == len(existing):
                raise DhcpError(f"Reserva para MAC '{cleaned}' não encontrada.")
            cfg["reservations"] = remaining
            self.save_config(cfg)
            self._apply_dnsmasq(cfg, ensure_firewall_rules=False)
            self.firewall.log_audit(actor, "dhcp_delete_reservation", f"Reserva removida: {cleaned}")
            return {"deleted": cleaned, "status": self.get_dhcp_status()}

    # --- DHCP Leases & Kernel ARP / Host Monitoring ---

    def read_leases(self) -> list[dict[str, Any]]:
        if not self.leases_file.exists():
            return []
        try:
            lines = self.leases_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []

        leases: list[dict[str, Any]] = []
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                exp_ts = int(parts[0])
            except ValueError:
                continue
            mac = parts[1].lower()
            ip = parts[2]
            hostname = "" if parts[3] == "*" else parts[3]
            expires_at = (
                "Permanente"
                if exp_ts == 0
                else datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
            )
            leases.append(
                {
                    "expires_ts": exp_ts,
                    "expires_at": expires_at,
                    "mac": mac,
                    "ip": ip,
                    "hostname": hostname,
                }
            )
        return leases

    def read_arp_neighbors(self) -> list[dict[str, Any]]:
        res = self._run([self.settings.ip_bin, "-4", "-j", "neigh", "show"])
        if res.returncode != 0 or not res.stdout.strip():
            return []
        try:
            raw = json.loads(res.stdout)
        except json.JSONDecodeError:
            return []

        neighbors: list[dict[str, Any]] = []
        for item in raw:
            dst = item.get("dst")
            if not dst:
                continue
            states = item.get("state") or []
            state = states[0] if isinstance(states, list) and states else str(states or "UNKNOWN")
            if state == "FAILED" and not item.get("lladdr"):
                continue
            neighbors.append(
                {
                    "ip": dst,
                    "mac": (item.get("lladdr") or "").lower(),
                    "interface": item.get("dev", ""),
                    "arp_state": state,
                }
            )
        return neighbors

    def _get_blocked_host_ips(self) -> dict[str, dict[str, Any]]:
        """Inspect filter/FORWARD rules tagged fw-host-block-<ip>."""
        blocked: dict[str, dict[str, Any]] = {}
        try:
            data = self.firewall.list_table("filter")
        except IptablesError:
            return blocked

        for chain in data["chains"]:
            if chain["name"] != "FORWARD":
                continue
            for r in chain["rules"]:
                comment = r.get("comment") or ""
                if comment.startswith(HOST_BLOCK_PREFIX):
                    ip = comment[len(HOST_BLOCK_PREFIX) :].split(":", 1)[0]
                    blocked[ip] = {
                        "rule_num": r["num"],
                        "packets": r["packets"],
                        "bytes": r["bytes"],
                        "comment": comment,
                    }
        return blocked

    def _role_lookup(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        try:
            for p in self.zones.get_zones_status().get("ports", []):
                if p.get("interface"):
                    mapping[p["interface"]] = p["role"]
            for v in self.vlans.list_status().get("vlans", []):
                if v.get("ifname"):
                    mapping[v["ifname"]] = f"VLAN {v.get('vlan_id')}"
        except Exception:
            pass
        return mapping

    def list_hosts(self) -> dict[str, Any]:
        cfg = self.load_config()
        leases = self.read_leases()
        neighbors = self.read_arp_neighbors()
        reservations = cfg.get("reservations", [])
        blocked = self._get_blocked_host_ips()
        role_map = self._role_lookup()
        wan_ifaces = set(self._get_wan_interfaces())

        # Index local interfaces by subnet so we can associate DHCP leases with their NIC even before ARP
        iface_nets: list[tuple[ipaddress.IPv4Network, str]] = []
        for iface in self.network.get_interfaces():
            for cidr in iface.get("ipv4", []):
                try:
                    iface_nets.append((ipaddress.IPv4Interface(cidr).network, iface["name"]))
                except ValueError:
                    pass

        def guess_iface(ip_str: str) -> str:
            try:
                addr = ipaddress.IPv4Address(ip_str)
            except ValueError:
                return ""
            for net, name in iface_nets:
                if addr in net:
                    return name
            return ""

        hosts_by_ip: dict[str, dict[str, Any]] = {}

        # 1. Seed from ARP neighbors (skip WAN-side upstream gateway noise if desired? Keep local + label role!)
        for n in neighbors:
            ip = n["ip"]
            if n["interface"] in wan_ifaces:
                continue
            hosts_by_ip[ip] = {
                "ip": ip,
                "mac": n["mac"],
                "hostname": "",
                "interface": n["interface"],
                "zone_role": role_map.get(n["interface"], n["interface"] or "Local"),
                "origin": "arp_static",
                "arp_state": n["arp_state"],
                "lease_expires": None,
                "reserved": False,
                "comment": "",
            }

        # 2. Merge DHCP leases
        for l in leases:
            ip = l["ip"]
            existing = hosts_by_ip.get(ip)
            iface = (existing["interface"] if existing else "") or guess_iface(ip)
            hosts_by_ip[ip] = {
                "ip": ip,
                "mac": l["mac"] or (existing["mac"] if existing else ""),
                "hostname": l["hostname"] or (existing["hostname"] if existing else ""),
                "interface": iface,
                "zone_role": role_map.get(iface, iface or "DHCP"),
                "origin": "dhcp",
                "arp_state": existing["arp_state"] if existing else "UNKNOWN",
                "lease_expires": l["expires_at"],
                "reserved": False,
                "comment": "",
            }

        # 3. Merge Static Reservations
        for r in reservations:
            ip = r["ip"]
            existing = hosts_by_ip.get(ip)
            iface = (existing["interface"] if existing else "") or guess_iface(ip)
            hosts_by_ip[ip] = {
                "ip": ip,
                "mac": r["mac"],
                "hostname": r.get("hostname") or (existing["hostname"] if existing else ""),
                "interface": iface,
                "zone_role": role_map.get(iface, iface or "Reserva"),
                "origin": "dhcp" if (existing and existing["origin"] == "dhcp") else "reservation",
                "arp_state": existing["arp_state"] if existing else "OFFLINE",
                "lease_expires": existing["lease_expires"] if existing else None,
                "reserved": True,
                "comment": r.get("comment") or "",
            }

        # 4. Enrich with ping results & firewall block status
        result_list: list[dict[str, Any]] = []
        for ip, h in hosts_by_ip.items():
            ping_info = self._ping_cache.get(ip)
            blk = blocked.get(ip)
            arp = h["arp_state"]
            if ping_info is not None:
                online_status = "online" if ping_info["online"] else "offline"
            elif arp in ("REACHABLE", "DELAY", "PROBE", "PERMANENT"):
                online_status = "online"
            elif arp == "STALE":
                online_status = "stale"
            else:
                online_status = "offline"

            result_list.append(
                {
                    **h,
                    "status": online_status,
                    "latency_ms": ping_info.get("latency_ms") if ping_info else None,
                    "last_ping": ping_info.get("checked_at") if ping_info else None,
                    "blocked": blk is not None,
                    "blocked_packets": blk["packets"] if blk else 0,
                }
            )

        def sort_key(item: dict[str, Any]):
            try:
                return tuple(int(o) for o in item["ip"].split("."))
            except ValueError:
                return (999, 999, 999, 999)

        result_list.sort(key=sort_key)

        summary = {
            "total": len(result_list),
            "online": sum(1 for h in result_list if h["status"] == "online"),
            "dhcp_leases": len(leases),
            "blocked": sum(1 for h in result_list if h["blocked"]),
            "last_scan_at": self._last_scan_at,
        }
        return {"summary": summary, "hosts": result_list}

    def _ping_single(self, ip: str) -> tuple[str, dict[str, Any]]:
        res = self._run(["ping", "-c", "1", "-W", "1", ip], timeout=3)
        ok = res.returncode == 0
        m = re.search(r"time=([\d.]+)\s*ms", res.stdout) if ok else None
        latency = float(m.group(1)) if m else None
        return (
            ip,
            {
                "online": ok,
                "latency_ms": latency,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            },
        )

    def scan_hosts(self, actor: str) -> dict[str, Any]:
        """Concurrently ping all discovered/reserved hosts to update online status and latency."""
        current = self.list_hosts()
        ips = [h["ip"] for h in current["hosts"]][:64]
        if ips:
            with ThreadPoolExecutor(max_workers=min(16, len(ips))) as pool:
                futures = [pool.submit(self._ping_single, ip) for ip in ips]
                for fut in as_completed(futures):
                    try:
                        ip, info = fut.result()
                        self._ping_cache[ip] = info
                    except Exception:
                        pass
        self._last_scan_at = datetime.now(timezone.utc).isoformat()
        self.firewall.log_audit(actor, "hosts_scan", f"Verificados {len(ips)} hosts na rede local")
        return self.list_hosts()

    def block_host(self, ip: str, reason: Optional[str], actor: str) -> dict[str, Any]:
        try:
            validated_ip = str(ipaddress.IPv4Address(ip.strip()))
        except ValueError as exc:
            raise DhcpError(f"IP inválido: '{ip}'") from exc

        tag = f"{HOST_BLOCK_PREFIX}{validated_ip}"
        comment = f"{tag}:{reason}" if reason else tag
        with self._lock:
            blocked = self._get_blocked_host_ips()
            if validated_ip in blocked:
                return {"blocked": True, "ip": validated_ip, "already_blocked": True}

            args = [
                "-I",
                "FORWARD",
                "1",
                "-s",
                validated_ip,
                "-m",
                "comment",
                "--comment",
                comment[:128],
                "-j",
                "DROP",
            ]
            self.firewall._exec_iptables("filter", args)
            self.firewall._dirty = True
            self.firewall.log_audit(
                actor,
                "block_host",
                f"Host {validated_ip} bloqueado em filter/FORWARD" + (f" ({reason})" if reason else ""),
                table="filter",
            )
            return {"blocked": True, "ip": validated_ip}

    def unblock_host(self, ip: str, actor: str) -> dict[str, Any]:
        try:
            validated_ip = str(ipaddress.IPv4Address(ip.strip()))
        except ValueError as exc:
            raise DhcpError(f"IP inválido: '{ip}'") from exc

        tag = f"{HOST_BLOCK_PREFIX}{validated_ip}"
        with self._lock:
            data = self.firewall.list_table("filter")
            removed = 0
            for chain in data["chains"]:
                if chain["name"] != "FORWARD":
                    continue
                nums = [
                    r["num"]
                    for r in chain["rules"]
                    if (r.get("comment") or "").startswith(tag)
                ]
                for num in sorted(nums, reverse=True):
                    self.firewall._exec_iptables("filter", ["-D", "FORWARD", str(num)])
                    removed += 1
            if removed == 0:
                raise DhcpError(f"Host {validated_ip} não possui regra de bloqueio ativa.")
            self.firewall._dirty = True
            self.firewall.log_audit(
                actor,
                "unblock_host",
                f"Host {validated_ip} desbloqueado ({removed} regra removida)",
                table="filter",
            )
            return {"unblocked": True, "ip": validated_ip}
