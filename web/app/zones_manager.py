"""4-port interface zone manager (WAN1, WAN2, LAN, LAN_BACKUP) and Dual-WAN failover."""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import FailoverConfig, ZONE_ROLES, ZonePortConfig, ZonesApplyRequest
from .network_manager import NetworkManager

DEBIAN_INTERFACES_FILE = Path("/etc/network/interfaces")
DEBIAN_ZONES_DROPIN = Path("/etc/network/interfaces.d/99-fw-zones")

ROLE_DEFAULTS: dict[str, dict[str, Any]] = {
    "WAN1": {
        "label": "WAN 1 — Link Principal",
        "mode": "dhcp",
        "address": None,
        "gateway": None,
        "metric": 100,
        "description": "Link de Internet principal (prioridade máxima)",
    },
    "WAN2": {
        "label": "WAN 2 — Link Secundário / Failover",
        "mode": "dhcp",
        "address": None,
        "gateway": None,
        "metric": 200,
        "description": "Link de Internet de contingência (failover automático)",
    },
    "LAN": {
        "label": "LAN — Rede Interna Principal",
        "mode": "static",
        "address": "10.10.20.1/24",
        "gateway": None,
        "metric": None,
        "description": "Rede local principal dos clientes e servidores",
    },
    "LAN_BACKUP": {
        "label": "LAN Backup — Rede Contingência / Gerência",
        "mode": "static",
        "address": "10.10.30.1/24",
        "gateway": None,
        "metric": None,
        "description": "Rede interna secundária de backup ou gerência",
    },
}

IGNORED_IFACE_PREFIXES = ("lo", "sit", "docker", "br-", "veth", "virbr", "tun", "tap")


def _natural_sort_key(name: str) -> tuple[Any, ...]:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name))


class ZonesManager:
    def __init__(self, settings: Settings, network: NetworkManager, firewall: IptablesManager):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.config_file = settings.data_dir / "interfaces.json"
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.alert_callback: Optional[Any] = None
        self._failover_state: dict[str, Any] = {
            "active_wan": None,
            "mode": "failover",
            "last_check": None,
            "wans": {
                "WAN1": {"status": "unknown", "interface": None, "gateway": None, "latency_ms": None},
                "WAN2": {"status": "unknown", "interface": None, "gateway": None, "latency_ms": None},
            },
        }

    # --- Helpers ---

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

    def _detect_candidate_interfaces(self) -> list[dict[str, Any]]:
        all_ifaces = self.network.get_interfaces()
        candidates = [
            i
            for i in all_ifaces
            if i.get("name")
            and not any(i["name"].startswith(pref) for pref in IGNORED_IFACE_PREFIXES)
        ]
        candidates.sort(key=lambda i: _natural_sort_key(i["name"]))
        return candidates

    def auto_detect_config(self) -> dict[str, Any]:
        """Build a 4-port default mapping (WAN1, WAN2, LAN, LAN_BACKUP) from detected NICs."""
        candidates = self._detect_candidate_interfaces()
        ports: list[dict[str, Any]] = []
        for idx, role in enumerate(ZONE_ROLES):
            defaults = ROLE_DEFAULTS[role]
            detected = candidates[idx] if idx < len(candidates) else None
            iface_name = detected["name"] if detected else None

            # Preserve existing IPv4 if already configured on the interface
            mode = defaults["mode"]
            address = defaults["address"]
            if detected and detected.get("ipv4"):
                if role in ("LAN", "LAN_BACKUP"):
                    mode = "static"
                    address = detected["ipv4"][0]

            ports.append(
                {
                    "role": role,
                    "interface": iface_name,
                    "mode": mode,
                    "address": address,
                    "gateway": defaults["gateway"],
                    "metric": defaults["metric"],
                    "description": defaults["description"],
                }
            )

        return {
            "ports": ports,
            "allow_lan_to_backup": True,
            "failover": {
                "enabled": False,
                "mode": "failover",
                "check_host": "1.1.1.1",
                "interval_seconds": 15,
                "failback": True,
                "wan1_weight": 1,
                "wan2_weight": 1,
            },
            "pbr_rules": [],
            "auto_detected": True,
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            if self.config_file.exists():
                try:
                    data = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and isinstance(data.get("ports"), list):
                        return data
                except (OSError, json.JSONDecodeError):
                    pass
            return self.auto_detect_config()

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    def ensure_initial_config(self) -> dict[str, Any]:
        """Auto-detect and save initial mapping once if interfaces.json does not exist."""
        with self._lock:
            if not self.config_file.exists():
                cfg = self.auto_detect_config()
                self.save_config(cfg)
                return cfg
            return self.load_config()

    def get_zones_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        live_ifaces = {i["name"]: i for i in self.network.get_interfaces()}
        routes = self.network.get_routes()
        gw_by_dev: dict[str, str] = {}
        for r in routes:
            if r.get("dst") == "default" and r.get("dev") and r.get("gateway"):
                gw_by_dev[r["dev"]] = r["gateway"]

        enriched_ports: list[dict[str, Any]] = []
        for p in cfg.get("ports", []):
            role = p["role"]
            iface_name = p.get("interface")
            live = live_ifaces.get(iface_name) if iface_name else None
            enriched_ports.append(
                {
                    **p,
                    "label": ROLE_DEFAULTS.get(role, {}).get("label", role),
                    "live_state": live["state"] if live else "UNASSIGNED",
                    "live_ipv4": live["ipv4"] if live else [],
                    "live_mac": live["mac"] if live else "",
                    "live_gateway": gw_by_dev.get(iface_name, "") if iface_name else "",
                }
            )

        return {
            "ports": enriched_ports,
            "allow_lan_to_backup": cfg.get("allow_lan_to_backup", True),
            "failover": {**FailoverConfig().model_dump(), **(cfg.get("failover") or {})},
            "pbr_rules": cfg.get("pbr_rules", []),
            "failover_state": self._failover_state,
            "available_interfaces": self._detect_candidate_interfaces(),
            "persisted": self.config_file.exists(),
        }

    # --- Debian /etc/network/interfaces.d Persistence & Live Apply ---

    def render_debian_interfaces(self, ports: list[ZonePortConfig]) -> str:
        lines = [
            "# Gerado automaticamente pelo FW (Portas & Zonas)",
            "# Nao edite manualmente se gerenciar as interfaces pelo painel web.",
            "",
        ]
        for p in ports:
            if not p.interface or p.mode == "manual":
                continue
            lines.append(f"# {p.role}: {p.description or ROLE_DEFAULTS[p.role]['label']}")
            lines.append(f"auto {p.interface}")
            if p.mode == "dhcp":
                lines.append(f"iface {p.interface} inet dhcp")
                if p.metric is not None:
                    lines.append(f"    metric {p.metric}")
            elif p.mode == "static" and p.address:
                lines.append(f"iface {p.interface} inet static")
                lines.append(f"    address {p.address}")
                if p.gateway:
                    lines.append(f"    gateway {p.gateway}")
                if p.metric is not None:
                    lines.append(f"    metric {p.metric}")
            lines.append("")
        return "\n".join(lines)

    def _write_debian_network_config(self, ports: list[ZonePortConfig]) -> list[str]:
        notes: list[str] = []
        content = self.render_debian_interfaces(ports)
        try:
            DEBIAN_ZONES_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            DEBIAN_ZONES_DROPIN.write_text(content, encoding="utf-8")
            notes.append(f"Configuração persistida em {DEBIAN_ZONES_DROPIN}")

            # Ensure /etc/network/interfaces sources interfaces.d/*
            if DEBIAN_INTERFACES_FILE.exists():
                main_text = DEBIAN_INTERFACES_FILE.read_text(encoding="utf-8")
                if "interfaces.d" not in main_text:
                    with DEBIAN_INTERFACES_FILE.open("a", encoding="utf-8") as fh:
                        fh.write("\nsource /etc/network/interfaces.d/*\n")
                    notes.append("Diretiva 'source /etc/network/interfaces.d/*' adicionada.")
        except OSError as exc:
            notes.append(f"Aviso ao gravar {DEBIAN_ZONES_DROPIN}: {exc}")
        return notes

    def _apply_live_interfaces(self, ports: list[ZonePortConfig]) -> list[str]:
        notes: list[str] = []
        live_ifaces = {i["name"] for i in self.network.get_interfaces()}

        for p in ports:
            if not p.interface:
                continue
            if p.interface not in live_ifaces:
                notes.append(f"Interface '{p.interface}' ({p.role}) não encontrada no sistema.")
                continue

            self._run([self.settings.ip_bin, "link", "set", p.interface, "up"])

            if p.mode == "static" and p.address:
                # Replace IPv4 addresses cleanly on this interface
                self._run([self.settings.ip_bin, "-4", "addr", "flush", "dev", p.interface])
                res = self._run([self.settings.ip_bin, "addr", "add", p.address, "dev", p.interface])
                if res.returncode == 0:
                    notes.append(f"{p.role} ({p.interface}): IP {p.address} aplicado.")
                else:
                    notes.append(f"Aviso em {p.interface}: {res.stderr.strip()}")

                if p.gateway:
                    cmd = [
                        self.settings.ip_bin,
                        "route",
                        "replace",
                        "default",
                        "via",
                        p.gateway,
                        "dev",
                        p.interface,
                    ]
                    if p.metric is not None:
                        cmd.extend(["metric", str(p.metric)])
                    self._run(cmd)
                    notes.append(f"{p.role} ({p.interface}): gateway {p.gateway} (metric {p.metric or 100}).")

            elif p.mode == "dhcp":
                # Try dhclient non-blocking if installed
                res = self._run(["dhclient", "-1", "-nw", p.interface], timeout=6)
                if res.returncode == 0:
                    notes.append(f"{p.role} ({p.interface}): DHCP solicitado.")
                else:
                    notes.append(
                        f"{p.role} ({p.interface}): configurado como DHCP (aplicado via ifup/boot)."
                    )
        return notes

    # --- Firewall Rules Generation for 4-Port Dual-WAN + LAN + Backup LAN ---

    def _remove_zone_managed_rules(self) -> None:
        """Delete previous rules tagged with comment prefix 'fw-zone-' so re-apply is idempotent."""
        for table in ("nat", "filter"):
            data = self.firewall.list_table(table)
            for chain in data["chains"]:
                # Delete from highest line number downwards to preserve indices
                matching_nums = [
                    r["num"]
                    for r in chain["rules"]
                    if (r.get("comment") or "").startswith("fw-zone-")
                ]
                for num in sorted(matching_nums, reverse=True):
                    try:
                        self.firewall._exec_iptables(table, ["-D", chain["name"], str(num)])
                    except IptablesError:
                        pass

    def _apply_zone_firewall_rules(
        self,
        ports: list[ZonePortConfig],
        allow_lan_to_backup: bool,
    ) -> list[str]:
        executed: list[str] = []
        by_role = {p.role: p for p in ports if p.interface}

        try:
            self.network.set_ip_forward(True)
        except Exception:
            pass

        self._remove_zone_managed_rules()

        wan_roles = [r for r in ("WAN1", "WAN2") if r in by_role]
        lan_roles = [r for r in ("LAN", "LAN_BACKUP") if r in by_role]

        # 1. MASQUERADE on each assigned WAN
        for wr in wan_roles:
            wan_if = by_role[wr].interface
            tag = f"fw-zone-nat-{wr.lower()}"
            args = [
                "-A",
                "POSTROUTING",
                "-o",
                wan_if,
                "-m",
                "comment",
                "--comment",
                tag,
                "-j",
                "MASQUERADE",
            ]
            self.firewall._exec_iptables("nat", args)
            executed.append(f"iptables -t nat {' '.join(args)}")

        # 2. Stateful return traffic in FORWARD
        ret_args = [
            "-A",
            "FORWARD",
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-m",
            "comment",
            "--comment",
            "fw-zone-fwd-established",
            "-j",
            "ACCEPT",
        ]
        self.firewall._exec_iptables("filter", ret_args)
        executed.append(f"iptables -t filter {' '.join(ret_args)}")

        # 3. Allow LAN and LAN_BACKUP outbound to WAN1 & WAN2
        for lr in lan_roles:
            lan_p = by_role[lr]
            lan_cidr = None
            if lan_p.address:
                try:
                    lan_cidr = str(ipaddress.IPv4Interface(lan_p.address).network)
                except ValueError:
                    lan_cidr = None
            for wr in wan_roles:
                wan_if = by_role[wr].interface
                tag = f"fw-zone-{lr.lower()}-to-{wr.lower()}"
                fwd = ["-A", "FORWARD", "-i", lan_p.interface, "-o", wan_if]
                if lan_cidr:
                    fwd.extend(["-s", lan_cidr])
                fwd.extend(["-m", "comment", "--comment", tag, "-j", "ACCEPT"])
                self.firewall._exec_iptables("filter", fwd)
                executed.append(f"iptables -t filter {' '.join(fwd)}")

        # 4. Inter-LAN traffic (LAN <-> LAN_BACKUP)
        if allow_lan_to_backup and "LAN" in by_role and "LAN_BACKUP" in by_role:
            lan_if = by_role["LAN"].interface
            bkp_if = by_role["LAN_BACKUP"].interface
            for src_if, dst_if, tag in (
                (lan_if, bkp_if, "fw-zone-lan-to-backup"),
                (bkp_if, lan_if, "fw-zone-backup-to-lan"),
            ):
                fwd = [
                    "-A",
                    "FORWARD",
                    "-i",
                    src_if,
                    "-o",
                    dst_if,
                    "-m",
                    "comment",
                    "--comment",
                    tag,
                    "-j",
                    "ACCEPT",
                ]
                self.firewall._exec_iptables("filter", fwd)
                executed.append(f"iptables -t filter {' '.join(fwd)}")

        return executed

    def apply_pbr_rules(self, ports: list[ZonePortConfig], pbr_rules: list[Any]) -> list[str]:
        """Configure Policy-Based Routing (fwmark + routing tables 101/102) per source CIDR."""
        executed: list[str] = []
        by_role = {p.role: p for p in ports if p.interface}

        # Clear existing fw-pbr-* mangle rules & ip rules
        try:
            mdata = self.firewall.list_table("mangle")
            for c in mdata.get("chains", []):
                nums = [r["num"] for r in c.get("rules", []) if (r.get("comment") or "").startswith("fw-pbr-")]
                for num in sorted(nums, reverse=True):
                    self.firewall._exec_iptables("mangle", ["-D", c["name"], str(num)])
        except IptablesError:
            pass

        for table_id, mark_hex in (("101", "0x101"), ("102", "0x102")):
            while self._run([self.settings.ip_bin, "rule", "del", "fwmark", mark_hex, "table", table_id]).returncode == 0:
                pass

        active_rules = [r for r in pbr_rules if (r.enabled if hasattr(r, "enabled") else r.get("enabled", True))]
        if not active_rules:
            return executed

        # Setup routing tables 101 (WAN1) and 102 (WAN2)
        for role, table_id, mark_hex in (("WAN1", "101", "0x101"), ("WAN2", "102", "0x102")):
            p = by_role.get(role)
            if not p or not p.interface:
                continue
            gw = self._find_gateway_for_iface(p.interface, p.gateway)
            if gw:
                self._run([self.settings.ip_bin, "route", "replace", "default", "via", gw, "dev", p.interface, "table", table_id])
            self._run([self.settings.ip_bin, "rule", "add", "fwmark", mark_hex, "table", table_id, "priority", table_id])

        for idx, r in enumerate(active_rules):
            src = r.source if hasattr(r, "source") else r["source"]
            target_wan = r.target_wan if hasattr(r, "target_wan") else r["target_wan"]
            mark_hex = "0x101" if target_wan == "WAN1" else "0x102"
            tag = f"fw-pbr-{idx}-{target_wan.lower()}"
            args = [
                "-A", "PREROUTING", "-s", src,
                "-m", "comment", "--comment", tag,
                "-j", "MARK", "--set-mark", mark_hex,
            ]
            try:
                self.firewall._exec_iptables("mangle", args)
                executed.append(f"iptables -t mangle {' '.join(args)}")
            except IptablesError:
                pass
        return executed

    def apply_zones(self, req: ZonesApplyRequest, actor: str) -> dict[str, Any]:
        with self._lock:
            pbr_list = []
            for r in req.pbr_rules:
                rd = r.model_dump()
                if not rd.get("id"):
                    rd["id"] = f"pbr_{len(pbr_list) + 1}"
                pbr_list.append(rd)

            payload = {
                "ports": [p.model_dump() for p in req.ports],
                "allow_lan_to_backup": req.allow_lan_to_backup,
                "failover": req.failover.model_dump(),
                "pbr_rules": pbr_list,
                "auto_detected": False,
            }
            self.save_config(payload)

            network_notes: list[str] = []
            firewall_commands: list[str] = []

            if req.apply_network:
                network_notes.extend(self._write_debian_network_config(req.ports))
                network_notes.extend(self._apply_live_interfaces(req.ports))

            if req.apply_firewall_rules:
                firewall_commands = self._apply_zone_firewall_rules(
                    req.ports,
                    allow_lan_to_backup=req.allow_lan_to_backup,
                )
                firewall_commands.extend(self.apply_pbr_rules(req.ports, req.pbr_rules))

            self.firewall.log_audit(
                actor,
                "apply_zones",
                f"{sum(1 for p in req.ports if p.interface)} portas configuradas "
                f"(modo={req.failover.mode}, failover={'on' if req.failover.enabled else 'off'}, "
                f"pbr={len(pbr_list)}, regras={len(firewall_commands)})",
            )

            # Sync background Dual-WAN monitor
            if req.failover.enabled:
                self.start_failover_monitor()
            else:
                self.stop_failover_monitor()

            return {
                "saved": True,
                "network_notes": network_notes,
                "firewall_commands": firewall_commands,
                "status": self.get_zones_status(),
            }

    # --- Dual-WAN Health Check, Failover & ECMP Load Balance ---

    def _ping_via_interface(self, iface: str, target_ip: str) -> tuple[bool, Optional[float]]:
        res = self._run(["ping", "-I", iface, "-c", "1", "-W", "2", target_ip], timeout=4)
        if res.returncode != 0:
            return False, None
        m = re.search(r"time=([\d.]+)\s*ms", res.stdout)
        latency = float(m.group(1)) if m else None
        return True, latency

    def _find_gateway_for_iface(self, iface: str, configured_gw: Optional[str]) -> Optional[str]:
        if configured_gw:
            return configured_gw
        for r in self.network.get_routes():
            if r.get("dst") == "default" and r.get("dev") == iface and r.get("gateway"):
                return r["gateway"]
        return None

    def build_ecmp_route_cmd(
        self,
        wan1: dict[str, Any],
        wan2: dict[str, Any],
        w1_weight: int = 1,
        w2_weight: int = 1,
    ) -> list[str]:
        return [
            self.settings.ip_bin, "route", "replace", "default",
            "nexthop", "via", wan1["gateway"], "dev", wan1["interface"], "weight", str(max(1, int(w1_weight))),
            "nexthop", "via", wan2["gateway"], "dev", wan2["interface"], "weight", str(max(1, int(w2_weight))),
        ]

    def check_wans_once(self, apply_failover_switch: bool = False) -> dict[str, Any]:
        cfg = self.load_config()
        failover_cfg = cfg.get("failover", {})
        mode = failover_cfg.get("mode", "failover")
        check_host = failover_cfg.get("check_host", "1.1.1.1")
        failback = failover_cfg.get("failback", True)
        w1_weight = max(1, int(failover_cfg.get("wan1_weight", 1)))
        w2_weight = max(1, int(failover_cfg.get("wan2_weight", 1)))

        ports_by_role = {p["role"]: p for p in cfg.get("ports", [])}
        wan_results: dict[str, dict[str, Any]] = {}

        for role in ("WAN1", "WAN2"):
            p = ports_by_role.get(role) or {}
            iface = p.get("interface")
            if not iface:
                wan_results[role] = {
                    "status": "unassigned",
                    "interface": None,
                    "gateway": None,
                    "latency_ms": None,
                }
                continue
            gw = self._find_gateway_for_iface(iface, p.get("gateway"))
            ok, latency = self._ping_via_interface(iface, check_host)
            wan_results[role] = {
                "status": "online" if ok else "offline",
                "interface": iface,
                "gateway": gw,
                "latency_ms": latency,
            }

        prev_active = self._failover_state.get("active_wan")
        active = prev_active
        w1 = wan_results["WAN1"]
        w2 = wan_results["WAN2"]

        both_online = (
            w1["status"] == "online"
            and w2["status"] == "online"
            and bool(w1.get("gateway"))
            and bool(w2.get("gateway"))
        )

        if mode == "load_balance" and both_online:
            active = f"ECMP ({w1_weight}:{w2_weight})"
        elif w1["status"] == "online" and (failback or prev_active is None or w2["status"] != "online"):
            active = "WAN1"
        elif w2["status"] == "online":
            active = "WAN2"
        elif w1["status"] == "online":
            active = "WAN1"

        if apply_failover_switch and active and active != prev_active:
            switched_msg = ""
            if mode == "load_balance" and both_online:
                cmd = self.build_ecmp_route_cmd(w1, w2, w1_weight, w2_weight)
                self._run(cmd)
                switched_msg = f"Balanceamento ECMP ativo ({w1['interface']}:{w1_weight} + {w2['interface']}:{w2_weight})"
            elif active in ("WAN1", "WAN2"):
                target = wan_results[active]
                if target["interface"] and target["gateway"]:
                    other_role = "WAN2" if active == "WAN1" else "WAN1"
                    other = wan_results[other_role]
                    self._run([
                        self.settings.ip_bin, "route", "replace", "default",
                        "via", target["gateway"], "dev", target["interface"], "metric", "100",
                    ])
                    if other["interface"] and other["gateway"]:
                        self._run([
                            self.settings.ip_bin, "route", "replace", "default",
                            "via", other["gateway"], "dev", other["interface"], "metric", "200",
                        ])
                    switched_msg = f"Link ativo alterado para {active} ({target['interface']} via {target['gateway']})"

            if switched_msg:
                self.firewall.log_audit("system", "wan_failover", switched_msg, status="ok")
                if self.alert_callback:
                    try:
                        self.alert_callback("wan_failover", f"Dual-WAN: {active}", switched_msg)
                    except Exception:
                        pass

        self._failover_state = {
            "active_wan": active,
            "mode": mode,
            "last_check": datetime.now(timezone.utc).isoformat(),
            "check_host": check_host,
            "wans": wan_results,
        }
        return self._failover_state

    def start_failover_monitor(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="fw-dual-wan")
            self._thread.start()

    def stop_failover_monitor(self) -> None:
        self._stop_event.set()

    def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            cfg = self.load_config()
            fo = cfg.get("failover", {})
            if not fo.get("enabled"):
                break
            try:
                self.check_wans_once(apply_failover_switch=True)
            except Exception:
                pass
            interval = max(5, int(fo.get("interval_seconds", 15)))
            self._stop_event.wait(interval)
