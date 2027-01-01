"""802.1Q VLAN interface manager for Debian Linux with live apply, persistence, and firewall sync."""

from __future__ import annotations

import ipaddress
import json
import subprocess
import threading
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import VlanCreate
from .network_manager import NetworkManager
from .zones_manager import DEBIAN_INTERFACES_FILE, ZonesManager

DEBIAN_VLANS_DROPIN = Path("/etc/network/interfaces.d/99-fw-vlans")
MODULES_LOAD_VLAN = Path("/etc/modules-load.d/fw-vlan.conf")


class VlanError(RuntimeError):
    """Raised when a VLAN operation fails."""


def build_vlan_ifname(parent: str, vlan_id: int) -> str:
    candidate = f"{parent}.{vlan_id}"
    # Linux IFNAMSIZ is 15 characters max
    if len(candidate) <= 15:
        return candidate
    return f"vlan{vlan_id}"


class VlanManager:
    def __init__(
        self,
        settings: Settings,
        network: NetworkManager,
        firewall: IptablesManager,
        zones: ZonesManager,
    ):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.zones = zones
        self.config_file = settings.data_dir / "vlans.json"
        self._lock = threading.RLock()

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

    # --- Config persistence (/etc/fw/vlans.json) ---

    def load_vlans(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self.config_file.exists():
                return []
            try:
                data = json.loads(self.config_file.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return data
            except (OSError, json.JSONDecodeError):
                pass
            return []

    def save_vlans(self, vlans: list[dict[str, Any]]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(vlans, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    # --- Live 802.1Q kernel inspection ---

    def _get_live_vlans(self) -> dict[str, dict[str, Any]]:
        res = self._run([self.settings.ip_bin, "-d", "-j", "link", "show", "type", "vlan"])
        if res.returncode != 0 or not res.stdout.strip():
            return {}
        try:
            items = json.loads(res.stdout)
        except json.JSONDecodeError:
            return {}

        live_addrs = {i["name"]: i for i in self.network.get_interfaces()}
        result: dict[str, dict[str, Any]] = {}
        for item in items:
            ifname = item.get("ifname", "")
            if not ifname:
                continue
            info_data = (item.get("linkinfo") or {}).get("info_data") or {}
            addr_info = live_addrs.get(ifname, {})
            result[ifname] = {
                "ifname": ifname,
                "parent_interface": item.get("link", ""),
                "vlan_id": info_data.get("id"),
                "state": item.get("operstate", "UNKNOWN"),
                "mac": item.get("address", ""),
                "ipv4": addr_info.get("ipv4", []),
            }
        return result

    def _ensure_8021q_module(self) -> None:
        self._run(["modprobe", "8021q"], timeout=5)
        try:
            MODULES_LOAD_VLAN.parent.mkdir(parents=True, exist_ok=True)
            if not MODULES_LOAD_VLAN.exists():
                MODULES_LOAD_VLAN.write_text("8021q\n", encoding="utf-8")
        except OSError:
            pass

    def list_status(self) -> dict[str, Any]:
        saved = self.load_vlans()
        live_map = self._get_live_vlans()
        zones_status = self.zones.get_zones_status()

        role_by_iface = {
            p["interface"]: p["role"]
            for p in zones_status.get("ports", [])
            if p.get("interface")
        }

        # Exclude existing VLAN subinterfaces from parent trunk choices
        parent_candidates = [
            {
                "name": i["name"],
                "state": i["state"],
                "ipv4": i["ipv4"],
                "role": role_by_iface.get(i["name"]),
            }
            for i in zones_status.get("available_interfaces", [])
            if "." not in i["name"] and i["name"] not in live_map
        ]

        merged: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in saved:
            ifname = item["ifname"]
            seen.add(ifname)
            live = live_map.get(ifname)
            merged.append(
                {
                    **item,
                    "live_state": live["state"] if live else "DOWN",
                    "live_ipv4": live["ipv4"] if live else [],
                    "live_mac": live["mac"] if live else "",
                    "managed": True,
                }
            )

        # Also display any manually created VLANs in the kernel
        for ifname, live in live_map.items():
            if ifname in seen:
                continue
            merged.append(
                {
                    "ifname": ifname,
                    "parent_interface": live["parent_interface"],
                    "vlan_id": live["vlan_id"],
                    "name": "Detectada no sistema",
                    "address": live["ipv4"][0] if live["ipv4"] else None,
                    "allow_internet": False,
                    "isolate_internal": False,
                    "live_state": live["state"],
                    "live_ipv4": live["ipv4"],
                    "live_mac": live["mac"],
                    "managed": False,
                }
            )

        merged.sort(key=lambda x: (str(x.get("parent_interface") or ""), int(x.get("vlan_id") or 0)))

        return {
            "vlans": merged,
            "parent_interfaces": parent_candidates,
            "default_parent": next(
                (p["name"] for p in parent_candidates if p.get("role") == "LAN"),
                parent_candidates[0]["name"] if parent_candidates else None,
            ),
        }

    # --- Debian /etc/network/interfaces.d/99-fw-vlans ---

    def render_debian_vlans(self, vlans: list[dict[str, Any]]) -> str:
        lines = [
            "# Gerado automaticamente pelo FW (VLANs 802.1Q)",
            "# Nao edite manualmente se gerenciar as VLANs pelo painel web.",
            "",
        ]
        for v in vlans:
            ifname = v["ifname"]
            parent = v["parent_interface"]
            label = v.get("name") or f"VLAN {v['vlan_id']}"
            lines.append(f"# {label} (ID {v['vlan_id']} em {parent})")
            lines.append(f"auto {ifname}")
            if v.get("address"):
                lines.append(f"iface {ifname} inet static")
                lines.append(f"    vlan-raw-device {parent}")
                lines.append(f"    address {v['address']}")
            else:
                lines.append(f"iface {ifname} inet manual")
                lines.append(f"    vlan-raw-device {parent}")
            lines.append("")
        return "\n".join(lines)

    def _write_debian_vlans_file(self, vlans: list[dict[str, Any]]) -> list[str]:
        notes: list[str] = []
        try:
            if not vlans:
                if DEBIAN_VLANS_DROPIN.exists():
                    DEBIAN_VLANS_DROPIN.unlink()
                return notes
            DEBIAN_VLANS_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            DEBIAN_VLANS_DROPIN.write_text(self.render_debian_vlans(vlans), encoding="utf-8")
            notes.append(f"VLANs persistidas em {DEBIAN_VLANS_DROPIN}")

            if DEBIAN_INTERFACES_FILE.exists():
                main_text = DEBIAN_INTERFACES_FILE.read_text(encoding="utf-8")
                if "interfaces.d" not in main_text:
                    with DEBIAN_INTERFACES_FILE.open("a", encoding="utf-8") as fh:
                        fh.write("\nsource /etc/network/interfaces.d/*\n")
        except OSError as exc:
            notes.append(f"Aviso ao gravar {DEBIAN_VLANS_DROPIN}: {exc}")
        return notes

    # --- Firewall rules sync for VLANs ---

    def _remove_vlan_managed_rules(self) -> None:
        data = self.firewall.list_table("filter")
        for chain in data["chains"]:
            matching = [
                r["num"]
                for r in chain["rules"]
                if (r.get("comment") or "").startswith("fw-vlan-")
            ]
            for num in sorted(matching, reverse=True):
                try:
                    self.firewall._exec_iptables("filter", ["-D", chain["name"], str(num)])
                except IptablesError:
                    pass

    def sync_firewall_rules(self, actor: str = "system") -> list[str]:
        with self._lock:
            vlans = self.load_vlans()
            zones_cfg = self.zones.load_config()
            ports_by_role = {
                p["role"]: p["interface"]
                for p in zones_cfg.get("ports", [])
                if p.get("interface")
            }
            wan_ifaces = [ports_by_role[r] for r in ("WAN1", "WAN2") if r in ports_by_role]
            internal_ifaces = [ports_by_role[r] for r in ("LAN", "LAN_BACKUP") if r in ports_by_role]
            all_vlan_ifaces = [v["ifname"] for v in vlans]
            all_internal = list(dict.fromkeys([*internal_ifaces, *all_vlan_ifaces]))

            self._remove_vlan_managed_rules()
            executed: list[str] = []

            if not vlans:
                return executed

            # 1. Isolation rules FIRST (inserted at top or appended in deterministic order)
            # We insert isolation DROP rules right after ESTABLISHED if present, or at position 1.
            # Appending ESTABLISHED + DROP isolation + ACCEPT internet in clean order:
            for v in vlans:
                if not v.get("isolate_internal"):
                    continue
                vif = v["ifname"]
                vid = v["vlan_id"]
                others = [iface for iface in all_internal if iface != vif]
                for other in others:
                    # Block new/forwarded traffic from isolated VLAN to other internal zones
                    drop_out = [
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        vif,
                        "-o",
                        other,
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-vlan-{vid}-iso-{other}",
                        "-j",
                        "DROP",
                    ]
                    self.firewall._exec_iptables("filter", drop_out)
                    executed.append(f"iptables -t filter {' '.join(drop_out)}")

            # Ensure ESTABLISHED,RELATED sits above isolation drops so replies work properly
            existing_fwd = self.firewall._get_rule_specs("filter").get("FORWARD", [])
            if not any("ESTABLISHED" in s and "-j ACCEPT" in s for s in existing_fwd):
                est = [
                    "-I",
                    "FORWARD",
                    "1",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-m",
                    "comment",
                    "--comment",
                    "fw-vlan-established",
                    "-j",
                    "ACCEPT",
                ]
                self.firewall._exec_iptables("filter", est)
                executed.append(f"iptables -t filter {' '.join(est)}")

            # 2. Outbound internet rules (VLAN -> WAN1 / WAN2)
            for v in vlans:
                if not v.get("allow_internet") or not wan_ifaces:
                    continue
                vif = v["ifname"]
                vid = v["vlan_id"]
                cidr = None
                if v.get("address"):
                    try:
                        cidr = str(ipaddress.IPv4Interface(v["address"]).network)
                    except ValueError:
                        cidr = None
                for wan_if in wan_ifaces:
                    fwd = ["-A", "FORWARD", "-i", vif, "-o", wan_if]
                    if cidr:
                        fwd.extend(["-s", cidr])
                    fwd.extend(
                        [
                            "-m",
                            "comment",
                            "--comment",
                            f"fw-vlan-{vid}-inet-{wan_if}",
                            "-j",
                            "ACCEPT",
                        ]
                    )
                    self.firewall._exec_iptables("filter", fwd)
                    executed.append(f"iptables -t filter {' '.join(fwd)}")

            if executed:
                self.firewall.log_audit(
                    actor,
                    "sync_vlan_rules",
                    f"{len(executed)} regras sincronizadas para {len(vlans)} VLAN(s)",
                    table="filter",
                )
            return executed

    # --- CRUD ---

    def create_vlan(self, req: VlanCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            live_ifaces = {i["name"] for i in self.network.get_interfaces()}
            if req.parent_interface not in live_ifaces:
                raise VlanError(
                    f"Interface pai '{req.parent_interface}' não encontrada no servidor."
                )

            ifname = build_vlan_ifname(req.parent_interface, req.vlan_id)
            self._ensure_8021q_module()

            # Bring parent up and create 802.1Q VLAN interface
            self._run([self.settings.ip_bin, "link", "set", req.parent_interface, "up"])
            if ifname not in live_ifaces:
                res = self._run(
                    [
                        self.settings.ip_bin,
                        "link",
                        "add",
                        "link",
                        req.parent_interface,
                        "name",
                        ifname,
                        "type",
                        "vlan",
                        "id",
                        str(req.vlan_id),
                    ]
                )
                if res.returncode != 0:
                    err_text = (res.stderr or "").strip()
                    if "not supported" in err_text.lower():
                        raise VlanError(
                            f"Kernel atual não suporta VLAN 802.1Q ({err_text}). "
                            "Em um servidor/VM Debian, carregue o módulo com: sudo modprobe 8021q"
                        )
                    raise VlanError(
                        err_text
                        or f"Falha ao criar interface VLAN {ifname} (verifique suporte a 8021q no kernel)."
                    )

            self._run([self.settings.ip_bin, "link", "set", ifname, "up"])

            if req.address:
                self._run([self.settings.ip_bin, "-4", "addr", "flush", "dev", ifname])
                res_ip = self._run([self.settings.ip_bin, "addr", "add", req.address, "dev", ifname])
                if res_ip.returncode != 0:
                    raise VlanError(res_ip.stderr.strip() or f"Falha ao aplicar IP {req.address} em {ifname}.")

            vlans = [v for v in self.load_vlans() if v["ifname"] != ifname]
            record = {
                "ifname": ifname,
                "parent_interface": req.parent_interface,
                "vlan_id": req.vlan_id,
                "name": req.name or f"VLAN {req.vlan_id}",
                "address": req.address,
                "allow_internet": req.allow_internet,
                "isolate_internal": req.isolate_internal,
            }
            vlans.append(record)
            self.save_vlans(vlans)
            notes = self._write_debian_vlans_file(vlans)

            fw_cmds: list[str] = []
            if req.apply_firewall_rules:
                try:
                    self.network.set_ip_forward(True)
                except Exception:
                    pass
                fw_cmds = self.sync_firewall_rules(actor=actor)

            self.firewall.log_audit(
                actor,
                "create_vlan",
                f"{ifname} (ID {req.vlan_id}, IP={req.address or 'L2'}, "
                f"inet={req.allow_internet}, isolada={req.isolate_internal})",
            )

            return {
                "vlan": record,
                "notes": notes,
                "firewall_commands": fw_cmds,
                "status": self.list_status(),
            }

    def delete_vlan(self, ifname: str, actor: str) -> dict[str, Any]:
        with self._lock:
            cleaned = ifname.strip()
            vlans = self.load_vlans()
            live_vlans = self._get_live_vlans()
            if cleaned not in live_vlans and not any(v["ifname"] == cleaned for v in vlans):
                raise VlanError(f"VLAN '{cleaned}' não encontrada.")

            if cleaned in live_vlans:
                res = self._run([self.settings.ip_bin, "link", "delete", cleaned])
                if res.returncode != 0:
                    raise VlanError(res.stderr.strip() or f"Falha ao remover interface '{cleaned}'.")

            remaining = [v for v in vlans if v["ifname"] != cleaned]
            self.save_vlans(remaining)
            self._write_debian_vlans_file(remaining)
            self.sync_firewall_rules(actor=actor)

            self.firewall.log_audit(actor, "delete_vlan", f"Interface VLAN {cleaned} removida")
            return {"deleted": cleaned, "status": self.list_status()}
