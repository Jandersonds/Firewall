"""QoS & Traffic Shaping manager using Linux tc (HTB + fq_codel/CAKE)."""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import uuid
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager
from .models import QosRuleCreate, QosSettingsUpdate

DEFAULT_QOS_CONFIG: dict[str, Any] = {
    "enabled": False,
    "wan_interface": None,
    "lan_interface": None,
    "total_download_mbps": 100.0,
    "total_upload_mbps": 50.0,
    "qdisc": "fq_codel",
    "voip_priority": True,
    "rules": [],
}

PRIORITY_LABELS: dict[int, str] = {
    1: "Crítica / VoIP",
    2: "Alta / Corporativo",
    3: "Padrão",
    4: "Baixa / Downloads",
}


class QosError(RuntimeError):
    """Raised when a QoS operation fails."""


def _mbps_to_kbit(mbps: float) -> int:
    return max(64, int(round(float(mbps) * 1000)))


class QosManager:
    def __init__(
        self,
        settings: Settings,
        firewall: NftablesManager,
        zones_manager: Optional[Any] = None,
    ):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.config_file = settings.data_dir / "qos.json"
        self._lock = threading.RLock()

    def _run(self, args: list[str], timeout: int = 8) -> subprocess.CompletedProcess[str]:
        _eng = getattr(self.firewall, 'engine_client', None)
        if _eng is not None:
            from .rpc_bridge import run_via_engine
            return run_via_engine(_eng, args, timeout=timeout)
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

    def has_tc(self) -> bool:
        return shutil.which("tc") is not None

    def _infer_interfaces(self, cfg: dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
        wan_if = cfg.get("wan_interface")
        lan_if = cfg.get("lan_interface")
        if (not wan_if or not lan_if) and self.zones:
            try:
                zcfg = self.zones.load_config()
                for p in zcfg.get("ports", []):
                    if p.get("role") == "WAN1" and p.get("interface") and not wan_if:
                        wan_if = p["interface"]
                    elif p.get("role") == "LAN" and p.get("interface") and not lan_if:
                        lan_if = p["interface"]
            except Exception:
                pass
        return wan_if, lan_if

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_QOS_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        cfg.update(stored)
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    def build_tc_commands(self, cfg: dict[str, Any]) -> list[list[str]]:
        """Generate ordered tc commands (HTB + fq_codel/cake) for upload (WAN) and download (LAN)."""
        wan_if, lan_if = self._infer_interfaces(cfg)
        cmds: list[list[str]] = []

        if not cfg.get("enabled"):
            for iface in {i for i in (wan_if, lan_if) if i}:
                cmds.append(["tc", "qdisc", "del", "dev", iface, "root"])
            return cmds

        qdisc = cfg.get("qdisc", "fq_codel")
        if qdisc not in ("fq_codel", "cake"):
            qdisc = "fq_codel"

        total_dl_kbit = _mbps_to_kbit(cfg.get("total_download_mbps", 100.0))
        total_ul_kbit = _mbps_to_kbit(cfg.get("total_upload_mbps", 50.0))
        active_rules = [r for r in cfg.get("rules", []) if r.get("enabled", True)]

        def _append_interface_plan(iface: str, total_kbit: int, match_dir: str) -> None:
            cmds.append(["tc", "qdisc", "del", "dev", iface, "root"])
            # Pure anti-bufferbloat CAKE when there are no per-host rules
            if qdisc == "cake" and not active_rules and not cfg.get("voip_priority", True):
                cmds.append(["tc", "qdisc", "replace", "dev", iface, "root", "cake", "bandwidth", f"{total_kbit}kbit", "diffserv4"])
                return

            cmds.append(["tc", "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "30"])
            cmds.append([
                "tc", "class", "add", "dev", iface, "parent", "1:", "classid", "1:1",
                "htb", "rate", f"{total_kbit}kbit", "ceil", f"{total_kbit}kbit",
            ])

            # Default best-effort class
            def_rate = max(64, int(total_kbit * 0.4))
            cmds.append([
                "tc", "class", "add", "dev", iface, "parent", "1:1", "classid", "1:30",
                "htb", "rate", f"{def_rate}kbit", "ceil", f"{total_kbit}kbit", "prio", "3",
            ])
            cmds.append(["tc", "qdisc", "add", "dev", iface, "parent", "1:30", "handle", "30:", qdisc])

            # Optional VoIP / Real-time priority class (DSCP EF + SIP/RTP)
            if cfg.get("voip_priority", True):
                voip_rate = max(128, int(total_kbit * 0.25))
                cmds.append([
                    "tc", "class", "add", "dev", iface, "parent", "1:1", "classid", "1:10",
                    "htb", "rate", f"{voip_rate}kbit", "ceil", f"{total_kbit}kbit", "prio", "1",
                ])
                cmds.append(["tc", "qdisc", "add", "dev", iface, "parent", "1:10", "handle", "10:", qdisc])
                # DSCP EF (0xb8 TOS) and SIP ports 5060/5061
                cmds.append([
                    "tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:0", "prio", "1",
                    "u32", "match", "ip", "tos", "0xb8", "0xfc", "flowid", "1:10",
                ])
                cmds.append([
                    "tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:0", "prio", "1",
                    "u32", "match", "ip", "protocol", "17", "0xff", "match", "ip", "dport", "5060", "0xffff", "flowid", "1:10",
                ])
                cmds.append([
                    "tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:0", "prio", "1",
                    "u32", "match", "ip", "protocol", "17", "0xff", "match", "ip", "sport", "5060", "0xffff", "flowid", "1:10",
                ])

            # Per-host / per-subnet HTB classes
            for idx, rule in enumerate(active_rules[:60]):
                class_minor = 100 + idx
                rate_mbps = rule["download_mbps"] if match_dir == "dst" else rule["upload_mbps"]
                ceil_kbit = min(total_kbit, _mbps_to_kbit(rate_mbps))
                pct = max(5, min(100, int(rule.get("guaranteed_pct", 30))))
                rate_kbit = max(64, int(ceil_kbit * (pct / 100.0)))
                prio = max(1, min(4, int(rule.get("priority", 3))))
                cidr = rule["target_cidr"]

                cmds.append([
                    "tc", "class", "add", "dev", iface, "parent", "1:1", "classid", f"1:{class_minor}",
                    "htb", "rate", f"{rate_kbit}kbit", "ceil", f"{ceil_kbit}kbit", "prio", str(prio),
                ])
                cmds.append([
                    "tc", "qdisc", "add", "dev", iface, "parent", f"1:{class_minor}",
                    "handle", f"{class_minor}:", qdisc,
                ])
                cmds.append([
                    "tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:0", "prio", str(prio),
                    "u32", "match", "ip", match_dir, cidr, "flowid", f"1:{class_minor}",
                ])

        if wan_if:
            _append_interface_plan(wan_if, total_ul_kbit, "src")
        if lan_if and lan_if != wan_if:
            _append_interface_plan(lan_if, total_dl_kbit, "dst")
        return cmds

    def apply_tc(self, cfg: dict[str, Any]) -> tuple[list[str], list[str]]:
        cmds = self.build_tc_commands(cfg)
        executed: list[str] = []
        warnings: list[str] = []
        if not self.has_tc():
            warnings.append("Utilitário 'tc' (iproute2) não encontrado neste ambiente.")
            return executed, warnings

        for cmd in cmds:
            res = self._run(cmd, timeout=8)
            cmd_str = " ".join(cmd)
            if res.returncode == 0:
                executed.append(cmd_str)
            elif cmd[:3] == ["tc", "qdisc", "del"]:
                # Ignore "No such file or directory" when removing absent qdisc
                continue
            else:
                warnings.append(f"Aviso ao executar '{cmd_str}': {res.stderr.strip()}")
        return executed, warnings

    def update_settings(self, req: QosSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            payload = req.model_dump()
            normalized_rules: list[dict[str, Any]] = []
            for r in payload.get("rules", []):
                if not r.get("id"):
                    r["id"] = uuid.uuid4().hex[:10]
                normalized_rules.append(r)
            payload["rules"] = normalized_rules
            self.save_config(payload)
            executed, warnings = self.apply_tc(payload)
            self.firewall.log_audit(
                actor,
                "qos_settings",
                f"QoS={'ativo' if req.enabled else 'inativo'} · {req.qdisc} · DL={req.total_download_mbps}M UL={req.total_upload_mbps}M · regras={len(normalized_rules)}",
            )
            return {
                "executed": executed,
                "warnings": warnings,
                "status": self.get_status(),
            }

    def upsert_rule(self, rule: QosRuleCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            rid = rule.id or uuid.uuid4().hex[:10]
            data = rule.model_dump()
            data["id"] = rid
            rules = [r for r in cfg.get("rules", []) if r.get("id") != rid]
            rules.append(data)
            cfg["rules"] = rules
            self.save_config(cfg)
            executed, warnings = ([], [])
            if cfg.get("enabled"):
                executed, warnings = self.apply_tc(cfg)
            self.firewall.log_audit(actor, "qos_rule", f"{rule.name} ({rule.target_cidr}) DL={rule.download_mbps}M UL={rule.upload_mbps}M")
            return {"rule": data, "executed": executed, "warnings": warnings, "status": self.get_status()}

    def delete_rule(self, rule_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            before = len(cfg.get("rules", []))
            cfg["rules"] = [r for r in cfg.get("rules", []) if r.get("id") != rule_id]
            if len(cfg["rules"]) == before:
                raise QosError(f"Regra QoS '{rule_id}' não encontrada.")
            self.save_config(cfg)
            if cfg.get("enabled"):
                self.apply_tc(cfg)
            self.firewall.log_audit(actor, "qos_rule_delete", f"Regra {rule_id} removida")
            return {"deleted": rule_id, "status": self.get_status()}

    def _read_qdisc_stats(self, iface: Optional[str]) -> str:
        if not iface or not self.has_tc():
            return ""
        res = self._run(["tc", "-s", "qdisc", "show", "dev", iface], timeout=5)
        return res.stdout.strip() if res.returncode == 0 else ""

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            wan_if, lan_if = self._infer_interfaces(cfg)
            preview = [" ".join(c) for c in self.build_tc_commands(cfg)]
            return {
                "config": cfg,
                "effective_wan": wan_if,
                "effective_lan": lan_if,
                "priority_labels": PRIORITY_LABELS,
                "tc_available": self.has_tc(),
                "command_preview": preview[:40],
                "live_stats": {
                    "wan": self._read_qdisc_stats(wan_if),
                    "lan": self._read_qdisc_stats(lan_if) if lan_if != wan_if else "",
                },
            }
