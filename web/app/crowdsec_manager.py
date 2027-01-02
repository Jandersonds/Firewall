"""CrowdSec Collaborative Threat Intelligence & Firewall Bouncer Manager."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from .config import Settings
from .nftables_manager import NftablesManager

DURATION_RE = re.compile(r"^\d{1,5}[smhd]$")
REASON_SAFE_RE = re.compile(r"^[A-Za-z0-9._:/\- ]{2,80}$")

DEFAULT_CROWDSEC_CONFIG: dict[str, Any] = {
    "enabled": False,
    "acquire_suricata": True,
    "acquire_ssh": True,
    "acquire_squid": False,
    "default_ban_duration": "4h",
}


class CrowdSecError(RuntimeError):
    """Raised when a CrowdSec operation fails validation."""


def validate_ip_target(target: str) -> str:
    s = (target or "").strip()
    if not s:
        raise CrowdSecError("IP ou CIDR inválido.")
    try:
        if "/" in s:
            return str(ipaddress.ip_network(s, strict=False))
        return str(ipaddress.ip_address(s))
    except ValueError as exc:
        raise CrowdSecError(f"IP/CIDR inválido: '{target}'") from exc


def parse_cscli_decisions(stdout: str) -> list[dict[str, Any]]:
    """Parse `cscli decisions list -o json` output safely."""
    raw = (stdout or "").strip()
    if not raw or raw == "null":
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []

    out: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        # CrowdSec wraps decisions inside alerts list
        decisions = entry.get("decisions") or [entry]
        for d in decisions:
            if not isinstance(d, dict) or not d.get("value"):
                continue
            out.append({
                "id": d.get("id") or entry.get("id"),
                "value": str(d.get("value") or ""),
                "type": str(d.get("type") or "ban"),
                "scope": str(d.get("scope") or "Ip"),
                "origin": str(d.get("origin") or entry.get("source", {}).get("scope") or "cscli"),
                "scenario": str(d.get("scenario") or entry.get("scenario") or "manual"),
                "duration": str(d.get("duration") or "—"),
                "created_at": str(entry.get("created_at") or ""),
            })
    return out[:200]


def parse_cscli_collections(stdout: str) -> list[dict[str, Any]]:
    raw = (stdout or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    cols = data.get("collections") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    out: list[dict[str, Any]] = []
    for c in cols or []:
        if not isinstance(c, dict):
            continue
        out.append({
            "name": str(c.get("name") or ""),
            "status": str(c.get("status") or ""),
            "version": str(c.get("local_version") or c.get("version") or ""),
            "description": str(c.get("description") or "")[:120],
        })
    return out


class CrowdSecManager:
    def __init__(self, settings: Settings, firewall: NftablesManager):
        self.settings = settings
        self.firewall = firewall
        self.config_file = settings.data_dir / "crowdsec.json"
        self.acquis_preview_file = settings.data_dir / "crowdsec" / "fw-ngfw.yaml"
        self.acquis_system_file = Path("/etc/crowdsec/acquis.d/fw-ngfw.yaml")
        self._lock = threading.RLock()

    def _run(self, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
        _eng = getattr(self.firewall, 'engine_client', None)
        if _eng is not None:
            from .rpc_bridge import run_via_engine
            return run_via_engine(_eng, args, timeout=timeout)
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))

    def _svc_state(self, unit: str) -> str:
        if not shutil.which("systemctl"):
            return "unavailable"
        res = self._run(["systemctl", "is-active", unit], timeout=4)
        st = (res.stdout or "").strip().splitlines()[0].lower() if (res.stdout or "").strip() else ""
        return st if st in ("active", "inactive", "failed", "activating") else "unavailable"

    def detect(self) -> dict[str, Any]:
        cs_bin = shutil.which("crowdsec")
        cscli_bin = shutil.which("cscli")
        bouncer_bin = shutil.which("crowdsec-firewall-bouncer")
        ver = ""
        if cscli_bin:
            res = self._run([cscli_bin, "version"], timeout=5)
            ver = ((res.stdout or res.stderr).splitlines() or [""])[0].strip()[:80]
        bouncer_mode = "nftables"
        bouncer_cfg = Path("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")
        if bouncer_cfg.exists():
            try:
                if "mode: iptables" in bouncer_cfg.read_text(encoding="utf-8", errors="ignore"):
                    bouncer_mode = "iptables (legado)"
            except OSError:
                pass
        return {
            "engine_installed": bool(cs_bin),
            "cscli_installed": bool(cscli_bin),
            "bouncer_installed": bool(bouncer_bin),
            "bouncer_mode": bouncer_mode,
            "bouncer_package": "crowdsec-firewall-bouncer-nftables",
            "version": ver,
            "engine_state": self._svc_state("crowdsec"),
            "bouncer_state": self._svc_state("crowdsec-firewall-bouncer"),
            "helper_exists": Path("/usr/local/bin/fw-install-crowdsec.sh").exists(),
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_CROWDSEC_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_CROWDSEC_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def render_acquis_yaml(self, cfg: dict[str, Any]) -> str:
        blocks: list[str] = ["# Gerado automaticamente pelo FW v8.0 (CrowdSec Acquisition)"]
        if cfg.get("acquire_suricata", True):
            blocks.append(
                "---\nfilenames:\n  - /var/log/suricata/eve.json\nlabels:\n  type: suricata"
            )
        if cfg.get("acquire_ssh", True):
            blocks.append(
                "---\nsource: journalctl\njournalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog"
            )
        if cfg.get("acquire_squid", False):
            blocks.append(
                "---\nfilenames:\n  - /var/log/squid/access.log\nlabels:\n  type: squid"
            )
        return "\n".join(blocks) + "\n"

    def update_settings(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            for k in ("enabled", "acquire_suricata", "acquire_ssh", "acquire_squid"):
                if k in payload:
                    cfg[k] = bool(payload[k])
            if "default_ban_duration" in payload:
                dur = str(payload["default_ban_duration"]).strip()
                if not DURATION_RE.match(dur):
                    raise CrowdSecError("Duração inválida (use ex: 1h, 4h, 24h, 7d).")
                cfg["default_ban_duration"] = dur
            self.save_config(cfg)

            yaml_text = self.render_acquis_yaml(cfg)
            self.acquis_preview_file.parent.mkdir(parents=True, exist_ok=True)
            self.acquis_preview_file.write_text(yaml_text, encoding="utf-8")
            notes: list[str] = []
            eng = getattr(self.firewall, "engine_client", None)
            if eng is not None:
                try:
                    eng.call("write_crowdsec_acquis", {"content": yaml_text, "restart_service": False})
                    notes.append("acquis.d/fw-ngfw.yaml atualizado via fw-engine.")
                except Exception as exc:
                    notes.append(f"Aviso acquis.d via fw-engine: {exc}")
            elif Path("/etc/crowdsec/acquis.d").exists():
                try:
                    self.acquis_system_file.write_text(yaml_text, encoding="utf-8")
                    notes.append("acquis.d/fw-ngfw.yaml atualizado.")
                except OSError as exc:
                    notes.append(f"Aviso acquis.d: {exc}")
            det = self.detect()
            if det["engine_installed"] and shutil.which("systemctl"):
                cmd = "restart" if cfg["enabled"] else "stop"
                res = self._run(["systemctl", cmd, "crowdsec"], timeout=20)
                notes.append(f"crowdsec {cmd}: {'OK' if res.returncode == 0 else 'aviso'}.")
            else:
                notes.append("Execute sudo /usr/local/bin/fw-install-crowdsec.sh para instalar CrowdSec 1.8.x + bouncer.")
            self.firewall.log_audit(actor, "crowdsec_settings", f"enabled={cfg['enabled']} · suri={cfg['acquire_suricata']}")
            return {"notes": notes, "status": self.get_status()}

    def add_decision(self, target: str, duration: str, reason: str, actor: str) -> dict[str, Any]:
        ip_val = validate_ip_target(target)
        dur = (duration or "4h").strip()
        if not DURATION_RE.match(dur):
            raise CrowdSecError("Duração inválida (use ex: 30m, 4h, 24h, 7d).")
        clean_reason = (reason or "FW manual ban").strip()
        if not REASON_SAFE_RE.match(clean_reason):
            clean_reason = "FW manual ban"
        if not shutil.which("cscli"):
            raise CrowdSecError("CrowdSec (cscli) não está instalado neste host.")
        res = self._run(["cscli", "decisions", "add", "--ip", ip_val, "--duration", dur, "--reason", clean_reason], timeout=12)
        if res.returncode != 0:
            raise CrowdSecError((res.stderr or res.stdout or "Falha ao adicionar banimento CrowdSec.").strip()[:200])
        if getattr(self, "xdp_manager", None) is not None:
            self.xdp_manager.sync_single_ban("add", ip_val, source_tag="crowdsec")
        self.firewall.log_audit(actor, "crowdsec_ban", f"{ip_val} por {dur}: {clean_reason}")
        return {"ok": True, "status": self.get_status()}

    def delete_decision(self, target: str, actor: str) -> dict[str, Any]:
        ip_val = validate_ip_target(target)
        if not shutil.which("cscli"):
            raise CrowdSecError("CrowdSec (cscli) não está instalado neste host.")
        res = self._run(["cscli", "decisions", "delete", "--ip", ip_val], timeout=12)
        if res.returncode != 0:
            raise CrowdSecError((res.stderr or res.stdout or "Falha ao remover decisão CrowdSec.").strip()[:200])
        if getattr(self, "xdp_manager", None) is not None:
            self.xdp_manager.sync_single_ban("delete", ip_val, source_tag="crowdsec")
        self.firewall.log_audit(actor, "crowdsec_unban", ip_val)
        return {"ok": True, "status": self.get_status()}

    def hub_update(self, actor: str) -> dict[str, Any]:
        if not shutil.which("cscli"):
            return {"ok": False, "output": "CrowdSec (cscli) não está instalado neste host."}
        r1 = self._run(["cscli", "hub", "update"], timeout=45)
        r2 = self._run(["cscli", "hub", "upgrade"], timeout=60)
        ok = r1.returncode == 0 and r2.returncode == 0
        self.firewall.log_audit(actor, "crowdsec_hub_update", "OK" if ok else "erro")
        return {"ok": ok, "output": ((r1.stdout or "") + "\n" + (r2.stdout or "") + (r2.stderr or "")).strip()[-1800:]}

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        det = self.detect()
        decisions: list[dict[str, Any]] = []
        collections: list[dict[str, Any]] = []
        if det["cscli_installed"]:
            d_res = self._run(["cscli", "decisions", "list", "-o", "json"], timeout=8)
            if d_res.returncode == 0:
                decisions = parse_cscli_decisions(d_res.stdout)
            c_res = self._run(["cscli", "collections", "list", "-o", "json"], timeout=8)
            if c_res.returncode == 0:
                collections = parse_cscli_collections(c_res.stdout)
        return {
            "config": cfg,
            "system": det,
            "decisions": decisions,
            "decisions_count": len(decisions),
            "collections": collections,
            "acquis_yaml": self.render_acquis_yaml(cfg),
        }
