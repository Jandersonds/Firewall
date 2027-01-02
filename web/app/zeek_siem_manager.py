"""Zeek Passive Network Forensics & Native SIEM Forwarder (Graylog GELF + Wazuh Syslog JSON)."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager

HOST_SAFE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
IFACE_SAFE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,20}$")

DEFAULT_ZEEK_SIEM_CONFIG: dict[str, Any] = {
    "zeek_enabled": False,
    "zeek_interface": "eth0",
    "zeek_log_dir": "/opt/zeek/logs/current",
    "siem_enabled": False,
    "siem_format": "gelf",  # "gelf" (Graylog) | "syslog_json" (Wazuh / Rsyslog)
    "siem_protocol": "udp",  # "udp" | "tcp"
    "siem_host": "",
    "siem_port": 12201,
    "siem_sources": ["audit", "suricata", "crowdsec", "zeek", "dnsbl"],
}


class ZeekSiemError(RuntimeError):
    """Raised when Zeek or SIEM configuration fails validation."""


def parse_zeek_json_logs(lines: list[str], log_type: str = "conn", limit: int = 120, search: str = "") -> list[dict[str, Any]]:
    q = (search or "").strip().lower()
    out: list[dict[str, Any]] = []
    for raw in reversed(lines):
        line = raw.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts = ev.get("ts")
        ts_str = ""
        if isinstance(ts, (int, float)):
            ts_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        elif ts:
            ts_str = str(ts)[:19]

        src = str(ev.get("id.orig_h") or ev.get("src") or "")
        dst = str(ev.get("id.resp_h") or ev.get("dst") or "")
        dport = ev.get("id.resp_p")
        proto = str(ev.get("proto") or log_type.upper())

        if log_type == "conn":
            detail = f"{ev.get('service', '—')} · {ev.get('conn_state', '—')} · {ev.get('orig_bytes', 0)}/{ev.get('resp_bytes', 0)}B"
        elif log_type == "dns":
            detail = f"{ev.get('query', '—')} ({ev.get('qtype_name', '—')}) → {ev.get('rcode_name', '—')}"
        elif log_type == "ssl":
            detail = f"SNI: {ev.get('server_name', '—')} · {ev.get('version', '—')} · {ev.get('validation_status', '—')}"
        elif log_type == "http":
            detail = f"{ev.get('method', 'GET')} {ev.get('host', '')}{ev.get('uri', '')} → {ev.get('status_code', '—')}"
        elif log_type == "notice":
            detail = f"{ev.get('note', '—')}: {ev.get('msg', '')}"
        else:
            detail = json.dumps(ev, ensure_ascii=False)[:140]

        item = {
            "log_type": log_type,
            "timestamp": ts_str,
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": dport,
            "proto": proto,
            "detail": detail,
        }
        if q:
            hay = f"{src} {dst} {dport} {proto} {detail}".lower()
            if q not in hay:
                continue
        out.append(item)
        if len(out) >= limit:
            break
    return out


def format_siem_payload(event: dict[str, Any], fmt: str = "gelf", hostname: str = "fw") -> bytes:
    """Format an event dict into GELF 1.1 (Graylog) or RFC 5424 Syslog JSON (Wazuh)."""
    msg_short = str(event.get("message") or "FW NGFW Event")[:200]
    level = int(event.get("severity", 6) or 6)
    if fmt == "gelf":
        doc = {
            "version": "1.1",
            "host": hostname,
            "short_message": msg_short,
            "timestamp": time.time(),
            "level": level,
            "_fw_source": str(event.get("source") or "fw"),
            "_fw_category": str(event.get("category") or "security"),
            "_fw_actor": str(event.get("actor") or ""),
            "_fw_src_ip": str(event.get("src_ip") or ""),
        }
        return json.dumps(doc, ensure_ascii=False).encode("utf-8")
    # Syslog JSON (Wazuh / Rsyslog)
    pri = 134 if level >= 6 else 132 if level >= 4 else 130
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "appliance": "fw-ngfw",
        "source": str(event.get("source") or "fw"),
        "category": str(event.get("category") or "security"),
        "message": msg_short,
        "severity": level,
        "src_ip": str(event.get("src_ip") or ""),
    }
    line = f"<{pri}>1 {ts} {hostname} fw-ngfw - - - {json.dumps(payload, ensure_ascii=False)}\n"
    return line.encode("utf-8")


def send_siem_event(cfg: dict[str, Any], event: dict[str, Any], hostname: str = "fw") -> dict[str, Any]:
    host = (cfg.get("siem_host") or "").strip()
    port = int(cfg.get("siem_port") or 12201)
    proto = str(cfg.get("siem_protocol") or "udp").lower()
    fmt = str(cfg.get("siem_format") or "gelf").lower()
    if not host or not HOST_SAFE_RE.match(host):
        raise ZeekSiemError("Host SIEM inválido.")
    if not (1 <= port <= 65535):
        raise ZeekSiemError("Porta SIEM inválida.")

    payload = format_siem_payload(event, fmt=fmt, hostname=hostname)
    t0 = time.time()
    try:
        if proto == "tcp":
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(payload + (b"\0" if fmt == "gelf" else b""))
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(4)
                sock.sendto(payload, (host, port))
        ms = round((time.time() - t0) * 1000, 1)
        return {"ok": True, "latency_ms": ms, "bytes": len(payload), "format": fmt, "protocol": proto, "target": f"{host}:{port}"}
    except OSError as exc:
        return {"ok": False, "error": str(exc), "target": f"{host}:{port}"}


class ZeekSiemManager:
    def __init__(self, settings: Settings, firewall: NftablesManager, zones_manager: Optional[Any] = None):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.config_file = settings.data_dir / "zeek_siem.json"
        self.local_zeek_file = settings.data_dir / "zeek" / "local-fw.zeek"
        self._lock = threading.RLock()

    def _run(self, args: list[str], timeout: int = 10) -> subprocess.CompletedProcess[str]:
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

    def _find_zeek_bin(self) -> Optional[str]:
        for cand in (shutil.which("zeek"), "/opt/zeek/bin/zeek", "/usr/bin/zeek"):
            if cand and Path(cand).exists():
                return cand
        return None

    def detect(self) -> dict[str, Any]:
        zbin = self._find_zeek_bin()
        zver = ""
        if zbin:
            res = self._run([zbin, "--version"], timeout=5)
            zver = ((res.stdout or res.stderr).splitlines() or [""])[0].strip()[:80]
        wazuh_installed = Path("/var/ossec/bin/wazuh-control").exists() or bool(shutil.which("wazuh-control"))
        return {
            "zeek_installed": bool(zbin),
            "zeek_version": zver,
            "zeek_service_state": self._svc_state("zeek"),
            "zeek_helper_exists": Path("/usr/local/bin/fw-install-zeek.sh").exists(),
            "wazuh_agent_installed": wazuh_installed,
            "wazuh_agent_state": self._svc_state("wazuh-agent") if wazuh_installed else "unavailable",
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_ZEEK_SIEM_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_ZEEK_SIEM_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def render_local_zeek(self, cfg: dict[str, Any]) -> str:
        return f"""# Gerado automaticamente pelo FW v8.0 (Zeek Passive Forensics — JSON Logs)
@load policy/tuning/json-logs.zeek
@load protocols/conn/known-hosts
@load protocols/conn/known-services
@load protocols/ssl/known-certs
@load protocols/ssl/validate-certs
@load policy/protocols/ssl/log-hostcerts-only.zeek
@load policy/frameworks/files/hash-all-files.zeek

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
# Interface monitorada passivamente: {cfg.get('zeek_interface') or 'eth0'}
"""

    def update_settings(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            if "zeek_enabled" in payload:
                cfg["zeek_enabled"] = bool(payload["zeek_enabled"])
            if "zeek_interface" in payload and payload["zeek_interface"]:
                ifc = str(payload["zeek_interface"]).strip()
                if not IFACE_SAFE_RE.match(ifc):
                    raise ZeekSiemError(f"Interface Zeek inválida: '{ifc}'")
                cfg["zeek_interface"] = ifc
            if "siem_enabled" in payload:
                cfg["siem_enabled"] = bool(payload["siem_enabled"])
            if "siem_format" in payload and payload["siem_format"] in ("gelf", "syslog_json"):
                cfg["siem_format"] = payload["siem_format"]
            if "siem_protocol" in payload and payload["siem_protocol"] in ("udp", "tcp"):
                cfg["siem_protocol"] = payload["siem_protocol"]
            if "siem_host" in payload:
                h = str(payload["siem_host"] or "").strip()
                if h and not HOST_SAFE_RE.match(h):
                    raise ZeekSiemError(f"Host SIEM inválido: '{h}'")
                cfg["siem_host"] = h
            if "siem_port" in payload:
                p = int(payload["siem_port"])
                if not (1 <= p <= 65535):
                    raise ZeekSiemError("Porta SIEM deve estar entre 1 e 65535.")
                cfg["siem_port"] = p
            if "siem_sources" in payload and isinstance(payload["siem_sources"], list):
                valid = {"audit", "iptables", "suricata", "crowdsec", "zeek", "dnsbl"}
                cfg["siem_sources"] = [s for s in payload["siem_sources"] if s in valid]

            self.save_config(cfg)
            self.local_zeek_file.parent.mkdir(parents=True, exist_ok=True)
            self.local_zeek_file.write_text(self.render_local_zeek(cfg), encoding="utf-8")
            self.firewall.log_audit(
                actor,
                "zeek_siem_settings",
                f"zeek={'on' if cfg['zeek_enabled'] else 'off'}({cfg['zeek_interface']}) · "
                f"siem={'on' if cfg['siem_enabled'] else 'off'}({cfg['siem_format']}://{cfg['siem_host']}:{cfg['siem_port']})",
            )
            return {"status": self.get_status()}

    def test_siem(self, actor: str) -> dict[str, Any]:
        cfg = self.load_config()
        hostname = socket.gethostname()[:32]
        res = send_siem_event(
            cfg,
            {
                "source": "fw_test",
                "category": "diagnostics",
                "severity": 6,
                "actor": actor,
                "message": f"FW v8.0 SIEM test event enviado por {actor} ({cfg['siem_format']}/{cfg['siem_protocol']})",
            },
            hostname=hostname,
        )
        self.firewall.log_audit(actor, "siem_test", f"target={cfg.get('siem_host')}:{cfg.get('siem_port')} ok={res.get('ok')}")
        return res

    def get_zeek_logs(self, log_type: str = "conn", limit: int = 120, search: str = "") -> dict[str, Any]:
        if log_type not in ("conn", "dns", "ssl", "http", "notice"):
            raise ZeekSiemError("Tipo de log Zeek inválido.")
        cfg = self.load_config()
        log_dir = Path(cfg.get("zeek_log_dir") or "/opt/zeek/logs/current")
        log_file = log_dir / f"{log_type}.log"
        lines: list[str] = []
        if log_file.exists():
            try:
                lines = log_file.read_text(encoding="utf-8", errors="ignore").splitlines()[-1500:]
            except OSError:
                lines = []
        entries = parse_zeek_json_logs(lines, log_type=log_type, limit=limit, search=search)
        src_counts = Counter(e["src_ip"] for e in entries if e.get("src_ip"))
        return {
            "log_type": log_type,
            "file_exists": log_file.exists(),
            "entries": entries,
            "total": len(entries),
            "top_sources": [{"ip": ip, "count": c} for ip, c in src_counts.most_common(5)],
        }

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        det = self.detect()
        log_dir = Path(cfg.get("zeek_log_dir") or "/opt/zeek/logs/current")
        available_logs = [lt for lt in ("conn", "dns", "ssl", "http", "notice") if (log_dir / f"{lt}.log").exists()]
        sample_payload = format_siem_payload(
            {
                "source": "suricata",
                "category": "exploit",
                "severity": 2,
                "src_ip": "198.51.100.42",
                "message": "Exemplo de evento enviado ao Graylog / Wazuh pelo FW v8.0",
            },
            fmt=cfg.get("siem_format") or "gelf",
            hostname=os.uname().nodename if hasattr(os, "uname") else "fw",
        ).decode("utf-8", errors="ignore")
        return {
            "config": cfg,
            "system": det,
            "available_logs": available_logs,
            "local_zeek": self.render_local_zeek(cfg),
            "sample_siem_payload": sample_payload,
        }
