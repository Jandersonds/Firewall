"""System health telemetry, SQLite persistent history, service watchdog, alerts, and network diagnostics."""

from __future__ import annotations

import json
import os
import shutil
import smtplib
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager
from .models import AlertSettingsUpdate, DiagRequest

DEFAULT_ALERT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "watchdog_enabled": True,
    "watchdog_interval_seconds": 60,
    "cpu_threshold_pct": 90,
    "ram_threshold_pct": 90,
    "disk_threshold_pct": 90,
    "conntrack_threshold_pct": 85,
    "notify_wan_failover": True,
    "notify_ips_ban": True,
    "notify_watchdog_restart": True,
    "webhook_url": None,
    "telegram_bot_token": None,
    "telegram_chat_id": None,
    "smtp_host": None,
    "smtp_port": 587,
    "smtp_user": None,
    "smtp_password": None,
    "smtp_from": None,
    "smtp_to": None,
    "smtp_tls": True,
}

RETENTION_SECONDS = 7 * 24 * 3600  # 7 days
ALERT_COOLDOWN_SECONDS = 300


class SystemMonitor:
    def __init__(
        self,
        settings: Settings,
        firewall: NftablesManager,
        proxy_manager: Optional[Any] = None,
        dhcp_manager: Optional[Any] = None,
        access_control_manager: Optional[Any] = None,
        vpn_manager: Optional[Any] = None,
        traffic_monitor: Optional[Any] = None,
        engine_client: Optional[Any] = None,
    ):
        self.settings = settings
        self.firewall = firewall
        self.proxy = proxy_manager
        self.dhcp = dhcp_manager
        self.access_control = access_control_manager
        self.vpn = vpn_manager
        self.traffic = traffic_monitor
        self._explicit_engine = engine_client

        self.config_file = settings.data_dir / "alerts.json"
        self.db_file = settings.data_dir / "telemetry.db"
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._prev_cpu: Optional[tuple[int, int]] = None
        self._alert_cooldowns: dict[str, float] = {}
        self._init_db()

    @property
    def _engine(self) -> Optional[Any]:
        return self._explicit_engine if self._explicit_engine is not None else getattr(self.firewall, "engine_client", None)

    # --- SQLite setup ---

    def _connect(self) -> sqlite3.Connection:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_file), timeout=8)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS metrics_history (
                        ts INTEGER PRIMARY KEY,
                        cpu_pct REAL NOT NULL,
                        ram_pct REAL NOT NULL,
                        disk_pct REAL NOT NULL,
                        conntrack_pct REAL NOT NULL,
                        wan_rx_bps REAL NOT NULL DEFAULT 0,
                        wan_tx_bps REAL NOT NULL DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        title TEXT NOT NULL,
                        message TEXT NOT NULL,
                        channels TEXT NOT NULL,
                        status TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
        except Exception:
            pass

    # --- Config ---

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_ALERT_CONFIG))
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
            tmp = self.config_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.replace(self.config_file)

    def public_config(self, cfg: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        data = cfg if cfg is not None else self.load_config()
        out = dict(data)
        out["has_telegram_token"] = bool(out.get("telegram_bot_token"))
        out["has_smtp_password"] = bool(out.get("smtp_password"))
        out["telegram_bot_token"] = ""
        out["smtp_password"] = ""
        return out

    def update_config(self, req: AlertSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            current = self.load_config()
            updated = req.model_dump()
            # Keep existing secrets when UI sends blank strings
            if not updated.get("telegram_bot_token"):
                updated["telegram_bot_token"] = current.get("telegram_bot_token")
            if not updated.get("smtp_password"):
                updated["smtp_password"] = current.get("smtp_password")
            self.save_config(updated)
            self.firewall.log_audit(
                actor,
                "alerts_settings",
                f"Alertas={'ativo' if req.enabled else 'inativo'} · Watchdog={'ativo' if req.watchdog_enabled else 'inativo'}",
            )
            return self.public_config(updated)

    # --- Live health readers ---

    def _read_cpu_pct(self) -> float:
        stat_path = Path("/proc/stat")
        if not stat_path.exists():
            return 0.0
        try:
            first = stat_path.read_text(encoding="utf-8").splitlines()[0].split()
            vals = [int(x) for x in first[1:8]]
            total = sum(vals)
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            if self._prev_cpu is None:
                self._prev_cpu = (total, idle)
                return 0.0
            dt = total - self._prev_cpu[0]
            di = idle - self._prev_cpu[1]
            self._prev_cpu = (total, idle)
            if dt <= 0:
                return 0.0
            return round(max(0.0, min(100.0, (1.0 - (di / dt)) * 100.0)), 1)
        except Exception:
            return 0.0

    def _read_memory(self) -> dict[str, Any]:
        meminfo = Path("/proc/meminfo")
        if not meminfo.exists():
            return {"total_mb": 0, "used_mb": 0, "available_mb": 0, "pct": 0.0}
        values: dict[str, int] = {}
        try:
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    num = parts[1].strip().split()[0]
                    if num.isdigit():
                        values[parts[0].strip()] = int(num)
            total_kb = values.get("MemTotal", 0)
            avail_kb = values.get("MemAvailable", values.get("MemFree", 0))
            used_kb = max(0, total_kb - avail_kb)
            pct = round((used_kb / total_kb) * 100.0, 1) if total_kb > 0 else 0.0
            return {
                "total_mb": round(total_kb / 1024),
                "used_mb": round(used_kb / 1024),
                "available_mb": round(avail_kb / 1024),
                "pct": pct,
            }
        except Exception:
            return {"total_mb": 0, "used_mb": 0, "available_mb": 0, "pct": 0.0}

    def _read_disk(self) -> dict[str, Any]:
        try:
            usage = shutil.disk_usage("/")
            pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
            return {
                "total_gb": round(usage.total / (1024**3), 1),
                "used_gb": round(usage.used / (1024**3), 1),
                "free_gb": round(usage.free / (1024**3), 1),
                "pct": pct,
            }
        except Exception:
            return {"total_gb": 0, "used_gb": 0, "free_gb": 0, "pct": 0.0}

    def _read_conntrack(self) -> dict[str, Any]:
        count_p = Path("/proc/sys/net/netfilter/nf_conntrack_count")
        max_p = Path("/proc/sys/net/netfilter/nf_conntrack_max")
        try:
            count = int(count_p.read_text(encoding="utf-8").strip()) if count_p.exists() else 0
            limit = int(max_p.read_text(encoding="utf-8").strip()) if max_p.exists() else 0
            pct = round((count / limit) * 100.0, 1) if limit > 0 else 0.0
            return {"count": count, "max": limit, "pct": pct, "available": count_p.exists()}
        except Exception:
            return {"count": 0, "max": 0, "pct": 0.0, "available": False}

    def _read_uptime_and_load(self) -> dict[str, Any]:
        uptime_s = 0
        load_avg = [0.0, 0.0, 0.0]
        try:
            up_p = Path("/proc/uptime")
            if up_p.exists():
                uptime_s = int(float(up_p.read_text(encoding="utf-8").split()[0]))
            la_p = Path("/proc/loadavg")
            if la_p.exists():
                parts = la_p.read_text(encoding="utf-8").split()[:3]
                load_avg = [float(x) for x in parts]
        except Exception:
            pass
        return {"uptime_seconds": uptime_s, "load_avg": load_avg, "cpu_count": os.cpu_count() or 1}

    def _read_temperature_c(self) -> Optional[float]:
        for path in sorted(Path("/sys/class/thermal").glob("thermal_zone*/temp")):
            try:
                raw = int(path.read_text(encoding="utf-8").strip())
                if 0 < raw < 150_000:
                    return round(raw / 1000.0, 1)
            except Exception:
                continue
        return None

    def _service_status(self, unit: str) -> str:
        if not shutil.which("systemctl"):
            return "unavailable"
        try:
            res = subprocess.run(
                ["systemctl", "is-active", unit],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            state = (res.stdout or "").strip().splitlines()[0].strip().lower() if (res.stdout or "").strip() else ""
            if state in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
                return state
            err = (res.stderr or "").lower()
            if "system has not been booted with systemd" in err or "failed to connect to bus" in err:
                return "unavailable"
            return "inactive"
        except Exception:
            return "unavailable"

    def get_services_status(self) -> list[dict[str, Any]]:
        wg_if = "wg0"
        if self.vpn:
            try:
                wg_if = self.vpn.load_config().get("interface", "wg0")
            except Exception:
                pass
        services = [
            ("fw", "Painel FW (API/Web)"),
            ("squid", "Proxy / Inspeção SNI (Squid)"),
            ("dnsmasq", "DHCP / Filtro DNS (dnsmasq)"),
            ("suricata", "IDS/IPS Suricata"),
            ("crowdsec", "CrowdSec Engine"),
            ("crowdsec-firewall-bouncer", "CrowdSec Bouncer"),
            ("zeek", "Zeek NSM (Forense)"),
            ("wazuh-agent", "Wazuh Agent"),
            (f"wg-quick@{wg_if}", f"VPN WireGuard ({wg_if})"),
        ]
        out = []
        for unit, label in services:
            st = self._service_status(unit)
            if unit == "fw" and st in ("unknown", "unavailable"):
                st = "active"
            out.append({"unit": unit, "label": label, "state": st})
        return out

    def get_health(self) -> dict[str, Any]:
        if self._engine is not None:
            try:
                snap = self._engine.call("get_telemetry_snapshot", {"window_seconds": 60}, timeout=4.0)
                h = dict((snap or {}).get("health") or {})
                svcs = (snap or {}).get("services") or {}
                svc_list = [{"unit": k, "label": k, "state": v} for k, v in svcs.items()] if isinstance(svcs, dict) else []
                if h:
                    h.setdefault("temperature_c", None)
                    h.setdefault("uptime_seconds", 0)
                    h.setdefault("load_1m", 0.0)
                    h.setdefault("load_5m", 0.0)
                    h.setdefault("load_15m", 0.0)
                    h["tls_enabled"] = self.settings.tls_enabled
                    h["services"] = svc_list
                    h["source"] = "fw-engine-ringbuffer"
                    return h
            except Exception:
                pass
        cpu = self._read_cpu_pct()
        mem = self._read_memory()
        disk = self._read_disk()
        ct = self._read_conntrack()
        ul = self._read_uptime_and_load()
        return {
            "cpu_pct": cpu,
            "memory": mem,
            "disk": disk,
            "conntrack": ct,
            "temperature_c": self._read_temperature_c(),
            **ul,
            "tls_enabled": self.settings.tls_enabled,
            "services": self.get_services_status(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # --- SQLite History ---

    def _record_sample(self, health: dict[str, Any]) -> None:
        wan_rx = 0.0
        wan_tx = 0.0
        if self.traffic:
            try:
                tdata = self.traffic.get_dashboard_data(window_seconds=60)
                total = tdata.get("wan_total", {})
                wan_rx = float(total.get("current_rx_bps", 0.0) or 0.0)
                wan_tx = float(total.get("current_tx_bps", 0.0) or 0.0)
            except Exception:
                pass

        now_ts = int(time.time())
        cutoff = now_ts - RETENTION_SECONDS
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO metrics_history
                    (ts, cpu_pct, ram_pct, disk_pct, conntrack_pct, wan_rx_bps, wan_tx_bps)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        float(health["cpu_pct"]),
                        float(health["memory"]["pct"]),
                        float(health["disk"]["pct"]),
                        float(health["conntrack"]["pct"]),
                        wan_rx,
                        wan_tx,
                    ),
                )
                conn.execute("DELETE FROM metrics_history WHERE ts < ?", (cutoff,))
                conn.commit()
        except Exception:
            pass

    def get_history(self, hours: int = 24) -> dict[str, Any]:
        hours = max(1, min(168, int(hours)))
        if self._engine is not None:
            try:
                return dict(self._engine.call("get_telemetry_history", {"hours": hours}, timeout=6.0))
            except Exception:
                pass
        cutoff = int(time.time()) - (hours * 3600)
        samples: list[dict[str, Any]] = []
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT ts, cpu_pct, ram_pct, disk_pct, conntrack_pct, wan_rx_bps, wan_tx_bps "
                    "FROM metrics_history WHERE ts >= ? ORDER BY ts ASC LIMIT 600",
                    (cutoff,),
                ).fetchall()
                samples = [dict(r) for r in rows]
        except Exception:
            pass
        return {"hours": hours, "samples": samples}

    def get_alerts_log(self, limit: int = 60) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, ts, kind, title, message, channels, status "
                    "FROM alerts_log ORDER BY id DESC LIMIT ?",
                    (max(1, min(200, int(limit))),),
                ).fetchall()
                return [dict(r) for r in rows]
        except Exception:
            return []

    # --- Alerting ---

    def _log_alert(self, kind: str, title: str, message: str, channels: list[str], status_str: str) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO alerts_log (ts, kind, title, message, channels, status) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        datetime.now(timezone.utc).isoformat(),
                        kind,
                        title[:120],
                        message[:600],
                        ",".join(channels) or "log",
                        status_str,
                    ),
                )
                conn.execute("DELETE FROM alerts_log WHERE id NOT IN (SELECT id FROM alerts_log ORDER BY id DESC LIMIT 500)")
                conn.commit()
        except Exception:
            pass

    def dispatch_alert(self, kind: str, title: str, message: str, force: bool = False) -> dict[str, Any]:
        cfg = self.load_config()
        if not force and not cfg.get("enabled"):
            self._log_alert(kind, title, message, ["log"], "recorded")
            return {"sent": False, "channels": [], "reason": "Alertas externos desativados"}

        if not force:
            if kind == "wan_failover" and not cfg.get("notify_wan_failover", True):
                return {"sent": False, "channels": []}
            if kind == "ips_ban" and not cfg.get("notify_ips_ban", True):
                return {"sent": False, "channels": []}
            if kind == "watchdog" and not cfg.get("notify_watchdog_restart", True):
                return {"sent": False, "channels": []}

            cd_key = f"{kind}:{title}"
            now = time.monotonic()
            with self._lock:
                last = self._alert_cooldowns.get(cd_key, 0.0)
                if now - last < ALERT_COOLDOWN_SECONDS:
                    return {"sent": False, "channels": [], "reason": "cooldown"}
                self._alert_cooldowns[cd_key] = now

        hostname = socket.gethostname()
        full_text = f"[FW {hostname}] {title}\n{message}"
        channels_ok: list[str] = []
        errors: list[str] = []

        # 1. Webhook
        webhook_url = (cfg.get("webhook_url") or "").strip()
        if webhook_url:
            try:
                payload = json.dumps({
                    "source": "fw",
                    "hostname": hostname,
                    "kind": kind,
                    "title": title,
                    "message": message,
                    "text": full_text,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }).encode("utf-8")
                req = urllib.request.Request(
                    webhook_url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "FW-Alerts/3.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8):
                    channels_ok.append("webhook")
            except Exception as exc:
                errors.append(f"webhook: {exc}")

        # 2. Telegram Bot
        tg_token = (cfg.get("telegram_bot_token") or "").strip()
        tg_chat = (cfg.get("telegram_chat_id") or "").strip()
        if tg_token and tg_chat:
            try:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                payload = json.dumps({"chat_id": tg_chat, "text": full_text}).encode("utf-8")
                req = urllib.request.Request(
                    tg_url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8):
                    channels_ok.append("telegram")
            except Exception as exc:
                errors.append(f"telegram: {exc}")

        # 3. SMTP Email
        smtp_host = (cfg.get("smtp_host") or "").strip()
        smtp_to = (cfg.get("smtp_to") or "").strip()
        if smtp_host and smtp_to:
            try:
                msg = EmailMessage()
                msg["Subject"] = f"[FW {hostname}] {title}"
                msg["From"] = (cfg.get("smtp_from") or cfg.get("smtp_user") or f"fw@{hostname}").strip()
                msg["To"] = smtp_to
                msg.set_content(full_text)
                with smtplib.SMTP(smtp_host, int(cfg.get("smtp_port", 587)), timeout=10) as smtp:
                    if cfg.get("smtp_tls", True):
                        smtp.starttls()
                    if cfg.get("smtp_user") and cfg.get("smtp_password"):
                        smtp.login(str(cfg["smtp_user"]), str(cfg["smtp_password"]))
                    smtp.send_message(msg)
                channels_ok.append("smtp")
            except Exception as exc:
                errors.append(f"smtp: {exc}")

        status_str = "sent" if channels_ok else ("error" if errors else "no_channel")
        self._log_alert(kind, title, message if not errors else f"{message} | Erros: {'; '.join(errors)}", channels_ok, status_str)
        return {"sent": bool(channels_ok), "channels": channels_ok, "errors": errors}

    # --- Watchdog ---

    def run_watchdog_once(self) -> list[dict[str, Any]]:
        if not shutil.which("systemctl"):
            return []
        actions: list[dict[str, Any]] = []
        checks: list[tuple[str, bool]] = []
        if self.proxy:
            try:
                checks.append(("squid", bool(self.proxy.load_config().get("enabled"))))
            except Exception:
                pass
        if self.dhcp and self.access_control:
            try:
                d_cfg = self.dhcp.load_config()
                a_cfg = self.access_control.load_config()
                any_pool = any(p.get("enabled") for p in d_cfg.get("pools", []))
                checks.append(("dnsmasq", bool(any_pool or a_cfg.get("dns_filter_enabled"))))
            except Exception:
                pass

        if getattr(self, "ids_engines", None):
            try:
                ic = self.ids_engines.load_config()
                bins = self.ids_engines.detect_binaries()
                if bins.get("suricata_installed"):
                    checks.append(("suricata", bool(ic.get("suricata_enabled"))))
            except Exception:
                pass

        for unit, should_run in checks:
            if not should_run:
                continue
            st = self._service_status(unit)
            if st != "active":
                res = subprocess.run(["systemctl", "restart", unit], capture_output=True, text=True, timeout=30, check=False)
                ok = res.returncode == 0
                detail = f"Serviço '{unit}' estava '{st}' — reinício automático {'concluído' if ok else 'falhou'}."
                self.firewall.log_audit("watchdog", "service_restart", detail, status="ok" if ok else "error")
                self.dispatch_alert("watchdog", f"Watchdog reiniciou {unit}", detail)
                actions.append({"unit": unit, "previous_state": st, "restarted": ok})
        return actions

    def _check_thresholds(self, health: dict[str, Any], cfg: dict[str, Any]) -> None:
        if health["cpu_pct"] >= cfg.get("cpu_threshold_pct", 90):
            self.dispatch_alert("threshold_cpu", "CPU acima do limite", f"Uso atual: {health['cpu_pct']}%")
        if health["memory"]["pct"] >= cfg.get("ram_threshold_pct", 90):
            self.dispatch_alert("threshold_ram", "RAM acima do limite", f"Uso atual: {health['memory']['pct']}%")
        if health["disk"]["pct"] >= cfg.get("disk_threshold_pct", 90):
            self.dispatch_alert("threshold_disk", "Disco acima do limite", f"Uso atual: {health['disk']['pct']}%")
        if health["conntrack"]["available"] and health["conntrack"]["pct"] >= cfg.get("conntrack_threshold_pct", 85):
            self.dispatch_alert("threshold_conntrack", "Tabela Conntrack quase cheia", f"Uso atual: {health['conntrack']['pct']}% ({health['conntrack']['count']}/{health['conntrack']['max']})")

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="fw-system-monitor")
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                cfg = self.load_config()
                health = self.get_health()
                self._record_sample(health)
                if cfg.get("enabled"):
                    self._check_thresholds(health, cfg)
                if cfg.get("watchdog_enabled", True):
                    self.run_watchdog_once()
                interval = max(15, int(cfg.get("watchdog_interval_seconds", 60)))
            except Exception:
                interval = 60
            self._stop_event.wait(interval)

    # --- Safe Network Diagnostics Toolbox ---

    def run_diagnostic(self, req: DiagRequest) -> dict[str, Any]:
        started = time.monotonic()
        tool = req.tool
        target = req.target

        if self._engine is not None and tool in ("ping", "traceroute", "dns"):
            try:
                if tool == "ping":
                    return dict(self._engine.call("run_diagnostic_ping", {"target": target, "count": int(req.count)}, timeout=25.0))
                if tool == "traceroute":
                    return dict(self._engine.call("run_diagnostic_traceroute", {"target": target, "max_hops": 15}, timeout=30.0))
                return dict(self._engine.call("run_diagnostic_dns", {"target": target}, timeout=15.0))
            except Exception as exc:
                return {"ok": False, "tool": tool, "target": target, "output": str(exc), "elapsed_ms": int((time.monotonic() - started) * 1000)}

        if tool == "ping":
            cmd = ["ping", "-c", str(req.count), "-W", "2", target]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=14, check=False)
                out = (res.stdout or "") + (res.stderr or "")
                ok = res.returncode == 0
            except FileNotFoundError:
                ok, out = False, "Utilitário 'ping' não encontrado."
            except subprocess.TimeoutExpired:
                ok, out = False, "Tempo limite excedido no ping."
        elif tool == "traceroute":
            binary = shutil.which("traceroute") or shutil.which("tracepath")
            if not binary:
                return {"ok": False, "tool": tool, "target": target, "output": "Instale 'traceroute' ou 'iputils-tracepath' no servidor.", "elapsed_ms": 0}
            cmd = [binary, "-m", "15", target] if "traceroute" in binary else [binary, "-m", "15", target]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
                out = (res.stdout or "") + (res.stderr or "")
                ok = res.returncode == 0
            except subprocess.TimeoutExpired:
                ok, out = False, "Tempo limite excedido no traceroute."
        elif tool == "dns":
            if shutil.which("dig"):
                try:
                    res = subprocess.run(["dig", "+short", "+time=3", "+tries=1", target], capture_output=True, text=True, timeout=8, check=False)
                    out = (res.stdout or "").strip() or (res.stderr or "Sem resposta DNS.").strip()
                    ok = res.returncode == 0 and bool(res.stdout.strip())
                except subprocess.TimeoutExpired:
                    ok, out = False, "Tempo limite excedido na consulta DNS."
            else:
                try:
                    infos = socket.getaddrinfo(target, None)
                    ips = sorted({i[4][0] for i in infos})
                    ok, out = True, "\n".join(ips) if ips else "Nenhum endereço encontrado."
                except socket.gaierror as exc:
                    ok, out = False, f"Falha na resolução DNS: {exc}"
        elif tool == "tcp_port":
            if not req.port:
                return {"ok": False, "tool": tool, "target": target, "output": "Informe a porta TCP (1-65535).", "elapsed_ms": 0}
            try:
                with socket.create_connection((target, req.port), timeout=4):
                    ok = True
                    out = f"Conexão TCP para {target}:{req.port} ABERTA (sucesso)."
            except OSError as exc:
                ok = False
                out = f"Porta TCP {target}:{req.port} FECHADA/INALCANÇÁVEL ({exc})."
        else:
            ok, out = False, "Ferramenta desconhecida."

        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        return {"ok": ok, "tool": tool, "target": target, "port": req.port, "output": out.strip(), "elapsed_ms": elapsed_ms}
