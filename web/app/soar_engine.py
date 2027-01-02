"""FW v8.0 Phase 4 — Autonomous Local SOAR Correlation Engine (Suricata + Zeek -> XDP / nftables Quarantine)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import re
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NFT_FAMILY, TABLE_MAP, NftablesError, NftablesManager
from .xdp_manager import XDP_MAP_BL_HASH, update_xdp_entry_direct

LOG = logging.getLogger("fw.soar")

SET_QUARANTINE = "quarantine_v4"
SET_BANLIST = "ips_banlist"

DEFAULT_SOAR_CONFIG: dict[str, Any] = {
    "enabled": False,
    "dry_run": True,
    "eve_path": "/var/log/suricata/eve.json",
    "zeek_logs_dir": "/opt/zeek/logs/current",
    "whitelist_cidrs": ["127.0.0.0/8", "10.10.20.1/32", "10.10.30.1/32"],
    "pb_dns_tunnel_enabled": True,
    "dns_query_len_threshold": 75,
    "dns_entropy_threshold": 3.6,
    "dns_hits_threshold": 5,
    "pb_c2_beacon_enabled": True,
    "beacon_min_hits": 8,
    "pb_exploit_xdp_enabled": True,
    "exploit_min_severity": 1,
    "ssh_bruteforce_hits": 3,
    "pb_exfil_enabled": True,
    "exfil_mb_threshold": 250,
    "exfil_offhours_multiplier": 0.4,
    "business_hours": "08:00-19:00",
    "quarantine_ttl_minutes": 60,
    "auto_quarantine_exfil": False,
}

_TIME_WIN_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")
_SUSPICIOUS_NOTICE_RE = re.compile(r"(dns|tunnel|c2|beacon|malware|ransom|exfil|scan|ssh::bruteforce|exploit)", re.IGNORECASE)
_SSH_EXPLOIT_SIG_RE = re.compile(r"(ssh|brute|login|auth|exploit|sqli|sql injection|log4shell|shellshock|rce|jndi)", re.IGNORECASE)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) to spot encoded DNS tunneling labels."""
    s = (text or "").strip().lower()
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def is_private_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
        return ip.version == 4 and any(ip in n for n in _RFC1918_NETS)
    except ValueError:
        return False


def is_public_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
        if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return False
        return not any(ip in n for n in _RFC1918_NETS)
    except ValueError:
        return False


def is_ip_whitelisted(ip_str: str, whitelist_cidrs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return True
    if ip.is_loopback:
        return True
    for raw in whitelist_cidrs:
        try:
            if ip in ipaddress.ip_network(str(raw).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def progressive_ttl_minutes(hit_count: int) -> tuple[int, str]:
    """Escalating TTL for repeat offenders: 30m -> 2h -> 24h -> 7d."""
    if hit_count <= 1:
        return 30, "30m"
    if hit_count == 2:
        return 120, "2h"
    if hit_count == 3:
        return 1440, "24h"
    return 10080, "7d"


def is_business_hours(dt: datetime, window: str = "08:00-19:00") -> bool:
    m = _TIME_WIN_RE.match((window or "08:00-19:00").strip())
    if not m:
        return True
    if dt.weekday() >= 5:
        return False
    cur_min = dt.hour * 60 + dt.minute
    start_min = int(m.group(1)) * 60 + int(m.group(2))
    end_min = int(m.group(3)) * 60 + int(m.group(4))
    if start_min <= end_min:
        return start_min <= cur_min <= end_min
    return cur_min >= start_min or cur_min <= end_min


def parse_suricata_eve_alert(line: str) -> Optional[dict[str, Any]]:
    raw = (line or "").strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        ev = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if ev.get("event_type") != "alert":
        return None
    al = ev.get("alert") or {}
    return {
        "source": "suricata",
        "event_type": "alert",
        "timestamp": str(ev.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        "src_ip": str(ev.get("src_ip") or ""),
        "dst_ip": str(ev.get("dest_ip") or ""),
        "dst_port": int(ev.get("dest_port") or 0),
        "severity": int(al.get("severity") or 3),
        "sid": int(al.get("signature_id") or 0),
        "signature": str(al.get("signature") or "Alerta Suricata"),
        "category": str(al.get("category") or ""),
    }


def parse_zeek_log_line(log_type: str, line: str) -> Optional[dict[str, Any]]:
    """Parse JSON-formatted Zeek log lines (notice, conn, dns, ssl)."""
    raw = (line or "").strip()
    if not raw or raw.startswith("#") or not raw.startswith("{"):
        return None
    try:
        ev = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(ev, dict):
        return None
    src_ip = str(ev.get("id.orig_h") or ev.get("src") or "")
    dst_ip = str(ev.get("id.resp_h") or ev.get("dst") or "")
    dst_port = int(ev.get("id.resp_p") or ev.get("p") or 0)
    return {
        "source": "zeek",
        "event_type": log_type,
        "ts": float(ev.get("ts") or time.time()),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "query": str(ev.get("query") or ""),
        "note": str(ev.get("note") or ""),
        "msg": str(ev.get("msg") or ""),
        "orig_bytes": int(ev.get("orig_bytes") or 0) if str(ev.get("orig_bytes", "0")).isdigit() else 0,
        "server_name": str(ev.get("server_name") or ""),
    }


def _detect_beacon_interval(timestamps: list[float], min_hits: int) -> Optional[tuple[float, float]]:
    """Detect periodic C2 beaconing when inter-arrival stddev / mean (CV) < 0.18."""
    if len(timestamps) < min_hits:
        return None
    ordered = sorted(timestamps)[-max(min_hits, 12):]
    deltas = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered)) if ordered[i] > ordered[i - 1]]
    if len(deltas) < max(5, min_hits - 2):
        return None
    mean = sum(deltas) / len(deltas)
    if mean < 2.0 or mean > 3600.0:
        return None
    var = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    std = math.sqrt(var)
    cv = std / mean
    if cv <= 0.18:
        return round(mean, 2), round(cv, 3)
    return None


class SoarEngine:
    """Thread-safe + asyncio-driven SOAR correlation engine living inside fw-engine (root)."""

    def __init__(self, settings: Settings, nft: NftablesManager):
        self.settings = settings
        self.nft = nft
        self.config_file = settings.data_dir / "soar.json"
        self.state_file = settings.data_dir / "soar_state.json"
        self._lock = threading.RLock()

        # Rolling correlation state
        self._dns_suspects: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=60))
        self._conn_times: dict[tuple[str, str, int], deque[float]] = defaultdict(lambda: deque(maxlen=30))
        self._ssh_hits: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=40))
        self._exploit_hits: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=40))
        self._upload_bytes: dict[str, deque[tuple[float, int]]] = defaultdict(lambda: deque(maxlen=500))
        self._offender_counts: dict[str, int] = defaultdict(int)
        self._file_offsets: dict[str, tuple[int, int]] = {}  # path -> (inode, offset)

        # Persisted telemetry / incidents
        self._incidents: deque[dict[str, Any]] = deque(maxlen=200)
        self._quarantined: dict[str, dict[str, Any]] = {}
        self._xdp_bans: dict[str, dict[str, Any]] = {}
        self._events_processed: int = 0
        self._incidents_total: int = 0
        self._xdp_bans_total: int = 0
        self._load_state()

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_SOAR_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_SOAR_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            st = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(st, dict):
                for inc in (st.get("incidents") or [])[-200:]:
                    self._incidents.append(inc)
                self._quarantined = dict(st.get("quarantined") or {})
                self._xdp_bans = dict(st.get("xdp_bans") or {})
                self._events_processed = int(st.get("events_processed") or 0)
                self._incidents_total = int(st.get("incidents_total") or 0)
                self._xdp_bans_total = int(st.get("xdp_bans_total") or 0)
        except (OSError, json.JSONDecodeError):
            pass

    def _save_state(self) -> None:
        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(".tmp")
            payload = {
                "incidents": list(self._incidents),
                "quarantined": self._quarantined,
                "xdp_bans": self._xdp_bans,
                "events_processed": self._events_processed,
                "incidents_total": self._incidents_total,
                "xdp_bans_total": self._xdp_bans_total,
            }
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            tmp.replace(self.state_file)
        except OSError:
            pass

    def _ensure_quarantine_rules(self) -> None:
        """Ensure native nftables INPUT/FORWARD rules drop traffic from @quarantine_v4."""
        try:
            self.nft.ensure_base_tables()
            tf = TABLE_MAP["filter"]
            data = self.nft.list_table("filter")
            existing_comments = {
                str(r.get("comment") or "")
                for ch in (data.get("chains") or [])
                for r in (ch.get("rules") or [])
            }
            cmds: list[str] = []
            for chain in ("INPUT", "FORWARD"):
                cm = f"fw-soar-quarantine-{chain.lower()}"
                if cm not in existing_comments:
                    cmds.append(f'insert rule {NFT_FAMILY} {tf} {chain} ip saddr @{SET_QUARANTINE} counter drop comment "{cm}"')
            if cmds:
                self.nft.exec_rule_batch(cmds)
        except NftablesError:
            pass

    def _record_incident(
        self,
        playbook: str,
        severity: str,
        source: str,
        target_ip: str,
        action: str,
        detail: str,
        dry_run: bool,
        simulated: bool = False,
        ttl_str: str = "",
    ) -> dict[str, Any]:
        inc = {
            "id": f"soar-{int(time.time() * 1000)}-{self._incidents_total + 1}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "playbook": playbook,
            "severity": severity,
            "source": source,
            "target_ip": target_ip,
            "action": action,
            "ttl": ttl_str,
            "detail": detail[:280],
            "dry_run": bool(dry_run),
            "simulated": bool(simulated),
        }
        self._incidents.appendleft(inc)
        self._incidents_total += 1
        self._save_state()
        try:
            self.nft.log_audit("soar-engine", f"soar_{playbook}", f"{target_ip} -> {action} ({'dry-run' if dry_run else 'enforced'}): {detail[:100]}")
        except Exception:
            pass
        return inc

    def _apply_quarantine(self, host_ip: str, cfg: dict[str, Any], playbook: str, reason: str, source: str, simulated: bool = False) -> dict[str, Any]:
        dry = bool(cfg.get("dry_run", True)) or simulated
        ttl_min = max(5, min(10080, int(cfg.get("quarantine_ttl_minutes") or 60)))
        ttl_str = f"{ttl_min}m"
        action = "would_quarantine" if dry else "quarantine_v4"

        if not dry:
            self._ensure_quarantine_rules()
            try:
                self.nft.add_set_element(SET_QUARANTINE, host_ip, timeout=ttl_str)
            except NftablesError as exc:
                LOG.warning("SOAR quarantine nft add failed for %s: %s", host_ip, exc)
            self._quarantined[host_ip] = {
                "ip": host_ip,
                "reason": reason[:160],
                "playbook": playbook,
                "ttl": ttl_str,
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
            }
        return self._record_incident(playbook, "critical", source, host_ip, action, reason, dry_run=dry, simulated=simulated, ttl_str=ttl_str)

    def _apply_xdp_progressive_ban(self, attacker_ip: str, cfg: dict[str, Any], playbook: str, reason: str, source: str, simulated: bool = False) -> dict[str, Any]:
        dry = bool(cfg.get("dry_run", True)) or simulated
        self._offender_counts[attacker_ip] += 1
        hit_n = self._offender_counts[attacker_ip]
        _ttl_min, ttl_str = progressive_ttl_minutes(hit_n)
        action = "would_xdp_ban" if dry else ("xdp_drop+nft_ban" if XDP_MAP_BL_HASH.exists() else "nft_ban")

        if not dry:
            try:
                self.nft.add_set_element(SET_BANLIST, attacker_ip, timeout=ttl_str)
            except NftablesError as exc:
                LOG.warning("SOAR nft ban failed for %s: %s", attacker_ip, exc)
            if XDP_MAP_BL_HASH.exists():
                update_xdp_entry_direct("add", attacker_ip, list_type="blacklist", source_tag="soar")
            self._xdp_bans[attacker_ip] = {
                "ip": attacker_ip,
                "reason": reason[:160],
                "hits": hit_n,
                "ttl": ttl_str,
                "xdp_enforced": XDP_MAP_BL_HASH.exists(),
                "banned_at": datetime.now(timezone.utc).isoformat(),
            }
            self._xdp_bans_total += 1
        return self._record_incident(playbook, "high", source, attacker_ip, action, f"{reason} (reincidência #{hit_n})", dry_run=dry, simulated=simulated, ttl_str=ttl_str)

    def process_event(
        self,
        event: dict[str, Any],
        cfg: Optional[dict[str, Any]] = None,
        now_ts: Optional[float] = None,
        now_dt: Optional[datetime] = None,
        simulated: bool = False,
    ) -> list[dict[str, Any]]:
        """Correlate a single normalized Suricata or Zeek event against all SOAR playbooks."""
        with self._lock:
            eff_cfg = cfg if cfg is not None else self.load_config()
            if not eff_cfg.get("enabled") and not simulated:
                return []

            now = float(now_ts if now_ts is not None else time.time())
            dt = now_dt if now_dt is not None else datetime.now(timezone.utc)
            wl = list(eff_cfg.get("whitelist_cidrs") or [])
            self._events_processed += 1
            triggered: list[dict[str, Any]] = []

            src = str(event.get("source") or "")
            etype = str(event.get("event_type") or "")
            src_ip = str(event.get("src_ip") or "").strip()
            dst_ip = str(event.get("dst_ip") or "").strip()
            dst_port = int(event.get("dst_port") or 0)

            # Playbook 1A: Zeek DNS Tunneling (long/high-entropy subdomains)
            if eff_cfg.get("pb_dns_tunnel_enabled", True) and src == "zeek" and etype == "dns":
                query = str(event.get("query") or "").strip()
                first_label = query.split(".", 1)[0] if query else ""
                ent = shannon_entropy(first_label)
                qlen_th = int(eff_cfg.get("dns_query_len_threshold") or 75)
                ent_th = float(eff_cfg.get("dns_entropy_threshold") or 3.6)
                hits_th = int(eff_cfg.get("dns_hits_threshold") or 5)
                if src_ip and (simulated or (is_private_ipv4(src_ip) and not is_ip_whitelisted(src_ip, wl))):
                    if len(query) >= qlen_th or (len(first_label) >= 24 and ent >= ent_th):
                        dq = self._dns_suspects[src_ip]
                        dq.append((now, query))
                        while dq and (now - dq[0][0]) > 120.0:
                            dq.popleft()
                        if len(dq) >= hits_th or simulated:
                            dq.clear()
                            triggered.append(
                                self._apply_quarantine(
                                    src_ip,
                                    eff_cfg,
                                    "dns_tunneling",
                                    f"DNS Tunneling detectado (len={len(query)}, entropia={ent:.2f}, amostra={query[:48]})",
                                    "zeek:dns",
                                    simulated=simulated,
                                )
                            )

            # Playbook 1B: Zeek Notice critical C2/Tunnel alerts
            if eff_cfg.get("pb_dns_tunnel_enabled", True) and src == "zeek" and etype == "notice":
                note = str(event.get("note") or "")
                msg = str(event.get("msg") or "")
                if _SUSPICIOUS_NOTICE_RE.search(f"{note} {msg}") and src_ip and (simulated or (is_private_ipv4(src_ip) and not is_ip_whitelisted(src_ip, wl))):
                    triggered.append(
                        self._apply_quarantine(
                            src_ip,
                            eff_cfg,
                            "zeek_notice_c2",
                            f"Zeek Notice crítico: {note} {msg}".strip(),
                            "zeek:notice",
                            simulated=simulated,
                        )
                    )

            # Playbook 1C: Zeek conn.log periodic C2 beaconing
            if eff_cfg.get("pb_c2_beacon_enabled", True) and src == "zeek" and etype == "conn":
                if src_ip and dst_ip and (simulated or (is_private_ipv4(src_ip) and is_public_ipv4(dst_ip) and not is_ip_whitelisted(src_ip, wl))):
                    key = (src_ip, dst_ip, dst_port)
                    dq = self._conn_times[key]
                    dq.append(float(event.get("ts") or now))
                    beacon = _detect_beacon_interval(list(dq), int(eff_cfg.get("beacon_min_hits") or 8))
                    if beacon:
                        mean_s, cv = beacon
                        dq.clear()
                        triggered.append(
                            self._apply_quarantine(
                                src_ip,
                                eff_cfg,
                                "c2_beaconing",
                                f"Beaconing C2 periódico para {dst_ip}:{dst_port} (intervalo médio {mean_s}s, CV={cv})",
                                "zeek:conn",
                                simulated=simulated,
                            )
                        )

                # Playbook 3: Statistical Upload Exfiltration anomaly
                if eff_cfg.get("pb_exfil_enabled", True):
                    ob = int(event.get("orig_bytes") or 0)
                    if ob > 0 and src_ip and (simulated or (is_private_ipv4(src_ip) and is_public_ipv4(dst_ip) and not is_ip_whitelisted(src_ip, wl))):
                        udq = self._upload_bytes[src_ip]
                        udq.append((now, ob))
                        while udq and (now - udq[0][0]) > 300.0:
                            udq.popleft()
                        total_mb = sum(b for _, b in udq) / (1024 * 1024)
                        base_mb = float(eff_cfg.get("exfil_mb_threshold") or 250)
                        offhours = not is_business_hours(dt, str(eff_cfg.get("business_hours") or "08:00-19:00"))
                        mult = float(eff_cfg.get("exfil_offhours_multiplier") or 0.4)
                        eff_th = base_mb * mult if offhours else base_mb
                        if total_mb >= eff_th:
                            udq.clear()
                            detail = f"Pico de upload de {total_mb:.1f} MB em 5m (limiar {eff_th:.1f} MB{' · fora do horário' if offhours else ''}) -> {dst_ip}"
                            if eff_cfg.get("auto_quarantine_exfil", False):
                                triggered.append(self._apply_quarantine(src_ip, eff_cfg, "exfiltration_anomaly", detail, "zeek:conn", simulated=simulated))
                            else:
                                triggered.append(
                                    self._record_incident("exfiltration_anomaly", "critical", "zeek:conn", src_ip, "alert_only", detail, dry_run=bool(eff_cfg.get("dry_run", True)), simulated=simulated)
                                )

            # Playbook 2: Suricata Exploit + SSH/Auth Brute-Force -> XDP progressive TTL ban
            if eff_cfg.get("pb_exploit_xdp_enabled", True) and src == "suricata" and etype == "alert":
                sev = int(event.get("severity") or 3)
                sig = str(event.get("signature") or "")
                cat = str(event.get("category") or "")
                if src_ip and (simulated or (not is_private_ipv4(src_ip) and not is_ip_whitelisted(src_ip, wl))):
                    is_ssh = dst_port == 22 or "ssh" in sig.lower() or "brute" in sig.lower()
                    is_exploit = sev <= int(eff_cfg.get("exploit_min_severity") or 1) or bool(_SSH_EXPLOIT_SIG_RE.search(f"{sig} {cat}"))
                    if is_ssh:
                        sdq = self._ssh_hits[src_ip]
                        sdq.append(now)
                        while sdq and (now - sdq[0]) > 180.0:
                            sdq.popleft()
                        if len(sdq) >= int(eff_cfg.get("ssh_bruteforce_hits") or 3) or simulated:
                            sdq.clear()
                            triggered.append(
                                self._apply_xdp_progressive_ban(
                                    src_ip,
                                    eff_cfg,
                                    "exploit_ssh_xdp",
                                    f"Força bruta SSH/Auth ({sig[:60]})",
                                    "suricata:eve",
                                    simulated=simulated,
                                )
                            )
                    elif is_exploit and sev <= int(eff_cfg.get("exploit_min_severity") or 1):
                        triggered.append(
                            self._apply_xdp_progressive_ban(
                                src_ip,
                                eff_cfg,
                                "exploit_ssh_xdp",
                                f"Exploit crítico SID {event.get('sid')}: {sig[:60]}",
                                "suricata:eve",
                                simulated=simulated,
                            )
                        )

            return triggered

    def release_quarantine(self, ip_str: str, actor: str) -> dict[str, Any]:
        with self._lock:
            target = str(ipaddress.ip_address(ip_str.strip()))
            self._quarantined.pop(target, None)
            try:
                self.nft.delete_set_element(SET_QUARANTINE, target)
            except NftablesError:
                pass
            self._save_state()
            self.nft.log_audit(actor, "soar_release_quarantine", f"Host {target} liberado da quarentena")
            return {"ok": True, "released": target}

    def release_xdp_ban(self, ip_str: str, actor: str) -> dict[str, Any]:
        with self._lock:
            target = str(ipaddress.ip_address(ip_str.strip()))
            self._xdp_bans.pop(target, None)
            try:
                self.nft.delete_set_element(SET_BANLIST, target)
            except NftablesError:
                pass
            if XDP_MAP_BL_HASH.exists():
                update_xdp_entry_direct("delete", target, list_type="blacklist", source_tag="soar")
            self._save_state()
            self.nft.log_audit(actor, "soar_release_ban", f"IP {target} removido do ban SOAR/XDP")
            return {"ok": True, "released": target}

    def clear_incidents(self, actor: str) -> dict[str, Any]:
        with self._lock:
            self._incidents.clear()
            self._save_state()
            self.nft.log_audit(actor, "soar_clear_incidents", "Histórico de incidentes limpo")
            return {"ok": True}

    def simulate_playbook(self, playbook: str, target_ip: str = "198.51.100.77") -> dict[str, Any]:
        """Run a controlled synthetic event through real correlation logic (never blocks host)."""
        pb = (playbook or "exploit_ssh_xdp").strip()
        if pb == "dns_tunneling":
            ev = {
                "source": "zeek",
                "event_type": "dns",
                "src_ip": target_ip,
                "dst_ip": "8.8.8.8",
                "dst_port": 53,
                "query": "a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908f7e6d5c4b3a2918.tunnel-sim.example",
            }
        elif pb == "exfiltration_anomaly":
            ev = {
                "source": "zeek",
                "event_type": "conn",
                "src_ip": target_ip,
                "dst_ip": "203.0.113.50",
                "dst_port": 443,
                "orig_bytes": 320 * 1024 * 1024,
            }
        elif pb == "c2_beaconing":
            ev = {
                "source": "zeek",
                "event_type": "notice",
                "src_ip": target_ip,
                "dst_ip": "203.0.113.99",
                "dst_port": 443,
                "note": "C2::BeaconDetected",
                "msg": "Simulação controlada de beacon C2 periódico",
            }
        else:
            ev = {
                "source": "suricata",
                "event_type": "alert",
                "src_ip": target_ip,
                "dst_ip": "10.10.20.1",
                "dst_port": 22,
                "severity": 1,
                "sid": 9000002,
                "signature": "FW-IDS Possivel Forca Bruta SSH (Simulacao)",
                "category": "attempted-admin",
            }
        events = self.process_event(ev, simulated=True)
        return {"ok": True, "triggered": events}

    def _tail_file_lines(self, path: Path, max_lines: int = 200) -> list[str]:
        if not path.exists() or not path.is_file():
            return []
        key = str(path)
        try:
            st = path.stat()
            inode, offset = self._file_offsets.get(key, (st.st_ino, st.st_size))
            if st.st_ino != inode or st.st_size < offset:
                offset = max(0, st.st_size - 65536)
            if st.st_size == offset:
                self._file_offsets[key] = (st.st_ino, offset)
                return []
            with path.open("r", encoding="utf-8", errors="ignore") as fh:
                fh.seek(offset)
                lines = fh.read(262144).splitlines()
                self._file_offsets[key] = (st.st_ino, fh.tell())
            return lines[-max_lines:]
        except OSError:
            return []

    def poll_once(self) -> int:
        """Read new lines from Suricata eve.json and Zeek JSON logs and correlate them."""
        cfg = self.load_config()
        if not cfg.get("enabled"):
            return 0
        total = 0
        eve = Path(str(cfg.get("eve_path") or "/var/log/suricata/eve.json"))
        for line in self._tail_file_lines(eve):
            ev = parse_suricata_eve_alert(line)
            if ev:
                self.process_event(ev, cfg=cfg)
                total += 1

        zdir = Path(str(cfg.get("zeek_logs_dir") or "/opt/zeek/logs/current"))
        for log_type in ("notice", "conn", "dns", "ssl"):
            fpath = zdir / f"{log_type}.log"
            for line in self._tail_file_lines(fpath):
                ev = parse_zeek_log_line(log_type, line)
                if ev:
                    self.process_event(ev, cfg=cfg)
                    total += 1
        return total

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            return {
                "config": cfg,
                "stats": {
                    "enabled": bool(cfg.get("enabled")),
                    "dry_run": bool(cfg.get("dry_run", True)),
                    "events_processed": self._events_processed,
                    "incidents_total": self._incidents_total,
                    "quarantined_count": len(self._quarantined),
                    "xdp_bans_count": len(self._xdp_bans),
                    "xdp_bans_total": self._xdp_bans_total,
                },
                "quarantined": list(self._quarantined.values()),
                "xdp_bans": list(self._xdp_bans.values()),
                "incidents": list(self._incidents)[:80],
                "sources": {
                    "eve_exists": Path(str(cfg.get("eve_path") or "")).exists(),
                    "zeek_dir_exists": Path(str(cfg.get("zeek_logs_dir") or "")).is_dir(),
                    "xdp_map_active": XDP_MAP_BL_HASH.exists(),
                },
            }

    async def run_forever(self, stop_evt: asyncio.Event, interval_sec: float = 2.0) -> None:
        while not stop_evt.is_set():
            try:
                await asyncio.to_thread(self.poll_once)
            except Exception as exc:
                LOG.warning("SOAR poll error: %s", exc)
            try:
                await asyncio.wait_for(stop_evt.wait(), timeout=interval_sec)
            except asyncio.TimeoutError:
                pass
