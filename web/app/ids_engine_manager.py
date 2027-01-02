"""Dedicated Suricata IDS/IPS & EVE JSON SIEM Manager (NFQUEUE IPS, profiles, feeds, stats & events)."""

from __future__ import annotations

import csv
import io
import json
import platform
import re
import shutil
import subprocess
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .config import Settings
from .nftables_manager import NFT_FAMILY, TABLE_MAP, NftablesError, NftablesManager
from .models import IdsEngineSettingsUpdate, IpsBanCreate

IDS_RULE_ACTION_RE = re.compile(
    r"^(alert|drop|reject|pass|log)\s+(tcp|udp|icmp|ip|http|tls|dns|ssh|smb|ftp|smtp)\s+",
    re.IGNORECASE,
)
SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;", re.IGNORECASE)
MSG_RE = re.compile(r'\bmsg\s*:\s*"([^"]+)"', re.IGNORECASE)
IFACE_SAFE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,20}$")

SURICATA_SOURCES: list[dict[str, str]] = [
    {
        "id": "et/open",
        "label": "Emerging Threats Open",
        "description": "Conjunto líder comunitário para exploits, malware, C2, ransomware e scans (recomendado).",
    },
    {
        "id": "oisf/trafficid",
        "label": "OISF Traffic ID",
        "description": "Identificação automática de protocolos e aplicações de rede.",
    },
    {
        "id": "sslbl/ssl-fp-blacklist",
        "label": "Abuse.ch SSLBL (Certificados)",
        "description": "Certificados TLS maliciosos usados por botnets e ransomware.",
    },
    {
        "id": "sslbl/ja3-fingerprints",
        "label": "Abuse.ch JA3 Fingerprints",
        "description": "Assinaturas JA3 de clientes TLS comprometidos e ferramentas C2.",
    },
    {
        "id": "tgreen/hunting",
        "label": "Threat Hunting Rules",
        "description": "Regras comportamentais para detecção de movimentação lateral e exfiltração.",
    },
    {
        "id": "ptresearch/attackdetection",
        "label": "PT Research Attack Detection",
        "description": "Exploits críticos modernos e tentativas de execução remota (RCE).",
    },
]

SURICATA_PROFILES: dict[str, dict[str, Any]] = {
    "low-mem": {
        "label": "Baixa Memória (1–2 GB RAM)",
        "description": "Otimizado para VMs compactas e links até 500 Mbps.",
        "max_pending_packets": 512,
        "flow_memcap": "32mb",
        "stream_memcap": "32mb",
        "reassembly_memcap": "64mb",
        "detect_profile": "low",
    },
    "balanced": {
        "label": "Balanceado (2–4 GB RAM)",
        "description": "Equilíbrio ideal entre detecção e desempenho para uso diário.",
        "max_pending_packets": 1024,
        "flow_memcap": "64mb",
        "stream_memcap": "64mb",
        "reassembly_memcap": "128mb",
        "detect_profile": "medium",
    },
    "high-throughput": {
        "label": "Alta Vazão (8 GB+ RAM)",
        "description": "Máximo paralelismo e buffers amplos para redes Gigabit+.",
        "max_pending_packets": 4096,
        "flow_memcap": "256mb",
        "stream_memcap": "256mb",
        "reassembly_memcap": "512mb",
        "detect_profile": "high",
    },
}

# 15 curated Suricata 7 native signatures (SID range 9000001-9000099)
BUILTIN_SIGNATURES: list[dict[str, Any]] = [
    {
        "sid": 9000001,
        "category": "recon",
        "severity": 3,
        "name": "ICMP Ping Probe Externo",
        "description": "Detecta varredura ou ping ICMP vindo da rede externa.",
        "rule": 'alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"FW-IDS ICMP Ping Probe Externo"; itype:8; threshold:type limit, track by_src, count 1, seconds 30; classtype:misc-activity; sid:9000001; rev:1;)',
    },
    {
        "sid": 9000002,
        "category": "scan",
        "severity": 2,
        "name": "SSH Brute-Force Attempt",
        "description": "Múltiplas conexões SYN para porta 22 vindas do mesmo IP.",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"FW-IDS Possivel Forca Bruta SSH"; flow:to_server; flags:S; threshold:type both, track by_src, count 6, seconds 60; classtype:attempted-admin; sid:9000002; rev:1;)',
    },
    {
        "sid": 9000003,
        "category": "exploit",
        "severity": 1,
        "name": "SQL Injection Probe (HTTP)",
        "description": "Detecta padrões clássicos de SQLi (UNION SELECT) em URIs HTTP.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Tentativa SQL Injection HTTP"; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; classtype:web-application-attack; sid:9000003; rev:1;)',
    },
    {
        "sid": 9000004,
        "category": "exploit",
        "severity": 1,
        "name": "XSS Script Injection (HTTP)",
        "description": "Detecta tags <script em requisições HTTP.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Tentativa XSS HTTP"; http.uri; content:"<script"; nocase; classtype:web-application-attack; sid:9000004; rev:1;)',
    },
    {
        "sid": 9000005,
        "category": "exploit",
        "severity": 1,
        "name": "Log4Shell / JNDI Exploit",
        "description": "Detecta tentativas de exploração CVE-2021-44228 (${jndi:).",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Log4Shell JNDI Exploit"; content:"${jndi:"; nocase; classtype:attempted-admin; sid:9000005; rev:1;)',
    },
    {
        "sid": 9000006,
        "category": "exploit",
        "severity": 1,
        "name": "Shellshock Bash Exploit",
        "description": "Detecta cabeçalhos HTTP com assinatura Shellshock () { :;.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Shellshock Exploit"; content:"() { :|3B|"; classtype:attempted-admin; sid:9000006; rev:1;)',
    },
    {
        "sid": 9000007,
        "category": "lateral",
        "severity": 2,
        "name": "SMB Port 445 External Probe",
        "description": "Tentativa externa de conexão ao compartilhamento SMB (445/TCP).",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"FW-IDS Sondagem Externa SMB 445"; flow:to_server; flags:S; classtype:attempted-recon; sid:9000007; rev:1;)',
    },
    {
        "sid": 9000008,
        "category": "scan",
        "severity": 2,
        "name": "RDP Port 3389 External Probe",
        "description": "Tentativa externa de acesso direto ao Windows RDP (3389/TCP).",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 3389 (msg:"FW-IDS Sondagem Externa RDP 3389"; flow:to_server; flags:S; classtype:attempted-recon; sid:9000008; rev:1;)',
    },
    {
        "sid": 9000009,
        "category": "malware",
        "severity": 2,
        "name": "Scanner Web User-Agent",
        "description": "Identifica sqlmap, nikto, masscan, acunetix e dirbuster.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Scanner Web Detectado (sqlmap/nikto/masscan)"; http.user_agent; pcre:"/(sqlmap|nikto|masscan|acunetix|dirbuster)/i"; classtype:attempted-recon; sid:9000009; rev:1;)',
    },
    {
        "sid": 9000010,
        "category": "exploit",
        "severity": 1,
        "name": "Path Traversal (/etc/passwd)",
        "description": "Tentativa de leitura de arquivos críticos do sistema Linux.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Path Traversal /etc/passwd"; http.uri; content:"/etc/passwd"; nocase; classtype:web-application-attack; sid:9000010; rev:1;)',
    },
    {
        "sid": 9000011,
        "category": "malware",
        "severity": 1,
        "name": "Crypto-Mining Stratum Pool",
        "description": "Conexões de saída para portas típicas de mineração (Stratum).",
        "rule": 'alert tcp $HOME_NET any -> $EXTERNAL_NET [3333,4444,5555,14444] (msg:"FW-IDS Possivel Pool Crypto-Mining Stratum"; flow:to_server,established; content:"mining.subscribe"; nocase; classtype:trojan-activity; sid:9000011; rev:1;)',
    },
    {
        "sid": 9000012,
        "category": "policy",
        "severity": 2,
        "name": "Tráfego Tor / SOCKS Externo",
        "description": "Tentativa de saída da LAN para portas Tor/SOCKS (9050/9150).",
        "rule": 'alert tcp $HOME_NET any -> $EXTERNAL_NET [9050,9150] (msg:"FW-IDS Tentativa Saida Tor/SOCKS"; flow:to_server; flags:S; classtype:policy-violation; sid:9000012; rev:1;)',
    },
    {
        "sid": 9000013,
        "category": "exploit",
        "severity": 1,
        "name": "Download Executável/Script HTTP",
        "description": "Detecta download suspeito de binários ou scripts (.ps1/.exe/.sh) via HTTP.",
        "rule": 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"FW-IDS Download Suspeito de Script/Executavel HTTP"; http.uri; pcre:"/\\.(ps1|bat|hta|vbs|scr)$/i"; classtype:trojan-activity; sid:9000013; rev:1;)',
    },
    {
        "sid": 9000014,
        "category": "exploit",
        "severity": 1,
        "name": "Possível Command Injection (HTTP)",
        "description": "Detecta comandos encadeados (/bin/sh, wget, curl) em URIs HTTP.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Possivel Command Injection HTTP"; http.uri; pcre:"/(\\/bin\\/sh|wget\\s+http|curl\\s+http)/i"; classtype:web-application-attack; sid:9000014; rev:1;)',
    },
    {
        "sid": 9000015,
        "category": "c2",
        "severity": 2,
        "name": "DNS Consulta Suspeita / Longa",
        "description": "Detecta consultas DNS muito longas associadas a tunelamento/exfiltração.",
        "rule": 'alert dns $HOME_NET any -> any 53 (msg:"FW-IDS Consulta DNS Anormalmente Longa"; dns.query; bsize:>85; threshold:type limit, track by_src, count 1, seconds 60; classtype:bad-unknown; sid:9000015; rev:1;)',
    },
]

SURICATA_RULE_TEMPLATES: list[dict[str, str]] = [
    {
        "label": "Bloquear Telnet (23)",
        "rule": 'drop tcp any any -> any 23 (msg:"FW-CUSTOM Bloqueio Telnet"; flags:S; sid:9100001; rev:1;)',
    },
    {
        "label": "Alertar SQLi HTTP",
        "rule": 'alert http any any -> $HOME_NET any (msg:"FW-CUSTOM SQLi HTTP"; http.uri; content:"UNION SELECT"; nocase; sid:9100002; rev:1;)',
    },
    {
        "label": "Alertar SSH Externo",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"FW-CUSTOM Tentativa SSH"; flags:S; sid:9100003; rev:1;)',
    },
    {
        "label": "Bloquear Minerador (3333)",
        "rule": 'drop tcp $HOME_NET any -> $EXTERNAL_NET 3333 (msg:"FW-CUSTOM Bloqueio Mineracao 3333"; flags:S; sid:9100004; rev:1;)',
    },
    {
        "label": "Alertar Ping ICMP",
        "rule": 'alert icmp any any -> $HOME_NET any (msg:"FW-CUSTOM ICMP Echo"; itype:8; sid:9100005; rev:1;)',
    },
    {
        "label": "Liberar Rede Confiável",
        "rule": 'pass ip 10.10.20.0/24 any -> any any (msg:"FW-CUSTOM Bypass LAN Admin"; sid:9100006; rev:1;)',
    },
]

DEFAULT_IDS_ENGINES_CONFIG: dict[str, Any] = {
    "suricata_enabled": False,
    "suricata_mode": "ids",  # "ids" (af-packet passive) | "ips" (nfqueue inline)
    "suricata_profile": "balanced",  # "low-mem" | "balanced" | "high-throughput"
    "suricata_interfaces": [],
    "suricata_nfq_num": 0,
    "suricata_nfq_bypass": True,
    "suricata_sources": ["et/open", "oisf/trafficid"],
    "suricata_eve_path": "/var/log/suricata/eve.json",
    "suricata_last_update": None,
    "eve_log_dns": True,
    "eve_log_http": True,
    "eve_log_tls": True,
    "eve_log_stats": True,
    "home_net": "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    "auto_block_enabled": False,
    "auto_block_min_severity": 1,  # 1 = critical only, 2 = critical + high, 3 = all
    "auto_block_ttl_minutes": 120,
    "enabled_builtin_sids": [s["sid"] for s in BUILTIN_SIGNATURES],
    "suppressed_sids": [],
    "custom_rules": [],
}


class IdsEngineError(RuntimeError):
    """Raised when a Suricata operation or validation fails."""


def _detect_cpu_sse42() -> bool:
    arch = platform.machine().lower()
    if arch not in ("x86_64", "amd64"):
        return True
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
        for line in cpuinfo.splitlines():
            if line.lower().startswith("flags"):
                return "sse4_2" in set(line.split(":", 1)[1].strip().split())
    except OSError:
        pass
    return False


def validate_ids_rule(rule_line: str) -> dict[str, Any]:
    """Validate a single Suricata signature line safely without shell execution."""
    cleaned = rule_line.strip()
    if not cleaned or cleaned.startswith("#"):
        raise IdsEngineError("A regra não pode ser vazia ou comentário.")
    if "\n" in cleaned or "\r" in cleaned:
        raise IdsEngineError("Informe apenas uma regra por linha.")
    if len(cleaned) > 1200:
        raise IdsEngineError("Regra excede o limite de 1200 caracteres.")
    if not IDS_RULE_ACTION_RE.match(cleaned):
        raise IdsEngineError(
            "A regra deve começar com alert/drop/reject/pass/log seguido de um protocolo válido (tcp, udp, icmp, ip, http, tls, dns, ssh, smb...)."
        )
    if "(" not in cleaned or not cleaned.endswith(")"):
        raise IdsEngineError("Opções da regra devem estar entre parênteses '(...)' ao final.")
    if cleaned.count("(") != cleaned.count(")"):
        raise IdsEngineError("Parênteses desbalanceados na regra.")
    sid_m = SID_RE.search(cleaned)
    if not sid_m:
        raise IdsEngineError("A regra precisa conter 'sid:<numero>;' (ex: sid:9100001;).")
    msg_m = MSG_RE.search(cleaned)
    return {
        "rule": cleaned,
        "sid": int(sid_m.group(1)),
        "msg": msg_m.group(1) if msg_m else f"SID {sid_m.group(1)}",
        "action": cleaned.split()[0].lower(),
    }


def parse_suricata_eve_lines(
    lines: list[str],
    limit: int = 150,
    severity: int = 0,
    action: str = "all",
    search: str = "",
) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    q = (search or "").strip().lower()
    act_filter = (action or "all").strip().lower()

    for raw in reversed(lines):
        line = raw.strip()
        if not line or '"alert"' not in line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("event_type") != "alert":
            continue
        al = ev.get("alert") or {}
        sev = int(al.get("severity", 3) or 3)
        if severity in (1, 2, 3) and sev != severity:
            continue
        ev_action = str(al.get("action") or "allowed").lower()
        is_blocked = "block" in ev_action or "drop" in ev_action
        if act_filter == "blocked" and not is_blocked:
            continue
        if act_filter == "allowed" and is_blocked:
            continue

        http_info = ev.get("http") or {}
        tls_info = ev.get("tls") or {}
        dns_info = ev.get("dns") or {}
        ja3 = (tls_info.get("ja3") or {}).get("hash") or ""
        detail = http_info.get("hostname") or tls_info.get("sni") or dns_info.get("rrname") or ev.get("app_proto") or ""
        item = {
            "engine": "suricata",
            "timestamp": str(ev.get("timestamp", "")),
            "severity": sev,
            "sid": int(al.get("signature_id", 0) or 0),
            "signature": str(al.get("signature") or "Alerta Suricata"),
            "category": str(al.get("category") or "N/A"),
            "action": ev_action,
            "proto": str(ev.get("proto") or "—"),
            "src_ip": str(ev.get("src_ip") or ""),
            "src_port": ev.get("src_port"),
            "dst_ip": str(ev.get("dest_ip") or ""),
            "dst_port": ev.get("dest_port"),
            "in_iface": str(ev.get("in_iface") or ""),
            "detail": str(detail),
            "ja3": str(ja3),
        }
        if q:
            hay = f"{item['sid']} {item['signature']} {item['category']} {item['src_ip']} {item['dst_ip']} {item['proto']} {item['detail']} {item['ja3']}".lower()
            if q not in hay:
                continue
        alerts.append(item)
        if len(alerts) >= limit:
            break
    return alerts


def parse_suricata_eve_events(
    lines: list[str],
    event_type: str = "all",
    limit: int = 120,
    search: str = "",
) -> list[dict[str, Any]]:
    """Extract dns, http, and tls (SNI/JA3) protocol telemetry events from Suricata EVE JSON."""
    allowed_types = {"dns", "http", "tls"}
    wanted = allowed_types if event_type == "all" else ({event_type} & allowed_types)
    q = (search or "").strip().lower()
    events: list[dict[str, Any]] = []

    for raw in reversed(lines):
        line = raw.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        et = str(ev.get("event_type") or "")
        if et not in wanted:
            continue

        detail = ""
        extra = ""
        if et == "dns":
            d = ev.get("dns") or {}
            detail = str(d.get("rrname") or "")
            extra = f"{d.get('type', 'query')} {d.get('rrtype', '')} {d.get('rcode', '')}".strip()
        elif et == "http":
            h = ev.get("http") or {}
            detail = f"{h.get('hostname', '')}{h.get('url', '')}"
            extra = f"{h.get('http_method', 'GET')} · HTTP {h.get('status', '—')}".strip()
        elif et == "tls":
            t = ev.get("tls") or {}
            ja3 = (t.get("ja3") or {}).get("hash") or ""
            detail = str(t.get("sni") or t.get("subject") or "")
            extra = f"{t.get('version', 'TLS')}{f' · JA3 {ja3[:12]}…' if ja3 else ''}".strip()

        item = {
            "event_type": et,
            "timestamp": str(ev.get("timestamp", "")),
            "src_ip": str(ev.get("src_ip") or ""),
            "dst_ip": str(ev.get("dest_ip") or ""),
            "dst_port": ev.get("dest_port"),
            "proto": str(ev.get("proto") or "—"),
            "detail": detail or "—",
            "extra": extra or "—",
        }
        if q:
            hay = f"{et} {item['src_ip']} {item['dst_ip']} {item['detail']} {item['extra']}".lower()
            if q not in hay:
                continue
        events.append(item)
        if len(events) >= limit:
            break
    return events


def parse_suricata_eve_stats(lines: list[str]) -> dict[str, Any]:
    """Extract the most recent event_type=stats record from EVE JSON."""
    for raw in reversed(lines):
        line = raw.strip()
        if not line or '"stats"' not in line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("event_type") != "stats":
            continue
        st = ev.get("stats") or {}
        cap = st.get("capture") or {}
        dec = st.get("decoder") or {}
        flow = st.get("flow") or {}
        detect = st.get("detect") or {}
        pkts = int(cap.get("kernel_packets") or dec.get("pkts") or 0)
        drops = int(cap.get("kernel_drops") or 0)
        drop_pct = round((drops / max(1, pkts + drops)) * 100, 2) if (pkts or drops) else 0.0
        return {
            "available": True,
            "timestamp": str(ev.get("timestamp") or ""),
            "uptime_seconds": int(st.get("uptime") or 0),
            "kernel_packets": pkts,
            "kernel_drops": drops,
            "drop_pct": drop_pct,
            "decoder_bytes": int(dec.get("bytes") or 0),
            "flow_memuse_mb": round(int(flow.get("memuse") or 0) / (1024 * 1024), 2),
            "detect_alerts": int(detect.get("alert") or 0),
        }
    return {
        "available": False,
        "timestamp": "",
        "uptime_seconds": 0,
        "kernel_packets": 0,
        "kernel_drops": 0,
        "drop_pct": 0.0,
        "decoder_bytes": 0,
        "flow_memuse_mb": 0.0,
        "detect_alerts": 0,
    }


def parse_ethtool_offloads(stdout: str) -> dict[str, str]:
    """Parse ethtool -k output for key Suricata-sensitive NIC offloads."""
    wanted = {
        "generic-receive-offload": "GRO",
        "large-receive-offload": "LRO",
        "tcp-segmentation-offload": "TSO",
        "generic-segmentation-offload": "GSO",
        "rx-checksumming": "RX-Checksum",
    }
    found: dict[str, str] = {}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        if key in wanted:
            found[wanted[key]] = v.strip().split()[0]
    return found


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def export_alerts_csv(alerts: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "severity", "sid", "signature", "category", "action", "proto", "src_ip", "src_port", "dst_ip", "dst_port", "detail", "ja3"])
    for a in alerts:
        writer.writerow([
            _csv_safe(a.get("timestamp")),
            a.get("severity", ""),
            a.get("sid", ""),
            _csv_safe(a.get("signature")),
            _csv_safe(a.get("category")),
            _csv_safe(a.get("action")),
            _csv_safe(a.get("proto")),
            _csv_safe(a.get("src_ip")),
            a.get("src_port") or "",
            _csv_safe(a.get("dst_ip")),
            a.get("dst_port") or "",
            _csv_safe(a.get("detail")),
            _csv_safe(a.get("ja3")),
        ])
    return buf.getvalue()


class IdsEngineManager:
    def __init__(
        self,
        settings: Settings,
        firewall: NftablesManager,
        zones_manager: Optional[Any] = None,
        ips_manager: Optional[Any] = None,
        alert_callback: Optional[Callable[[str, str, str], None]] = None,
    ):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.ips = ips_manager
        self.alert_callback = alert_callback
        self.config_file = settings.data_dir / "ids_engines.json"
        self.ids_dir = settings.data_dir / "ids"
        self.custom_rules_file = self.ids_dir / "fw-custom.rules"
        self.suricata_yaml_file = self.ids_dir / "suricata-fw.yaml"
        self._lock = threading.RLock()
        self._last_autobanned: set[str] = set()

    def _run(self, args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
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
        if st in ("active", "inactive", "failed", "activating", "deactivating"):
            return st
        return "unavailable" if "systemd" in (res.stderr or "").lower() else "inactive"

    def detect_binaries(self) -> dict[str, Any]:
        suri_bin = shutil.which("suricata")
        suri_upd = shutil.which("suricata-update")
        ethtool_bin = shutil.which("ethtool")

        suri_ver = ""
        if suri_bin:
            res = self._run([suri_bin, "-V"], timeout=5)
            suri_ver = ((res.stdout or res.stderr).splitlines() or [""])[0].strip()[:80]

        return {
            "suricata_installed": bool(suri_bin),
            "suricata_version": suri_ver,
            "suricata_update_installed": bool(suri_upd),
            "suricata_service_state": self._svc_state("suricata"),
            "ethtool_installed": bool(ethtool_bin),
            "has_sse42": _detect_cpu_sse42(),
            "arch": platform.machine(),
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_IDS_ENGINES_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        # Only import valid Suricata-focused keys (drops legacy snort_* keys cleanly)
                        for key in DEFAULT_IDS_ENGINES_CONFIG:
                            if key in stored:
                                cfg[key] = stored[key]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _infer_interfaces(self, cfg: dict[str, Any]) -> list[str]:
        ifaces = [i for i in (cfg.get("suricata_interfaces") or []) if i]
        if ifaces:
            return ifaces
        if self.zones:
            try:
                zcfg = self.zones.load_config()
                detected = [
                    p["interface"]
                    for p in zcfg.get("ports", [])
                    if p.get("role") in ("WAN1", "LAN") and p.get("interface")
                ]
                if detected:
                    return detected
            except Exception:
                pass
        return ["eth0"]

    def render_custom_rules_file(self, cfg: dict[str, Any]) -> str:
        enabled_sids = set(int(s) for s in (cfg.get("enabled_builtin_sids") or []))
        suppressed = set(int(s) for s in (cfg.get("suppressed_sids") or []))
        ips_drop = bool(cfg.get("suricata_enabled") and cfg.get("suricata_mode") == "ips")
        lines = [
            "# Gerado automaticamente pelo FW v6.0 (Regras Suricata 7 IDS/IPS)",
            "",
        ]
        for sig in BUILTIN_SIGNATURES:
            sid = int(sig["sid"])
            if sid not in enabled_sids or sid in suppressed:
                continue
            rule = sig["rule"]
            if ips_drop and sig["severity"] == 1 and rule.startswith("alert "):
                rule = "drop " + rule[6:]
            lines.append(rule)

        lines.append("")
        lines.append("# Regras customizadas pelo administrador")
        for item in cfg.get("custom_rules") or []:
            rule_str = item.get("rule", "") if isinstance(item, dict) else str(item)
            sid_m = SID_RE.search(rule_str)
            if sid_m and int(sid_m.group(1)) in suppressed:
                continue
            if rule_str.strip():
                lines.append(rule_str.strip())
        return "\n".join(lines) + "\n"

    def render_suricata_yaml(self, cfg: dict[str, Any]) -> str:
        ifaces = self._infer_interfaces(cfg)
        home_net = (cfg.get("home_net") or "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16").strip()
        eve_path = cfg.get("suricata_eve_path") or "/var/log/suricata/eve.json"
        profile_key = cfg.get("suricata_profile") or "balanced"
        prof = SURICATA_PROFILES.get(profile_key, SURICATA_PROFILES["balanced"])

        af_blocks = "\n".join(
            f"  - interface: {ifc}\n    cluster-id: {90 + idx}\n    cluster-type: cluster_flow\n    defrag: yes"
            for idx, ifc in enumerate(ifaces)
        )
        rule_files = [str(self.custom_rules_file)]
        default_suri_rules = Path("/var/lib/suricata/rules/suricata.rules")
        if default_suri_rules.exists():
            rule_files.append(str(default_suri_rules))
        rf_yaml = "\n".join(f"  - {rf}" for rf in rule_files)

        eve_types = [
            "        - alert:\n            tagged-packets: yes\n            metadata: yes"
        ]
        if cfg.get("eve_log_http", True):
            eve_types.append("        - http:\n            extended: no")
        if cfg.get("eve_log_dns", True):
            eve_types.append("        - dns:\n            version: 2")
        if cfg.get("eve_log_tls", True):
            eve_types.append("        - tls:\n            extended: yes\n            ja3: yes")
        if cfg.get("eve_log_stats", True):
            eve_types.append("        - stats:\n            totals: yes\n            deltas: no")
        eve_types_yaml = "\n".join(eve_types)

        class_lines = []
        if Path("/etc/suricata/classification.config").exists():
            class_lines.append("classification-file: /etc/suricata/classification.config")
        if Path("/etc/suricata/reference.config").exists():
            class_lines.append("reference-config-file: /etc/suricata/reference.config")
        if Path("/etc/suricata/threshold.config").exists():
            class_lines.append("threshold-file: /etc/suricata/threshold.config")
        meta_files_yaml = ("\n".join(class_lines) + "\n\n") if class_lines else ""

        return f"""%YAML 1.1
---
# Gerado automaticamente pelo FW v8.0 (Suricata 7 IDS/IPS — perfil: {profile_key})
vars:
  address-groups:
    HOME_NET: "[{home_net}]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544

default-log-dir: /var/log/suricata/
max-pending-packets: {prof['max_pending_packets']}

{meta_files_yaml}flow:
  memcap: {prof['flow_memcap']}

stream:
  memcap: {prof['stream_memcap']}
  reassembly:
    memcap: {prof['reassembly_memcap']}

detect:
  profile: {prof['detect_profile']}

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: {eve_path}
      types:
{eve_types_yaml}

af-packet:
{af_blocks}

nfq:
  mode: accept
  repeat-mark: 1
  repeat-mask: 1
  batchcount: 20

app-layer:
  protocols:
    tls:
      enabled: yes
      ja3-fingerprints: yes
    http:
      enabled: yes
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
    ssh:
      enabled: yes
    smb:
      enabled: yes

rule-files:
{rf_yaml}
"""

    def _write_configs(self, cfg: dict[str, Any]) -> None:
        self.ids_dir.mkdir(parents=True, exist_ok=True)
        rules_text = self.render_custom_rules_file(cfg)
        yaml_text = self.render_suricata_yaml(cfg)
        self.custom_rules_file.write_text(rules_text, encoding="utf-8")
        self.suricata_yaml_file.write_text(yaml_text, encoding="utf-8")
        bins = self.detect_binaries()
        eng = getattr(self.firewall, "engine_client", None)
        if eng is not None:
            try:
                eng.call("write_suricata_rules", {"filename": "fw-custom.rules", "content": rules_text})
                eng.call("write_suricata_rules", {"filename": "suricata-fw.yaml", "content": yaml_text})
            except Exception:
                pass
        elif bins["suricata_installed"] and Path("/etc/suricata").exists():
            try:
                Path("/etc/suricata/fw-custom.rules").write_text(rules_text, encoding="utf-8")
                Path("/etc/suricata/suricata-fw.yaml").write_text(yaml_text, encoding="utf-8")
            except OSError:
                pass

    def _sync_nfqueue_rules(self, cfg: dict[str, Any]) -> list[str]:
        executed: list[str] = []
        self.firewall.ensure_base_tables()
        self.firewall.delete_rules_by_comment_prefix("filter", "fw-suri-nfq-")

        if not (cfg.get("suricata_enabled") and cfg.get("suricata_mode") == "ips"):
            return executed

        qnum = int(cfg.get("suricata_nfq_num", 0))
        bypass = " bypass" if cfg.get("suricata_nfq_bypass", True) else ""
        tf = TABLE_MAP["filter"]
        cmds = [
            f'insert rule {NFT_FAMILY} {tf} {chain} counter queue num {qnum}{bypass} comment "fw-suri-nfq-{chain.lower()}"'
            for chain in ("INPUT", "FORWARD")
        ]
        try:
            self.firewall.exec_rule_batch(cmds)
            executed = [f"nft {c}" for c in cmds]
        except NftablesError:
            pass
        return executed

    def update_settings(self, req: IdsEngineSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.update(req.model_dump())
            self.save_config(cfg)
            self._write_configs(cfg)
            notes: list[str] = []
            nfq_cmds = self._sync_nfqueue_rules(cfg)

            bins = self.detect_binaries()
            if bins["suricata_installed"] and shutil.which("systemctl"):
                if cfg.get("suricata_enabled"):
                    res = self._run(["systemctl", "restart", "suricata"], timeout=35)
                    notes.append(
                        "Suricata reiniciado."
                        if res.returncode == 0
                        else f"Aviso Suricata: {(res.stderr or res.stdout).strip()[:160]}"
                    )
                else:
                    self._run(["systemctl", "stop", "suricata"], timeout=20)
                    notes.append("Suricata parado.")
            elif cfg.get("suricata_enabled"):
                if not bins["has_sse42"]:
                    notes.append("Configuração salva, mas esta CPU não possui SSE4.2 (exigida pelo Suricata no Debian 13).")
                else:
                    notes.append("Configuração salva. Instale o pacote 'suricata' em Pacotes & Módulos para ativar o daemon.")

            self.firewall.log_audit(
                actor,
                "suricata_settings",
                f"ativo={'on' if cfg['suricata_enabled'] else 'off'} · modo={cfg['suricata_mode']} · "
                f"perfil={cfg['suricata_profile']} · auto_block={'on' if cfg['auto_block_enabled'] else 'off'}",
            )
            return {"notes": notes, "nfq_commands": nfq_cmds, "status": self.get_status()}

    def reload_suricata(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        self._write_configs(cfg)
        bins = self.detect_binaries()
        if not bins["suricata_installed"] or not shutil.which("systemctl"):
            return {
                "ok": False,
                "output": "Serviço Suricata não está instalado neste host. Regras e YAML foram atualizados em disco.",
            }
        res = self._run(["systemctl", "reload", "suricata"], timeout=20)
        if res.returncode != 0:
            res = self._run(["systemctl", "restart", "suricata"], timeout=30)
        ok = res.returncode == 0
        self.firewall.log_audit(actor, "suricata_reload", "Hot-reload Suricata executado" if ok else "Falha no reload Suricata")
        return {
            "ok": ok,
            "output": ((res.stdout or "") + (res.stderr or "")).strip() or ("Suricata recarregado sem derrubar conexões." if ok else "Falha ao recarregar Suricata."),
        }

    def test_configs(self) -> dict[str, Any]:
        cfg = self.load_config()
        self._write_configs(cfg)
        bins = self.detect_binaries()
        if bins["suricata_installed"]:
            res = self._run(["suricata", "-T", "-c", str(self.suricata_yaml_file)], timeout=30)
            return {
                "suricata": {
                    "ok": res.returncode == 0,
                    "output": ((res.stdout or "") + (res.stderr or "")).strip()[-2200:],
                }
            }
        hint = (
            "CPU sem SSE4.2 — no Debian 13 o Suricata requer CPU 'host' na VM."
            if not bins["has_sse42"]
            else "Instale 'suricata' pela tela Pacotes & Módulos."
        )
        return {
            "suricata": {
                "ok": False,
                "output": f"Binário 'suricata' não encontrado neste ambiente. {hint}\nYAML e regras validados internamente em:\n- {self.suricata_yaml_file}\n- {self.custom_rules_file}",
            }
        }

    def update_suricata_rules(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        bins = self.detect_binaries()
        if not bins["suricata_update_installed"]:
            return {
                "ok": False,
                "output": "Utilitário 'suricata-update' não está instalado neste host (instale pela tela Pacotes & Módulos).",
            }
        notes: list[str] = []
        for src in cfg.get("suricata_sources") or []:
            self._run(["suricata-update", "enable-source", src], timeout=20)
        res = self._run(["suricata-update"], timeout=90)
        ok = res.returncode == 0
        notes.append(((res.stdout or "") + (res.stderr or "")).strip()[-2000:])
        if ok and cfg.get("suricata_enabled") and shutil.which("systemctl"):
            self._run(["systemctl", "reload", "suricata"], timeout=20)
        with self._lock:
            latest = self.load_config()
            latest["suricata_last_update"] = datetime.now(timezone.utc).isoformat()
            self.save_config(latest)
        self.firewall.log_audit(actor, "suricata_update", f"suricata-update {'concluído' if ok else 'falhou'}")
        return {"ok": ok, "output": "\n".join(notes)}

    def add_custom_rule(self, rule_text: str, actor: str) -> dict[str, Any]:
        parsed = validate_ids_rule(rule_text)
        with self._lock:
            cfg = self.load_config()
            rules = [r for r in (cfg.get("custom_rules") or []) if int(r.get("sid", 0)) != parsed["sid"]]
            rules.append({
                "sid": parsed["sid"],
                "msg": parsed["msg"],
                "action": parsed["action"],
                "rule": parsed["rule"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            })
            cfg["custom_rules"] = rules
            self.save_config(cfg)
            self._write_configs(cfg)
            self.firewall.log_audit(actor, "suricata_rule_add", f"SID {parsed['sid']}: {parsed['msg']}")
            return {"rule": parsed, "status": self.get_status()}

    def delete_custom_rule(self, sid: int, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            before = len(cfg.get("custom_rules") or [])
            cfg["custom_rules"] = [r for r in (cfg.get("custom_rules") or []) if int(r.get("sid", 0)) != int(sid)]
            if len(cfg["custom_rules"]) == before:
                raise IdsEngineError(f"Regra customizada SID {sid} não encontrada.")
            self.save_config(cfg)
            self._write_configs(cfg)
            self.firewall.log_audit(actor, "suricata_rule_delete", f"SID {sid} removida")
            return {"deleted": sid, "status": self.get_status()}

    def suppress_sid(self, sid: int, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            sup = set(int(x) for x in (cfg.get("suppressed_sids") or []))
            sup.add(int(sid))
            cfg["suppressed_sids"] = sorted(sup)
            self.save_config(cfg)
            self._write_configs(cfg)
            self.firewall.log_audit(actor, "suricata_sid_suppress", f"SID {sid} silenciado")
            return {"suppressed_sids": cfg["suppressed_sids"]}

    def unsuppress_sid(self, sid: int, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg["suppressed_sids"] = [int(x) for x in (cfg.get("suppressed_sids") or []) if int(x) != int(sid)]
            self.save_config(cfg)
            self._write_configs(cfg)
            return {"suppressed_sids": cfg["suppressed_sids"]}

    def _read_eve_tail(self, cfg: dict[str, Any], max_lines: int = 2500) -> list[str]:
        eve_path = Path(cfg.get("suricata_eve_path") or "/var/log/suricata/eve.json")
        if not eve_path.exists():
            return []
        try:
            return eve_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-max_lines:]
        except OSError:
            return []

    def get_alerts(
        self,
        limit: int = 150,
        severity: int = 0,
        action: str = "all",
        search: str = "",
    ) -> dict[str, Any]:
        cfg = self.load_config()
        tail = self._read_eve_tail(cfg, max_lines=2500)
        all_alerts = parse_suricata_eve_lines(tail, limit=max(limit, 300), severity=0, action="all", search="")

        # Direct Auto-Ban integration with IpsManager respecting TTL and whitelist
        if cfg.get("auto_block_enabled") and self.ips:
            min_sev = int(cfg.get("auto_block_min_severity", 1))
            ttl = int(cfg.get("auto_block_ttl_minutes", 120))
            for a in all_alerts[:30]:
                src = a.get("src_ip") or ""
                if a["severity"] <= min_sev and src and src not in self._last_autobanned:
                    if len(self._last_autobanned) > 1000:
                        self._last_autobanned.clear()
                    self._last_autobanned.add(src)
                    try:
                        self.ips.ban_ip(
                            IpsBanCreate(
                                ip=src,
                                reason=f"Suricata SID {a['sid']}: {a['signature'][:60]}",
                                ttl_minutes=ttl,
                            ),
                            source="suricata_ids",
                            actor="suricata-autoban",
                        )
                    except Exception:
                        pass

        filtered = parse_suricata_eve_lines(tail, limit=limit, severity=severity, action=action, search=search)
        sev_counts = Counter(a["severity"] for a in filtered)
        sig_counts = Counter(a["signature"] for a in filtered)
        attacker_counts = Counter(a["src_ip"] for a in filtered if a.get("src_ip"))
        target_counts = Counter(
            f"{a['dst_ip']}:{a['dst_port']}" if a.get("dst_port") else a["dst_ip"]
            for a in filtered
            if a.get("dst_ip")
        )
        blocked_count = sum(1 for a in filtered if "block" in a["action"] or "drop" in a["action"])

        return {
            "alerts": filtered,
            "summary": {
                "total": len(filtered),
                "critical": sev_counts.get(1, 0),
                "high": sev_counts.get(2, 0),
                "medium": sev_counts.get(3, 0),
                "blocked": blocked_count,
                "allowed": len(filtered) - blocked_count,
                "top_signatures": [{"signature": s, "count": c} for s, c in sig_counts.most_common(6)],
                "top_attackers": [{"ip": ip, "count": c} for ip, c in attacker_counts.most_common(6)],
                "top_targets": [{"target": t, "count": c} for t, c in target_counts.most_common(6)],
            },
        }

    def get_events(self, event_type: str = "all", limit: int = 120, search: str = "") -> dict[str, Any]:
        cfg = self.load_config()
        tail = self._read_eve_tail(cfg, max_lines=2500)
        events = parse_suricata_eve_events(tail, event_type=event_type, limit=limit, search=search)
        type_counts = Counter(e["event_type"] for e in events)
        return {
            "events": events,
            "counts": {
                "total": len(events),
                "dns": type_counts.get("dns", 0),
                "http": type_counts.get("http", 0),
                "tls": type_counts.get("tls", 0),
            },
        }

    def get_stats(self) -> dict[str, Any]:
        cfg = self.load_config()
        tail = self._read_eve_tail(cfg, max_lines=1500)
        stats = parse_suricata_eve_stats(tail)
        offloads: dict[str, dict[str, str]] = {}
        if shutil.which("ethtool"):
            for ifc in self._infer_interfaces(cfg):
                if IFACE_SAFE_RE.match(ifc):
                    res = self._run(["ethtool", "-k", ifc], timeout=5)
                    if res.returncode == 0 and res.stdout:
                        offloads[ifc] = parse_ethtool_offloads(res.stdout)
        return {"stats": stats, "nic_offloads": offloads}

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        bins = self.detect_binaries()
        tail = self._read_eve_tail(cfg, max_lines=1500)
        alerts_res = self.get_alerts(limit=100)
        stats = parse_suricata_eve_stats(tail)

        return {
            "config": cfg,
            "binaries": bins,
            "available_sources": SURICATA_SOURCES,
            "profiles": SURICATA_PROFILES,
            "builtin_signatures": BUILTIN_SIGNATURES,
            "rule_templates": SURICATA_RULE_TEMPLATES,
            "alerts_summary": alerts_res["summary"],
            "stats": stats,
            "monitored_interfaces": self._infer_interfaces(cfg),
            "previews": {
                "suricata_yaml": self.render_suricata_yaml(cfg),
                "custom_rules": self.render_custom_rules_file(cfg),
            },
        }
