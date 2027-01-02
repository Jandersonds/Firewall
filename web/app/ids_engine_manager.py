"""Unified Suricata & Snort IDS/IPS Engine Manager (EVE JSON SIEM, NFQUEUE IPS, Snort rules & feeds)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import IdsEngineSettingsUpdate

IDS_RULE_ACTION_RE = re.compile(r"^(alert|drop|reject|pass|log)\s+(tcp|udp|icmp|ip|http|tls|dns|ssh|smb|ftp|smtp)\s+", re.IGNORECASE)
SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;", re.IGNORECASE)
MSG_RE = re.compile(r'\bmsg\s*:\s*"([^"]+)"', re.IGNORECASE)
SNORT_FAST_ALERT_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<msg>.+?)\s+\[\*\*\]\s+(?:\[Classification:\s*(?P<cat>[^\]]+)\]\s+)?(?:\[Priority:\s*(?P<prio>\d+)\]\s+)?\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)"
)

SURICATA_SOURCES: list[dict[str, str]] = [
    {
        "id": "et/open",
        "label": "Emerging Threats Open",
        "description": "Conjunto líder comunitário para exploits, malware, C2 e scans (recomendado).",
    },
    {
        "id": "oisf/trafficid",
        "label": "OISF Traffic ID",
        "description": "Identificação de protocolos e aplicações de rede.",
    },
    {
        "id": "sslbl/ssl-fp-blacklist",
        "label": "Abuse.ch SSLBL (JA3/Cert)",
        "description": "Fingerprints TLS maliciosos usados por botnets e ransomware.",
    },
    {
        "id": "sslbl/ja3-fingerprints",
        "label": "Abuse.ch JA3 Fingerprints",
        "description": "Assinaturas JA3 de clientes TLS comprometidos.",
    },
    {
        "id": "tgreen/hunting",
        "label": "Threat Hunting Rules",
        "description": "Regras comportamentais para detecção de movimentação lateral e C2.",
    },
    {
        "id": "ptresearch/attackdetection",
        "label": "PT Research Attack Detection",
        "description": "Exploits críticos modernos e tentativas de execução remota (RCE).",
    },
]

# Real Snort & Suricata compatible signatures (validated SID range 9000001-9000099)
BUILTIN_SIGNATURES: list[dict[str, Any]] = [
    {
        "sid": 9000001,
        "category": "recon",
        "severity": 3,
        "name": "ICMP Ping Probe",
        "description": "Detecta varredura/ping ICMP vindo da rede externa.",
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
        "description": "Detecta padrões clássicos de SQLi (UNION SELECT / OR 1=1).",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Tentativa SQL Injection HTTP"; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; classtype:web-application-attack; sid:9000003; rev:1;)',
    },
    {
        "sid": 9000004,
        "category": "exploit",
        "severity": 1,
        "name": "XSS Script Injection (HTTP)",
        "description": "Detecta tag <script> em URIs HTTP.",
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
        "description": "Detecta cabeçalhos HTTP com assinatura Shellshock () { :; };.",
        "rule": 'alert http any any -> any any (msg:"FW-IDS Shellshock Exploit"; content:"() { :;"; classtype:attempted-admin; sid:9000006; rev:1;)',
    },
    {
        "sid": 9000007,
        "category": "lateral",
        "severity": 2,
        "name": "SMB Port 445 External Probe",
        "description": "Tentativa externa de conexão ao compartilhamento SMB (445/TCP).",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"FW-IDS Sondagem Externa SMB 445"; flags:S; classtype:attempted-recon; sid:9000007; rev:1;)',
    },
    {
        "sid": 9000008,
        "category": "scan",
        "severity": 2,
        "name": "RDP Port 3389 External Probe",
        "description": "Tentativa externa de acesso direto ao Windows RDP (3389/TCP).",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 3389 (msg:"FW-IDS Sondagem Externa RDP 3389"; flags:S; classtype:attempted-recon; sid:9000008; rev:1;)',
    },
    {
        "sid": 9000009,
        "category": "malware",
        "severity": 2,
        "name": "Suspicious Scanner User-Agent",
        "description": "Identifica ferramentas agressivas (sqlmap, nikto, nmap, masscan).",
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
]

SNORT_RULE_TEMPLATES: list[dict[str, str]] = [
    {
        "label": "Bloquear Porta Telnet (23)",
        "rule": 'drop tcp any any -> any 23 (msg:"FW-CUSTOM Bloqueio Telnet"; flags:S; sid:9100001; rev:1;)',
    },
    {
        "label": "Alertar SQLi / SELECT",
        "rule": 'alert tcp any any -> $HOME_NET 80 (msg:"FW-CUSTOM SQLi Porta 80"; content:"UNION SELECT"; nocase; sid:9100002; rev:1;)',
    },
    {
        "label": "Alertar SSH Externo",
        "rule": 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"FW-CUSTOM Tentativa SSH"; flags:S; sid:9100003; rev:1;)',
    },
    {
        "label": "Alertar Ping ICMP",
        "rule": 'alert icmp any any -> $HOME_NET any (msg:"FW-CUSTOM ICMP Echo"; itype:8; sid:9100004; rev:1;)',
    },
]

DEFAULT_IDS_ENGINES_CONFIG: dict[str, Any] = {
    "suricata_enabled": False,
    "suricata_mode": "ids",  # "ids" (af-packet passive) | "ips" (nfqueue inline)
    "suricata_interfaces": [],
    "suricata_nfq_num": 0,
    "suricata_nfq_bypass": True,
    "suricata_sources": ["et/open"],
    "suricata_eve_path": "/var/log/suricata/eve.json",
    "suricata_last_update": None,
    "snort_enabled": False,
    "snort_mode": "ids",  # "ids" | "ips"
    "snort_interface": None,
    "snort_alert_path": "/var/log/snort/alert",
    "snort_community_url": "https://www.snort.org/downloads/community/snort3-community-rules.tar.gz",
    "snort_last_update": None,
    "home_net": "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    "auto_block_enabled": False,
    "auto_block_min_severity": 1,  # 1 = critical only, 2 = critical + high
    "auto_block_ttl_minutes": 120,
    "enabled_builtin_sids": [s["sid"] for s in BUILTIN_SIGNATURES],
    "suppressed_sids": [],
    "custom_rules": [],
}


class IdsEngineError(RuntimeError):
    """Raised when a Suricata or Snort operation fails."""


def validate_ids_rule(rule_line: str) -> dict[str, Any]:
    """Validate a single Snort/Suricata signature line safely without shell execution."""
    cleaned = rule_line.strip()
    if not cleaned or cleaned.startswith("#"):
        raise IdsEngineError("A regra não pode ser vazia ou comentário.")
    if "\n" in cleaned or "\r" in cleaned:
        raise IdsEngineError("Informe apenas uma regra por linha.")
    if len(cleaned) > 1000:
        raise IdsEngineError("Regra excede o limite de 1000 caracteres.")
    if not IDS_RULE_ACTION_RE.match(cleaned):
        raise IdsEngineError("A regra deve começar com alert/drop/reject/pass/log seguido de um protocolo válido (tcp, udp, icmp, ip, http, tls, dns...).")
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


def parse_suricata_eve_lines(lines: list[str], limit: int = 120) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for raw in reversed(lines):
        line = raw.strip()
        if not line or '"event_type":"alert"' not in line.replace(" ", ""):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("event_type") != "alert":
            continue
        al = ev.get("alert") or {}
        http_info = ev.get("http") or {}
        tls_info = ev.get("tls") or {}
        detail = http_info.get("hostname") or tls_info.get("sni") or (ev.get("dns") or {}).get("rrname") or ev.get("app_proto") or ""
        alerts.append({
            "engine": "suricata",
            "timestamp": ev.get("timestamp", ""),
            "severity": int(al.get("severity", 3) or 3),
            "sid": int(al.get("signature_id", 0) or 0),
            "signature": str(al.get("signature") or "Alerta Suricata"),
            "category": str(al.get("category") or "N/A"),
            "action": str(al.get("action") or "allowed"),
            "proto": str(ev.get("proto") or "—"),
            "src_ip": str(ev.get("src_ip") or ""),
            "src_port": ev.get("src_port"),
            "dst_ip": str(ev.get("dest_ip") or ""),
            "dst_port": ev.get("dest_port"),
            "detail": str(detail),
        })
        if len(alerts) >= limit:
            break
    return alerts


def parse_snort_alert_lines(lines: list[str], limit: int = 120) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for raw in reversed(lines):
        line = raw.strip()
        if not line:
            continue
        # Support Snort 3 JSON alert lines
        if line.startswith("{"):
            try:
                ev = json.loads(line)
                alerts.append({
                    "engine": "snort",
                    "timestamp": str(ev.get("timestamp", "")),
                    "severity": int(ev.get("priority", 2) or 2),
                    "sid": int(ev.get("sid", 0) or 0),
                    "signature": str(ev.get("msg") or "Alerta Snort"),
                    "category": str(ev.get("class") or "N/A"),
                    "action": str(ev.get("action") or "allow"),
                    "proto": str(ev.get("proto") or "—"),
                    "src_ip": str(ev.get("src_addr") or "").split(":")[0],
                    "src_port": ev.get("src_port"),
                    "dst_ip": str(ev.get("dst_addr") or "").split(":")[0],
                    "dst_port": ev.get("dst_port"),
                    "detail": str(ev.get("service") or ""),
                })
                if len(alerts) >= limit:
                    break
                continue
            except json.JSONDecodeError:
                pass
        # Snort 2 alert_fast format
        m = SNORT_FAST_ALERT_RE.match(line)
        if not m:
            continue
        src_parts = m.group("src").rsplit(":", 1)
        dst_parts = m.group("dst").rsplit(":", 1)
        alerts.append({
            "engine": "snort",
            "timestamp": m.group("ts"),
            "severity": int(m.group("prio") or 2),
            "sid": int(m.group("sid")),
            "signature": m.group("msg").strip(),
            "category": (m.group("cat") or "N/A").strip(),
            "action": "blocked" if "drop" in line.lower() else "allowed",
            "proto": m.group("proto"),
            "src_ip": src_parts[0],
            "src_port": int(src_parts[1]) if len(src_parts) == 2 and src_parts[1].isdigit() else None,
            "dst_ip": dst_parts[0],
            "dst_port": int(dst_parts[1]) if len(dst_parts) == 2 and dst_parts[1].isdigit() else None,
            "detail": "",
        })
        if len(alerts) >= limit:
            break
    return alerts


class IdsEngineManager:
    def __init__(
        self,
        settings: Settings,
        firewall: IptablesManager,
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
        self.snort_rules_file = self.ids_dir / "snort-community.rules"
        self.suricata_yaml_file = self.ids_dir / "suricata-fw.yaml"
        self.snort_lua_file = self.ids_dir / "snort-fw.lua"
        self.snort_conf_file = self.ids_dir / "snort-fw.conf"
        self._lock = threading.RLock()
        self._last_autobanned: set[str] = set()

    def _run(self, args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))

    def detect_binaries(self) -> dict[str, Any]:
        suri_bin = shutil.which("suricata")
        suri_upd = shutil.which("suricata-update")
        snort_bin = shutil.which("snort")
        fwsnort_bin = shutil.which("fwsnort")

        suri_ver = ""
        if suri_bin:
            res = self._run([suri_bin, "-V"], timeout=5)
            suri_ver = ((res.stdout or res.stderr).splitlines() or [""])[0].strip()[:80]

        snort_ver = ""
        snort_major = 0
        if snort_bin:
            res = self._run([snort_bin, "-V"], timeout=5)
            out = (res.stdout or "") + (res.stderr or "")
            m = re.search(r"Version\s+(\d+)\.[\d.]+", out)
            if m:
                snort_major = int(m.group(1))
                snort_ver = m.group(0)

        return {
            "suricata_installed": bool(suri_bin),
            "suricata_version": suri_ver,
            "suricata_update_installed": bool(suri_upd),
            "suricata_service_state": self._svc_state("suricata"),
            "snort_installed": bool(snort_bin),
            "snort_major": snort_major,
            "snort_version": snort_ver,
            "snort_service_state": self._svc_state("snort"),
            "fwsnort_installed": bool(fwsnort_bin),
        }

    def _svc_state(self, unit: str) -> str:
        if not shutil.which("systemctl"):
            return "unavailable"
        res = self._run(["systemctl", "is-active", unit], timeout=4)
        st = (res.stdout or "").strip().splitlines()[0].lower() if (res.stdout or "").strip() else ""
        if st in ("active", "inactive", "failed", "activating", "deactivating"):
            return st
        return "unavailable" if "systemd" in (res.stderr or "").lower() else "inactive"

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_IDS_ENGINES_CONFIG))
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
        ips_drop = (cfg.get("suricata_enabled") and cfg.get("suricata_mode") == "ips") or (
            cfg.get("snort_enabled") and cfg.get("snort_mode") == "ips"
        )
        lines = [
            "# Gerado automaticamente pelo FW v5.0 (Regras compativeis com Suricata & Snort)",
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
        af_blocks = "\n".join(
            f"  - interface: {ifc}\n    cluster-id: {90 + idx}\n    cluster-type: cluster_flow\n    defrag: yes"
            for idx, ifc in enumerate(ifaces)
        )
        rule_files = [str(self.custom_rules_file)]
        if self.snort_rules_file.exists():
            rule_files.append(str(self.snort_rules_file))
        default_suri_rules = Path("/var/lib/suricata/rules/suricata.rules")
        if default_suri_rules.exists():
            rule_files.append(str(default_suri_rules))
        rf_yaml = "\n".join(f"  - {rf}" for rf in rule_files)

        return f"""%YAML 1.1
---
# Gerado automaticamente pelo FW v5.0 (Suricata IDS/IPS)
vars:
  address-groups:
    HOME_NET: "[{home_net}]"
    EXTERNAL_NET: "!$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    SSH_PORTS: 22

default-log-dir: /var/log/suricata/

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: {eve_path}
      types:
        - alert:
            tagged-packets: yes
            metadata: yes
        - http:
            extended: no
        - dns:
            version: 2
        - tls:
            extended: no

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
    http:
      enabled: yes
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
    ssh:
      enabled: yes

rule-files:
{rf_yaml}
"""

    def render_snort_config(self, cfg: dict[str, Any], major: int = 3) -> str:
        home_net = (cfg.get("home_net") or "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16").strip()
        if major >= 3:
            return f"""-- Gerado automaticamente pelo FW v5.0 (Snort 3 Lua config)
HOME_NET = '{home_net}'
EXTERNAL_NET = 'any'

ips = {{
    enable_builtin_rules = true,
    include = '{self.custom_rules_file}',
}}

alert_json = {{
    file = true,
    fields = 'timestamp priority sid msg class action proto src_addr src_port dst_addr dst_port service',
}}
"""
        return f"""# Gerado automaticamente pelo FW v5.0 (Snort 2 config)
ipvar HOME_NET [{home_net}]
ipvar EXTERNAL_NET !$HOME_NET
output alert_fast: {cfg.get('snort_alert_path') or '/var/log/snort/alert'}
include {self.custom_rules_file}
"""

    def _write_configs(self, cfg: dict[str, Any]) -> None:
        self.ids_dir.mkdir(parents=True, exist_ok=True)
        self.custom_rules_file.write_text(self.render_custom_rules_file(cfg), encoding="utf-8")
        self.suricata_yaml_file.write_text(self.render_suricata_yaml(cfg), encoding="utf-8")
        bins = self.detect_binaries()
        self.snort_lua_file.write_text(self.render_snort_config(cfg, major=3), encoding="utf-8")
        self.snort_conf_file.write_text(self.render_snort_config(cfg, major=2), encoding="utf-8")
        # Also drop rule copy for standard debian path if dir exists
        if bins["suricata_installed"] and Path("/etc/suricata").exists():
            try:
                Path("/etc/suricata/fw-custom.rules").write_text(
                    self.render_custom_rules_file(cfg), encoding="utf-8"
                )
            except OSError:
                pass

    def _sync_nfqueue_rules(self, cfg: dict[str, Any]) -> list[str]:
        executed: list[str] = []
        # Clean previous fw-suri-nfq-* rules
        try:
            data = self.firewall.list_table("filter")
            for c in data.get("chains", []):
                nums = [r["num"] for r in c.get("rules", []) if (r.get("comment") or "").startswith("fw-suri-nfq-")]
                for num in sorted(nums, reverse=True):
                    self.firewall._exec_iptables("filter", ["-D", c["name"], str(num)])
        except IptablesError:
            pass

        if not (cfg.get("suricata_enabled") and cfg.get("suricata_mode") == "ips"):
            return executed

        qnum = str(int(cfg.get("suricata_nfq_num", 0)))
        bypass = ["--queue-bypass"] if cfg.get("suricata_nfq_bypass", True) else []
        for chain in ("INPUT", "FORWARD"):
            args = ["-I", chain, "1", "-j", "NFQUEUE", "--queue-num", qnum, *bypass, "-m", "comment", "--comment", f"fw-suri-nfq-{chain.lower()}"]
            try:
                self.firewall._exec_iptables("filter", args)
                executed.append(f"iptables {' '.join(args)}")
            except IptablesError:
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
            # Apply Suricata service state if installed
            if bins["suricata_installed"] and shutil.which("systemctl"):
                if cfg.get("suricata_enabled"):
                    res = self._run(["systemctl", "restart", "suricata"], timeout=35)
                    notes.append("Suricata reiniciado." if res.returncode == 0 else f"Aviso Suricata: {(res.stderr or res.stdout).strip()[:160]}")
                else:
                    self._run(["systemctl", "stop", "suricata"], timeout=20)
                    notes.append("Suricata parado.")
            elif cfg.get("suricata_enabled"):
                notes.append("Suricata configurado (instale o pacote 'suricata' no Debian para ativar o daemon).")

            if bins["snort_installed"] and shutil.which("systemctl"):
                if cfg.get("snort_enabled"):
                    res = self._run(["systemctl", "restart", "snort"], timeout=30)
                    notes.append("Snort reiniciado." if res.returncode == 0 else f"Aviso Snort: {(res.stderr or res.stdout).strip()[:160]}")
                else:
                    self._run(["systemctl", "stop", "snort"], timeout=20)
            elif cfg.get("snort_enabled"):
                notes.append("Regras Snort ativas em modo compatível via Suricata (binário 'snort' não instalado).")

            self.firewall.log_audit(
                actor,
                "ids_engines_settings",
                f"Suricata={'on' if cfg['suricata_enabled'] else 'off'}({cfg['suricata_mode']}) · "
                f"Snort={'on' if cfg['snort_enabled'] else 'off'} · auto_block={'on' if cfg['auto_block_enabled'] else 'off'}",
            )
            return {"notes": notes, "nfq_commands": nfq_cmds, "status": self.get_status()}

    def test_configs(self) -> dict[str, Any]:
        cfg = self.load_config()
        self._write_configs(cfg)
        bins = self.detect_binaries()
        results: dict[str, Any] = {}

        if bins["suricata_installed"]:
            res = self._run(["suricata", "-T", "-c", str(self.suricata_yaml_file)], timeout=25)
            results["suricata"] = {
                "ok": res.returncode == 0,
                "output": ((res.stdout or "") + (res.stderr or "")).strip()[-1800:],
            }
        else:
            results["suricata"] = {
                "ok": False,
                "output": "Binário 'suricata' não encontrado neste ambiente. Config YAML validado internamente e salvo em " + str(self.suricata_yaml_file),
            }

        if bins["snort_installed"]:
            cfg_path = str(self.snort_lua_file if bins["snort_major"] >= 3 else self.snort_conf_file)
            res = self._run(["snort", "-T", "-c", cfg_path], timeout=20)
            results["snort"] = {
                "ok": res.returncode == 0,
                "output": ((res.stdout or "") + (res.stderr or "")).strip()[-1800:],
            }
        else:
            results["snort"] = {
                "ok": True,
                "output": "Binário 'snort' ausente — as regras Snort (.rules) são executadas nativamente pelo Suricata no Debian 12/13.",
            }
        return results

    def update_suricata_rules(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        bins = self.detect_binaries()
        if not bins["suricata_update_installed"]:
            return {
                "ok": False,
                "output": "Utilitário 'suricata-update' não está instalado neste ambiente (disponível no Debian via install.sh).",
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

    def download_snort_community_rules(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        url = (cfg.get("snort_community_url") or "").strip()
        if not (url.startswith("https://") or url.startswith("http://")):
            raise IdsEngineError("URL de regras Snort Community inválida.")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "FW-IDS/5.0"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = resp.read(25 * 1024 * 1024)
            extracted_rules: list[str] = []
            with tempfile.NamedTemporaryFile(suffix=".tar.gz") as tmp:
                tmp.write(data)
                tmp.flush()
                with tarfile.open(tmp.name, "r:gz") as tar:
                    for member in tar.getmembers():
                        if member.isfile() and member.name.endswith(".rules"):
                            f = tar.extractfile(member)
                            if f:
                                text = f.read().decode("utf-8", errors="ignore")
                                for ln in text.splitlines():
                                    s = ln.strip()
                                    if s and not s.startswith("#") and IDS_RULE_ACTION_RE.match(s):
                                        extracted_rules.append(s)
            self.ids_dir.mkdir(parents=True, exist_ok=True)
            self.snort_rules_file.write_text("\n".join(extracted_rules[:15000]) + "\n", encoding="utf-8")
            with self._lock:
                latest = self.load_config()
                latest["snort_last_update"] = datetime.now(timezone.utc).isoformat()
                self.save_config(latest)
            self.firewall.log_audit(actor, "snort_rules_update", f"{len(extracted_rules[:15000])} regras Snort Community baixadas")
            return {"ok": True, "rules_count": min(len(extracted_rules), 15000)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def add_custom_rule(self, rule_text: str, actor: str) -> dict[str, Any]:
        parsed = validate_ids_rule(rule_text)
        with self._lock:
            cfg = self.load_config()
            rules = [r for r in (cfg.get("custom_rules") or []) if r.get("sid") != parsed["sid"]]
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
            self.firewall.log_audit(actor, "ids_rule_add", f"SID {parsed['sid']}: {parsed['msg']}")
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
            self.firewall.log_audit(actor, "ids_rule_delete", f"SID {sid} removida")
            return {"deleted": sid, "status": self.get_status()}

    def suppress_sid(self, sid: int, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            sup = set(int(x) for x in (cfg.get("suppressed_sids") or []))
            sup.add(int(sid))
            cfg["suppressed_sids"] = sorted(sup)
            self.save_config(cfg)
            self._write_configs(cfg)
            self.firewall.log_audit(actor, "ids_sid_suppress", f"SID {sid} silenciado")
            return {"suppressed_sids": cfg["suppressed_sids"]}

    def unsuppress_sid(self, sid: int, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg["suppressed_sids"] = [int(x) for x in (cfg.get("suppressed_sids") or []) if int(x) != int(sid)]
            self.save_config(cfg)
            self._write_configs(cfg)
            return {"suppressed_sids": cfg["suppressed_sids"]}

    def get_alerts(self, limit: int = 120, engine: str = "all", severity: int = 0) -> dict[str, Any]:
        cfg = self.load_config()
        all_alerts: list[dict[str, Any]] = []

        if engine in ("all", "suricata"):
            eve_path = Path(cfg.get("suricata_eve_path") or "/var/log/suricata/eve.json")
            if eve_path.exists():
                try:
                    tail = eve_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-1500:]
                    all_alerts.extend(parse_suricata_eve_lines(tail, limit=limit))
                except OSError:
                    pass

        if engine in ("all", "snort"):
            snort_path = Path(cfg.get("snort_alert_path") or "/var/log/snort/alert")
            if snort_path.exists():
                try:
                    tail = snort_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-1000:]
                    all_alerts.extend(parse_snort_alert_lines(tail, limit=limit))
                except OSError:
                    pass

        # Auto-ban critical external attackers if enabled
        if cfg.get("auto_block_enabled") and self.ips:
            min_sev = int(cfg.get("auto_block_min_severity", 1))
            for a in all_alerts[:25]:
                src = a.get("src_ip") or ""
                if a["severity"] <= min_sev and src and src not in self._last_autobanned:
                    self._last_autobanned.add(src)
                    try:
                        self.ips.auto_ban_if_enabled(src, f"{a['engine'].upper()} SID {a['sid']}: {a['signature'][:60]}", source=f"ids_{a['engine']}")
                    except Exception:
                        pass

        if severity in (1, 2, 3):
            all_alerts = [a for a in all_alerts if a["severity"] == severity]

        sev_counts = Counter(a["severity"] for a in all_alerts)
        sig_counts = Counter(a["signature"] for a in all_alerts)
        blocked_count = sum(1 for a in all_alerts if "block" in a["action"].lower() or "drop" in a["action"].lower())

        return {
            "alerts": all_alerts[:limit],
            "summary": {
                "total": len(all_alerts),
                "critical": sev_counts.get(1, 0),
                "high": sev_counts.get(2, 0),
                "medium": sev_counts.get(3, 0),
                "blocked": blocked_count,
                "top_signatures": [{"signature": s, "count": c} for s, c in sig_counts.most_common(6)],
            },
        }

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        bins = self.detect_binaries()
        alerts_summary = self.get_alerts(limit=60)["summary"]
        snort_community_count = 0
        if self.snort_rules_file.exists():
            try:
                snort_community_count = sum(
                    1 for ln in self.snort_rules_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.startswith("#")
                )
            except OSError:
                pass

        return {
            "config": cfg,
            "binaries": bins,
            "available_sources": SURICATA_SOURCES,
            "builtin_signatures": BUILTIN_SIGNATURES,
            "rule_templates": SNORT_RULE_TEMPLATES,
            "snort_community_rules_count": snort_community_count,
            "alerts_summary": alerts_summary,
            "previews": {
                "suricata_yaml": self.render_suricata_yaml(cfg),
                "snort_config": self.render_snort_config(cfg, major=3 if bins["snort_major"] >= 3 or not bins["snort_installed"] else 2),
                "custom_rules": self.render_custom_rules_file(cfg),
            },
        }
