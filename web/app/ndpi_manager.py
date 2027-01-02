"""FW v8.0 Phase 4 — Layer-7 Deep Packet Inspection (nDPI / ndpiReader) Manager & Protocol Policies."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NFT_FAMILY, TABLE_MAP, NftablesError, NftablesManager

SET_NDPI_BLOCKED = "ndpi_blocked_v4"

# Curated catalog of high-value L7 protocols for NGFW policies
NDPI_PROTOCOL_CATALOG: list[dict[str, Any]] = [
    {"id": "QUIC", "label": "QUIC / HTTP3", "category": "Evasão / Transporte", "port_rule": "udp dport 443", "description": "Força fallback para TCP/443 inspecionável (TLS SNI / Proxy)."},
    {"id": "AnyDesk", "label": "AnyDesk", "category": "Acesso Remoto", "port_rule": "tcp dport { 6568, 7070 }", "description": "Bloqueia ou monitora acesso remoto AnyDesk (inclusive túnel 443 via DPI)."},
    {"id": "TeamViewer", "label": "TeamViewer", "category": "Acesso Remoto", "port_rule": "tcp dport 5938", "description": "Identifica sessões TeamViewer em portas padrão ou encapsuladas."},
    {"id": "Tor", "label": "Tor / SOCKS Anonymizer", "category": "Evasão / Anonimato", "port_rule": "tcp dport { 9050, 9150 }", "description": "Impede evasão via rede Tor (bridges/nodes detectados via nDPI)."},
    {"id": "BitTorrent", "label": "BitTorrent / P2P", "category": "P2P & Downloads", "port_rule": "tcp dport 6881-6889", "description": "Tráfego P2P e torrents de alto consumo."},
    {"id": "DoH_DoT", "label": "DoH / DoT (DNS Criptografado)", "category": "Evasão DNS", "port_rule": "tcp dport 853", "description": "Impede contorno do filtro DNSBL/L7 por DNS-over-TLS/HTTPS."},
    {"id": "WireGuard", "label": "WireGuard / VPN Externa", "category": "Túneis & VPN", "port_rule": "", "description": "Detecta túneis WireGuard/OpenVPN não autorizados via DPI."},
    {"id": "OpenVPN", "label": "OpenVPN", "category": "Túneis & VPN", "port_rule": "", "description": "Identifica OpenVPN mesmo encapsulado na porta TCP/443."},
    {"id": "Teams", "label": "Microsoft Teams", "category": "Produtividade / VoIP", "port_rule": "", "description": "Ideal para priorização QoS (marca DSCP EF/AF41)."},
    {"id": "Zoom", "label": "Zoom Meetings", "category": "Produtividade / VoIP", "port_rule": "", "description": "Ideal para priorização QoS de reuniões."},
    {"id": "Telegram", "label": "Telegram", "category": "Mensageiros", "port_rule": "", "description": "Detecção de tráfego e chamadas Telegram."},
    {"id": "WhatsApp", "label": "WhatsApp", "category": "Mensageiros", "port_rule": "", "description": "Detecção de mensagens e chamadas WhatsApp."},
    {"id": "Discord", "label": "Discord", "category": "Mensageiros", "port_rule": "", "description": "Voz/chat Discord."},
    {"id": "TikTok", "label": "TikTok", "category": "Redes Sociais", "port_rule": "", "description": "Streaming curto TikTok."},
    {"id": "YouTube", "label": "YouTube", "category": "Streaming", "port_rule": "", "description": "Streaming de vídeo YouTube."},
    {"id": "Netflix", "label": "Netflix", "category": "Streaming", "port_rule": "", "description": "Streaming de vídeo Netflix."},
]

CATALOG_MAP = {p["id"].lower(): p for p in NDPI_PROTOCOL_CATALOG}

DEFAULT_NDPI_CONFIG: dict[str, Any] = {
    "enabled": False,
    "interface": "",  # empty = auto-detect LAN/WAN1
    "scan_seconds": 5,
    "policies": [
        # Default safe disabled templates can be added by user or toggled
    ],
    "last_scan_at": None,
}

_PROTO_RE = re.compile(r"^[A-Za-z0-9._\-/]{2,32}$")
_IFACE_SAFE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,15}$")
_DETECTED_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9._\-/]+)\s+packets:\s*(\d+)\s+bytes:\s*(\d+)\s+flows:\s*(\d+)",
    re.IGNORECASE,
)


def parse_ndpi_reader_output(stdout: str, json_text: str = "") -> dict[str, Any]:
    """Parse ndpiReader JSON (-k ... -K json) and/or text summary into structured protocols & blocked IPs."""
    proto_agg: dict[str, dict[str, Any]] = {}
    flows_sample: list[dict[str, Any]] = []
    total_flows = 0

    # 1. Preferred: serialized JSON lines from `-K json -k <file>`
    if json_text:
        for raw in json_text.splitlines():
            ln = raw.strip()
            if not ln or not ln.startswith("{"):
                continue
            try:
                ev = json.loads(ln)
            except json.JSONDecodeError:
                continue
            proto_info = ev.get("ndpi") or {}
            app_proto = str(proto_info.get("proto") or ev.get("detected_protocol") or ev.get("proto") or "Unknown")
            # ndpiReader often outputs "TLS.YouTube" or "QUIC.Google"
            top_proto = app_proto.split(".")[-1] if "." in app_proto else app_proto
            cat = str(proto_info.get("category") or ev.get("category") or "")
            pkts = int(ev.get("src2dst_packets", 0) or 0) + int(ev.get("dst2src_packets", 0) or 0)
            bts = int(ev.get("src2dst_bytes", 0) or 0) + int(ev.get("dst2src_bytes", 0) or 0)
            dst_ip = str(ev.get("dest_ip") or ev.get("dst_ip") or "")
            src_ip = str(ev.get("src_ip") or "")
            dst_port = int(ev.get("dest_port") or ev.get("dst_port") or 0)
            encrypted = bool(proto_info.get("encrypted", False))
            risk = proto_info.get("flow_risk") or {}

            bucket = proto_agg.setdefault(
                top_proto,
                {"protocol": top_proto, "full_name": app_proto, "category": cat, "flows": 0, "packets": 0, "bytes": 0, "encrypted": encrypted, "remote_ips": []},
            )
            bucket["flows"] += 1
            bucket["packets"] += pkts
            bucket["bytes"] += bts
            if encrypted:
                bucket["encrypted"] = True
            if dst_ip and len(bucket["remote_ips"]) < 32 and dst_ip not in bucket["remote_ips"]:
                bucket["remote_ips"].append(dst_ip)
            total_flows += 1

            if len(flows_sample) < 60:
                flows_sample.append({
                    "protocol": app_proto,
                    "category": cat,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "packets": pkts,
                    "bytes": bts,
                    "encrypted": encrypted,
                    "has_risk": bool(risk),
                })

    # 2. Fallback / supplement: stdout text summary ("Detected protocols:")
    if not proto_agg and stdout:
        for line in stdout.splitlines():
            m = _DETECTED_LINE_RE.match(line)
            if not m:
                continue
            pname = m.group(1).strip()
            pkts = int(m.group(2))
            bts = int(m.group(3))
            flws = int(m.group(4))
            proto_agg[pname] = {
                "protocol": pname,
                "full_name": pname,
                "category": "",
                "flows": flws,
                "packets": pkts,
                "bytes": bts,
                "encrypted": pname.upper() in ("TLS", "QUIC", "SSH", "WIREGUARD", "OPENVPN", "TOR"),
                "remote_ips": [],
            }
            total_flows += flws

    protocols = sorted(proto_agg.values(), key=lambda x: (x["bytes"], x["flows"]), reverse=True)
    return {
        "total_flows": total_flows,
        "protocols": protocols,
        "flows_sample": flows_sample,
        "detected_count": len(protocols),
    }


def _run_ndpi_scan_direct(interface: str, duration_sec: int = 5) -> dict[str, Any]:
    ndpi_bin = shutil.which("ndpiReader")
    if not ndpi_bin:
        return {"ok": False, "error": "Pacote 'libndpi-bin' (ndpiReader) não instalado. Instale via Pacotes & Módulos -> DPI / nDPI."}
    if not _IFACE_SAFE_RE.match(interface):
        return {"ok": False, "error": f"Interface inválida: {interface!r}"}
    dur = max(2, min(20, int(duration_sec)))
    with tempfile.NamedTemporaryFile(prefix="fw_ndpi_", suffix=".json", delete=False) as tf:
        json_path = Path(tf.name)
    try:
        cmd = [ndpi_bin, "-i", interface, "-s", str(dur), "-K", "json", "-k", str(json_path), "-q"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=dur + 15, check=False)
        jtext = json_path.read_text(encoding="utf-8", errors="ignore") if json_path.exists() else ""
        parsed = parse_ndpi_reader_output(res.stdout or "", jtext)
        return {
            "ok": res.returncode == 0 or parsed["detected_count"] > 0,
            "interface": interface,
            "duration_sec": dur,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            **parsed,
            "stderr": (res.stderr or "")[:400] if res.returncode != 0 else "",
        }
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"Erro ao executar ndpiReader: {exc}"}
    finally:
        try:
            json_path.unlink(missing_ok=True)
        except OSError:
            pass


class NdpiManager:
    def __init__(self, settings: Settings, firewall: NftablesManager, zones_manager: Optional[Any] = None):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.config_file = settings.data_dir / "ndpi.json"
        self.state_file = settings.data_dir / "ndpi_state.json"
        self._lock = threading.RLock()

    @property
    def _eng(self) -> Optional[Any]:
        return getattr(self.firewall, "engine_client", None)

    def detect(self) -> dict[str, Any]:
        ndpi_bin = shutil.which("ndpiReader")
        version = ""
        if ndpi_bin and self._eng is None:
            try:
                res = subprocess.run([ndpi_bin, "-h"], capture_output=True, text=True, timeout=4, check=False)
                first = ((res.stdout or res.stderr).splitlines() or [""])[0]
                version = first.strip()[:80]
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return {
            "installed": bool(ndpi_bin),
            "binary": ndpi_bin or "",
            "version": version,
            "package": "libndpi-bin",
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_NDPI_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_NDPI_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _load_last_scan(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"total_flows": 0, "protocols": [], "flows_sample": [], "detected_count": 0}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"total_flows": 0, "protocols": [], "flows_sample": [], "detected_count": 0}
        except (OSError, json.JSONDecodeError):
            return {"total_flows": 0, "protocols": [], "flows_sample": [], "detected_count": 0}

    def _save_last_scan(self, data: dict[str, Any]) -> None:
        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except OSError:
            pass

    def _resolve_interface(self, cfg: dict[str, Any]) -> str:
        explicit = str(cfg.get("interface") or "").strip()
        if explicit and _IFACE_SAFE_RE.match(explicit):
            return explicit
        if self.zones:
            try:
                zcfg = self.zones.load_config()
                for role in ("LAN", "WAN1", "WAN2"):
                    for p in zcfg.get("ports") or []:
                        if p.get("role") == role and p.get("interface"):
                            return str(p["interface"])
            except Exception:
                pass
        return "eth0"

    def sync_policies_to_nft(self, cfg: dict[str, Any], last_scan: Optional[dict[str, Any]] = None) -> list[str]:
        """Compile active nDPI protocol policies into native nftables filter/mangle rules."""
        executed: list[str] = []
        self.firewall.ensure_base_tables()
        self.firewall.delete_rules_by_comment_prefix("filter", "fw-ndpi-")
        self.firewall.delete_rules_by_comment_prefix("mangle", "fw-ndpi-")

        if not cfg.get("enabled"):
            return executed

        tf = TABLE_MAP["filter"]
        tm = TABLE_MAP["mangle"]
        cmds: list[str] = [
            f'add rule {NFT_FAMILY} {tf} FORWARD ip daddr @{SET_NDPI_BLOCKED} counter drop comment "fw-ndpi-set-drop"'
        ]
        scan_protos = {
            str(p.get("protocol") or "").lower(): p
            for p in ((last_scan or self._load_last_scan()).get("protocols") or [])
        }

        dynamic_ips: list[str] = []
        for pol in (cfg.get("policies") or []):
            if not isinstance(pol, dict) or not pol.get("enabled", True):
                continue
            proto = str(pol.get("protocol") or "").strip()
            action = str(pol.get("action") or "alert").strip()
            if not _PROTO_RE.match(proto):
                continue
            meta = CATALOG_MAP.get(proto.lower())
            port_rule = meta.get("port_rule") if meta else ""

            if action == "drop":
                if port_rule:
                    cmds.append(f'insert rule {NFT_FAMILY} {tf} FORWARD {port_rule} counter drop comment "fw-ndpi-drop-{proto.lower()}"')
                matched = scan_protos.get(proto.lower())
                if matched:
                    for rip in matched.get("remote_ips") or []:
                        try:
                            ip_obj = ipaddress.ip_address(rip)
                            if ip_obj.version == 4 and not ip_obj.is_private and not ip_obj.is_loopback:
                                dynamic_ips.append(str(ip_obj))
                        except ValueError:
                            continue
            elif action == "qos_high":
                if port_rule:
                    cmds.append(f'insert rule {NFT_FAMILY} {tm} FORWARD {port_rule} ip dscp set ef counter comment "fw-ndpi-qoshi-{proto.lower()}"')
            elif action == "qos_low":
                if port_rule:
                    cmds.append(f'insert rule {NFT_FAMILY} {tm} FORWARD {port_rule} ip dscp set cs1 counter comment "fw-ndpi-qoslo-{proto.lower()}"')

        try:
            self.firewall.exec_rule_batch(cmds)
            executed = [f"nft {c}" for c in cmds]
            for ip_s in sorted(set(dynamic_ips))[:500]:
                self.firewall.add_set_element(SET_NDPI_BLOCKED, ip_s, timeout="2h")
        except NftablesError:
            pass
        return executed

    def run_scan(self, actor: str, interface: str = "", duration_sec: int = 5) -> dict[str, Any]:
        cfg = self.load_config()
        ifc = (interface or "").strip() or self._resolve_interface(cfg)
        dur = max(2, min(20, int(duration_sec or cfg.get("scan_seconds") or 5)))
        if self._eng is not None:
            res = dict(self._eng.call("ndpi_scan", {"interface": ifc, "duration_sec": dur}, timeout=dur + 20.0))
        else:
            res = _run_ndpi_scan_direct(ifc, dur)

        if res.get("ok"):
            self._save_last_scan(res)
            cfg["last_scan_at"] = res.get("scanned_at")
            self.save_config(cfg)
            if cfg.get("enabled"):
                self.sync_policies_to_nft(cfg, last_scan=res)
            self.firewall.log_audit(actor, "ndpi_scan", f"iface={ifc} flows={res.get('total_flows', 0)} protos={res.get('detected_count', 0)}")
        return {"scan": res, "status": self.get_status()}

    def update_settings(self, updates: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            if "enabled" in updates:
                cfg["enabled"] = bool(updates["enabled"])
            if "interface" in updates:
                ifc = str(updates["interface"] or "").strip()
                if ifc and not _IFACE_SAFE_RE.match(ifc):
                    raise ValueError(f"Interface inválida: {ifc!r}")
                cfg["interface"] = ifc
            if "scan_seconds" in updates:
                cfg["scan_seconds"] = max(2, min(20, int(updates["scan_seconds"] or 5)))
            if "policies" in updates and isinstance(updates["policies"], list):
                cleaned: list[dict[str, Any]] = []
                for p in updates["policies"][:64]:
                    if not isinstance(p, dict):
                        continue
                    proto = str(p.get("protocol") or "").strip()
                    action = str(p.get("action") or "alert").strip()
                    if not _PROTO_RE.match(proto) or action not in ("drop", "qos_high", "qos_low", "alert"):
                        continue
                    cleaned.append({
                        "protocol": proto,
                        "action": action,
                        "enabled": bool(p.get("enabled", True)),
                        "note": str(p.get("note") or "")[:80],
                    })
                cfg["policies"] = cleaned
            self.save_config(cfg)
            cmds = self.sync_policies_to_nft(cfg)
            self.firewall.log_audit(actor, "ndpi_settings", f"enabled={cfg['enabled']} policies={len(cfg['policies'])}")
            return {"commands": cmds, "status": self.get_status()}

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        last = self._load_last_scan()
        return {
            "config": cfg,
            "system": self.detect(),
            "resolved_interface": self._resolve_interface(cfg),
            "catalog": NDPI_PROTOCOL_CATALOG,
            "last_scan": last,
        }
