"""IPS & Threat Defense engine using ipset, iptables rate-limits, threat feeds, GeoIP, and auto-ban."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import IpsBanCreate, IpsSettingsUpdate
from .network_manager import NetworkManager

IPSET_BANLIST = "fw_ips_ban"
IPSET_WHITELIST = "fw_ips_allow"
IPSET_FEEDS = "fw_ips_feeds"
IPSET_GEOIP = "fw_ips_geoip"

CHAIN_IPS_IN = "FW_IPS_IN"
CHAIN_IPS_FWD = "FW_IPS_FWD"

MAX_ENTRIES_PER_FEED = 25000
MAX_TOTAL_FEED_ENTRIES = 80000

BUILTIN_FEEDS: list[dict[str, str]] = [
    {
        "id": "spamhaus_drop",
        "label": "Spamhaus DROP",
        "description": "Redes sequestradas e operadas por spam/cibercrime",
        "url": "https://www.spamhaus.org/drop/drop.txt",
    },
    {
        "id": "feodo_c2",
        "label": "Feodo Tracker (Botnet C2)",
        "description": "Servidores de comando e controle (Emotet, Dridex, TrickBot, QakBot)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    },
    {
        "id": "et_compromised",
        "label": "Emerging Threats Compromised",
        "description": "Hosts comprometidos conhecidos com ataques ativos",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    },
    {
        "id": "firehol_l1",
        "label": "FireHOL Level 1",
        "description": "Agregado conservador de ameaças com baixíssimo falso-positivo",
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    },
]

GEOIP_COUNTRY_NAMES: dict[str, str] = {
    "CN": "China",
    "RU": "Rússia",
    "KP": "Coreia do Norte",
    "IR": "Irã",
    "BY": "Belarus",
    "SY": "Síria",
    "UA": "Ucrânia",
    "TR": "Turquia",
    "VN": "Vietnã",
    "IN": "Índia",
    "ID": "Indonésia",
    "PK": "Paquistão",
    "NG": "Nigéria",
    "RO": "Romênia",
    "BG": "Bulgária",
    "BR": "Brasil",
    "US": "Estados Unidos",
}

DEFAULT_IPS_CONFIG: dict[str, Any] = {
    "enabled": False,
    "drop_invalid": True,
    "anti_scan_enabled": True,
    "anti_syn_flood_enabled": True,
    "syn_rate_limit": "60/sec",
    "syn_burst": 120,
    "icmp_rate_limit": "15/sec",
    "icmp_burst": 30,
    "auto_ban_login_failures": True,
    "auto_ban_ttl_minutes": 60,
    "geoip_enabled": False,
    "geoip_blocked_countries": [],
    "enabled_feeds": [],
    "custom_feed_urls": [],
    "whitelist_cidrs": ["127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "banned_ips": [],
    "feed_stats": {},
    "geoip_stats": {},
    "last_feed_update": None,
}

CIDR_TOKEN_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)")


class IpsError(RuntimeError):
    """Raised when an IPS operation fails."""


def parse_ip_feed_text(text: str, max_entries: int = MAX_ENTRIES_PER_FEED) -> list[str]:
    """Safely extract valid IPv4/CIDR entries from a blocklist feed, skipping comments and junk."""
    entries: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//", "<")):
            continue
        match = CIDR_TOKEN_RE.match(line)
        if not match:
            continue
        token = match.group(1)
        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except ValueError:
            continue
        # Skip invalid /0 or multicast/loopback from external feeds
        if net.prefixlen < 8 or net.is_loopback or net.is_multicast:
            continue
        norm = str(net.network_address) if net.prefixlen == 32 else str(net)
        if norm not in seen:
            seen.add(norm)
            entries.append(norm)
            if len(entries) >= max_entries:
                break
    return entries


class IpsManager:
    def __init__(
        self,
        settings: Settings,
        network: NetworkManager,
        firewall: IptablesManager,
        zones_manager: Optional[Any] = None,
        alert_callback: Optional[Callable[[str, str, str], None]] = None,
    ):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.zones = zones_manager
        self.alert_callback = alert_callback
        self.config_file = settings.data_dir / "ips.json"
        self.feeds_dir = settings.data_dir / "ips_feeds"
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _run(
        self,
        args: list[str],
        stdin_text: Optional[str] = None,
        timeout: int = 12,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                args,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))

    def has_ipset(self) -> bool:
        return shutil.which("ipset") is not None

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_IPS_CONFIG))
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

    def _prune_expired_bans(self, cfg: dict[str, Any]) -> bool:
        now = datetime.now(timezone.utc)
        kept: list[dict[str, Any]] = []
        changed = False
        for item in cfg.get("banned_ips", []):
            expires_at = item.get("expires_at")
            if expires_at:
                try:
                    exp_dt = datetime.fromisoformat(expires_at)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if exp_dt <= now:
                        changed = True
                        continue
                except ValueError:
                    pass
            kept.append(item)
        if changed:
            cfg["banned_ips"] = kept
        return changed

    def _is_whitelisted(self, ip_or_cidr: str, whitelist: list[str]) -> bool:
        try:
            target = ipaddress.IPv4Network(ip_or_cidr, strict=False)
        except ValueError:
            return False
        for w in whitelist:
            try:
                wnet = ipaddress.IPv4Network(w, strict=False)
                if target.subnet_of(wnet):
                    return True
            except ValueError:
                continue
        return False

    def _get_wan_interfaces(self) -> list[str]:
        if not self.zones:
            return []
        try:
            zcfg = self.zones.load_config()
            return [
                p["interface"]
                for p in zcfg.get("ports", [])
                if p.get("role") in ("WAN1", "WAN2") and p.get("interface")
            ]
        except Exception:
            return []

    def _sync_ipset(self, set_name: str, entries: list[str], set_type: str = "hash:net") -> bool:
        if not self.has_ipset():
            return False
        tmp_name = f"{set_name}_tmp"
        lines = [
            f"create {tmp_name} {set_type} maxelem 131072 -exist",
            f"flush {tmp_name}",
        ]
        for entry in entries:
            lines.append(f"add {tmp_name} {entry} -exist")
        lines.append(f"create {set_name} {set_type} maxelem 131072 -exist")
        lines.append(f"swap {tmp_name} {set_name}")
        lines.append(f"destroy {tmp_name}")
        res = self._run(["ipset", "restore"], stdin_text="\n".join(lines) + "\n", timeout=20)
        return res.returncode == 0

    def _load_cached_feed_entries(self, feed_ids: list[str]) -> list[str]:
        if not self.feeds_dir.exists():
            return []
        merged: list[str] = []
        seen: set[str] = set()
        for fid in feed_ids:
            path = self.feeds_dir / f"{fid}.txt"
            if not path.exists():
                continue
            try:
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    entry = line.strip()
                    if entry and entry not in seen:
                        seen.add(entry)
                        merged.append(entry)
                        if len(merged) >= MAX_TOTAL_FEED_ENTRIES:
                            return merged
            except OSError:
                continue
        return merged

    def _load_cached_geoip_entries(self, countries: list[str]) -> list[str]:
        if not self.feeds_dir.exists():
            return []
        merged: list[str] = []
        seen: set[str] = set()
        for code in countries:
            path = self.feeds_dir / f"geo_{code.upper()}.txt"
            if not path.exists():
                continue
            try:
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    entry = line.strip()
                    if entry and entry not in seen:
                        seen.add(entry)
                        merged.append(entry)
                        if len(merged) >= MAX_TOTAL_FEED_ENTRIES:
                            return merged
            except OSError:
                continue
        return merged

    def build_iptables_plan(self, cfg: dict[str, Any]) -> list[list[str]]:
        """Generate ordered iptables commands for FW_IPS_IN and FW_IPS_FWD (pure, testable)."""
        if not cfg.get("enabled"):
            return []

        cmds: list[list[str]] = []
        use_ipset = self.has_ipset()
        for chain in (CHAIN_IPS_IN, CHAIN_IPS_FWD):
            # Always whitelist first
            if use_ipset:
                cmds.append(["-A", chain, "-m", "set", "--match-set", IPSET_WHITELIST, "src", "-j", "RETURN"])
            else:
                for cidr in cfg.get("whitelist_cidrs", [])[:32]:
                    cmds.append(["-A", chain, "-s", cidr, "-j", "RETURN"])

            # Explicit banlist
            if use_ipset:
                cmds.append(["-A", chain, "-m", "set", "--match-set", IPSET_BANLIST, "src", "-m", "comment", "--comment", "fw-ips-ban", "-j", "DROP"])
            else:
                for item in cfg.get("banned_ips", [])[:64]:
                    cmds.append(["-A", chain, "-s", item["ip"], "-m", "comment", "--comment", "fw-ips-ban", "-j", "DROP"])

            # Feeds & GeoIP
            if use_ipset and (cfg.get("enabled_feeds") or cfg.get("custom_feed_urls")):
                cmds.append(["-A", chain, "-m", "set", "--match-set", IPSET_FEEDS, "src", "-m", "comment", "--comment", "fw-ips-feed", "-j", "DROP"])
            if use_ipset and cfg.get("geoip_enabled") and cfg.get("geoip_blocked_countries"):
                cmds.append(["-A", chain, "-m", "set", "--match-set", IPSET_GEOIP, "src", "-m", "comment", "--comment", "fw-ips-geoip", "-j", "DROP"])

            # Drop INVALID packets
            if cfg.get("drop_invalid", True):
                cmds.append(["-A", chain, "-m", "conntrack", "--ctstate", "INVALID", "-m", "comment", "--comment", "fw-ips-invalid", "-j", "DROP"])

            # Anti port-scan (NULL, XMAS, FIN-only, SYN+FIN, SYN+RST)
            if cfg.get("anti_scan_enabled", True):
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "ALL", "NONE", "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", "FW-IPS-SCAN: "])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "ALL", "NONE", "-m", "comment", "--comment", "fw-ips-scan-null", "-j", "DROP"])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "ALL", "ALL", "-m", "comment", "--comment", "fw-ips-scan-xmas", "-j", "DROP"])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "SYN,FIN", "SYN,FIN", "-m", "comment", "--comment", "fw-ips-scan-sf", "-j", "DROP"])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN,RST", "-m", "comment", "--comment", "fw-ips-scan-sr", "-j", "DROP"])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "FIN,RST", "FIN,RST", "-m", "comment", "--comment", "fw-ips-scan-fr", "-j", "DROP"])
                cmds.append(["-A", chain, "-p", "tcp", "--tcp-flags", "FIN,ACK", "FIN", "-m", "comment", "--comment", "fw-ips-scan-fin", "-j", "DROP"])

            # Anti SYN-flood & ICMP-flood via hashlimit per source IP
            if cfg.get("anti_syn_flood_enabled", True):
                syn_limit = cfg.get("syn_rate_limit", "60/sec")
                syn_burst = str(int(cfg.get("syn_burst", 120)))
                icmp_limit = cfg.get("icmp_rate_limit", "15/sec")
                icmp_burst = str(int(cfg.get("icmp_burst", 30)))
                hl_name_syn = f"fw_syn_{'in' if chain == CHAIN_IPS_IN else 'fwd'}"
                hl_name_icmp = f"fw_icmp_{'in' if chain == CHAIN_IPS_IN else 'fwd'}"
                cmds.append([
                    "-A", chain, "-p", "tcp", "--syn",
                    "-m", "hashlimit", "--hashlimit-name", hl_name_syn,
                    "--hashlimit-mode", "srcip", "--hashlimit-above", syn_limit,
                    "--hashlimit-burst", syn_burst, "--hashlimit-htable-expire", "10000",
                    "-m", "comment", "--comment", "fw-ips-synflood", "-j", "DROP",
                ])
                cmds.append([
                    "-A", chain, "-p", "icmp", "--icmp-type", "echo-request",
                    "-m", "hashlimit", "--hashlimit-name", hl_name_icmp,
                    "--hashlimit-mode", "srcip", "--hashlimit-above", icmp_limit,
                    "--hashlimit-burst", icmp_burst, "--hashlimit-htable-expire", "10000",
                    "-m", "comment", "--comment", "fw-ips-icmpflood", "-j", "DROP",
                ])

            cmds.append(["-A", chain, "-j", "RETURN"])
        return cmds

    def sync_firewall(self, cfg: Optional[dict[str, Any]] = None) -> list[str]:
        with self._lock:
            current = cfg if cfg is not None else self.load_config()
            self._prune_expired_bans(current)
            executed: list[str] = []

            # Clean old jumps
            for parent, chain in (("INPUT", CHAIN_IPS_IN), ("FORWARD", CHAIN_IPS_FWD)):
                try:
                    data = self.firewall.list_table("filter")
                    for c in data["chains"]:
                        if c["name"] == parent:
                            nums = [r["num"] for r in c["rules"] if r.get("target") == chain]
                            for num in sorted(nums, reverse=True):
                                self.firewall._exec_iptables("filter", ["-D", parent, str(num)])
                except IptablesError:
                    pass
                try:
                    self.firewall._exec_iptables("filter", ["-F", chain])
                except IptablesError:
                    pass

            if not current.get("enabled"):
                return executed

            # Sync ipsets first
            if self.has_ipset():
                self._sync_ipset(IPSET_WHITELIST, current.get("whitelist_cidrs", []))
                self._sync_ipset(IPSET_BANLIST, [b["ip"] for b in current.get("banned_ips", [])])
                feed_ids = list(current.get("enabled_feeds", []))
                for idx in range(len(current.get("custom_feed_urls", []))):
                    feed_ids.append(f"custom_{idx}")
                self._sync_ipset(IPSET_FEEDS, self._load_cached_feed_entries(feed_ids))
                if current.get("geoip_enabled"):
                    self._sync_ipset(IPSET_GEOIP, self._load_cached_geoip_entries(current.get("geoip_blocked_countries", [])))

            # Create chains
            for chain in (CHAIN_IPS_IN, CHAIN_IPS_FWD):
                try:
                    self.firewall._exec_iptables("filter", ["-N", chain])
                except IptablesError:
                    pass

            for args in self.build_iptables_plan(current):
                try:
                    self.firewall._exec_iptables("filter", args)
                    executed.append(f"iptables {' '.join(args)}")
                except IptablesError:
                    # Gracefully skip unsupported match extensions (e.g., hashlimit in minimal containers)
                    continue

            wan_ifaces = self._get_wan_interfaces()
            for parent, chain in (("INPUT", CHAIN_IPS_IN), ("FORWARD", CHAIN_IPS_FWD)):
                try:
                    if wan_ifaces:
                        for w in reversed(wan_ifaces):
                            self.firewall._exec_iptables("filter", ["-I", parent, "1", "-i", w, "-j", chain])
                            executed.append(f"iptables -I {parent} 1 -i {w} -j {chain}")
                    else:
                        self.firewall._exec_iptables("filter", ["-I", parent, "1", "-j", chain])
                        executed.append(f"iptables -I {parent} 1 -j {chain}")
                except IptablesError:
                    pass

            return executed

    def update_settings(self, req: IpsSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.update(req.model_dump())
            self._prune_expired_bans(cfg)
            self.save_config(cfg)
            cmds = self.sync_firewall(cfg)
            self.firewall.log_audit(
                actor,
                "ips_settings",
                f"IPS={'ativo' if req.enabled else 'inativo'} · feeds={len(req.enabled_feeds)} · geoip={len(req.geoip_blocked_countries)}",
            )
            return {"settings": self.get_status(), "commands": cmds}

    def ban_ip(self, req: IpsBanCreate, source: str = "manual", actor: str = "admin") -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            self._prune_expired_bans(cfg)
            whitelist = cfg.get("whitelist_cidrs", [])
            if source != "manual" and self._is_whitelisted(req.ip, whitelist):
                return {"skipped": True, "reason": "IP protegido pela whitelist."}

            if req.ip in ("127.0.0.1", "127.0.0.1/32"):
                raise IpsError("Não é permitido banir 127.0.0.1.")

            expires_at = None
            if req.ttl_minutes > 0:
                expires_at = (datetime.now(timezone.utc) + timedelta(minutes=req.ttl_minutes)).isoformat()

            entry = {
                "ip": req.ip,
                "reason": req.reason[:120],
                "source": source,
                "banned_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": expires_at,
                "ttl_minutes": req.ttl_minutes,
            }
            bans = [b for b in cfg.get("banned_ips", []) if b.get("ip") != req.ip]
            bans.insert(0, entry)
            cfg["banned_ips"] = bans[:500]
            self.save_config(cfg)

            if self.has_ipset() and cfg.get("enabled"):
                self._run(["ipset", "add", IPSET_BANLIST, req.ip, "-exist"])
            elif cfg.get("enabled"):
                self.sync_firewall(cfg)

            self.firewall.log_audit(actor, "ips_ban", f"{req.ip} ({source}): {req.reason}")
            if self.alert_callback:
                try:
                    self.alert_callback(
                        "ips_ban",
                        f"IPS: IP banido ({req.ip})",
                        f"Origem: {source} | Motivo: {req.reason} | TTL: {req.ttl_minutes or 'permanente'} min",
                    )
                except Exception:
                    pass
            return {"entry": entry, "status": self.get_status()}

    def unban_ip(self, ip: str, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            before = len(cfg.get("banned_ips", []))
            cfg["banned_ips"] = [b for b in cfg.get("banned_ips", []) if b.get("ip") != ip]
            if len(cfg["banned_ips"]) == before:
                raise IpsError(f"IP '{ip}' não encontrado na lista de banidos.")
            self.save_config(cfg)
            if self.has_ipset():
                self._run(["ipset", "del", IPSET_BANLIST, ip])
            elif cfg.get("enabled"):
                self.sync_firewall(cfg)
            self.firewall.log_audit(actor, "ips_unban", f"{ip} desbanido")
            return {"unbanned": ip, "status": self.get_status()}

    def auto_ban_if_enabled(self, ip: str, reason: str, source: str = "login_bruteforce") -> None:
        cfg = self.load_config()
        if not cfg.get("enabled") or not cfg.get("auto_ban_login_failures", True):
            return
        try:
            ttl = int(cfg.get("auto_ban_ttl_minutes", 60))
            self.ban_ip(IpsBanCreate(ip=ip, reason=reason, ttl_minutes=ttl), source=source, actor="ips-autoban")
        except Exception:
            pass

    def _download_text(self, url: str, timeout: int = 12) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "FW-IPS/3.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(8 * 1024 * 1024)
            return raw.decode("utf-8", errors="ignore")

    def refresh_feeds_and_geoip(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        self.feeds_dir.mkdir(parents=True, exist_ok=True)

        feeds_map = {f["id"]: f["url"] for f in BUILTIN_FEEDS}
        feed_stats: dict[str, Any] = {}
        geoip_stats: dict[str, Any] = {}
        errors: list[str] = []

        for fid in cfg.get("enabled_feeds", []):
            url = feeds_map.get(fid)
            if not url:
                continue
            try:
                text = self._download_text(url)
                entries = parse_ip_feed_text(text)
                (self.feeds_dir / f"{fid}.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
                feed_stats[fid] = {"count": len(entries), "updated_at": datetime.now(timezone.utc).isoformat()}
            except Exception as exc:
                errors.append(f"Feed '{fid}': {exc}")

        for idx, url in enumerate(cfg.get("custom_feed_urls", [])):
            fid = f"custom_{idx}"
            try:
                text = self._download_text(url)
                entries = parse_ip_feed_text(text)
                (self.feeds_dir / f"{fid}.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
                feed_stats[fid] = {"count": len(entries), "url": url, "updated_at": datetime.now(timezone.utc).isoformat()}
            except Exception as exc:
                errors.append(f"Feed custom '{url}': {exc}")

        if cfg.get("geoip_enabled"):
            for code in cfg.get("geoip_blocked_countries", []):
                cc = code.lower()
                url = f"https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
                try:
                    text = self._download_text(url)
                    entries = parse_ip_feed_text(text, max_entries=MAX_ENTRIES_PER_FEED)
                    (self.feeds_dir / f"geo_{code.upper()}.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
                    geoip_stats[code.upper()] = {"count": len(entries), "updated_at": datetime.now(timezone.utc).isoformat()}
                except Exception as exc:
                    errors.append(f"GeoIP '{code}': {exc}")

        with self._lock:
            latest = self.load_config()
            latest["feed_stats"] = {**latest.get("feed_stats", {}), **feed_stats}
            latest["geoip_stats"] = {**latest.get("geoip_stats", {}), **geoip_stats}
            latest["last_feed_update"] = datetime.now(timezone.utc).isoformat()
            self.save_config(latest)
            if latest.get("enabled"):
                self.sync_firewall(latest)

        self.firewall.log_audit(actor, "ips_refresh_feeds", f"{len(feed_stats)} feeds e {len(geoip_stats)} países atualizados ({len(errors)} erros)")
        return {"feed_stats": feed_stats, "geoip_stats": geoip_stats, "errors": errors, "status": self.get_status()}

    def _get_drop_counters(self) -> dict[str, int]:
        counts = {"ban": 0, "feed": 0, "geoip": 0, "invalid": 0, "scan": 0, "flood": 0, "total": 0}
        try:
            data = self.firewall.list_table("filter")
            for c in data.get("chains", []):
                if c["name"] not in (CHAIN_IPS_IN, CHAIN_IPS_FWD):
                    continue
                for r in c.get("rules", []):
                    cm = r.get("comment") or ""
                    pkts = int(r.get("packets") or 0)
                    if not cm.startswith("fw-ips-"):
                        continue
                    counts["total"] += pkts
                    if cm == "fw-ips-ban":
                        counts["ban"] += pkts
                    elif cm == "fw-ips-feed":
                        counts["feed"] += pkts
                    elif cm == "fw-ips-geoip":
                        counts["geoip"] += pkts
                    elif cm == "fw-ips-invalid":
                        counts["invalid"] += pkts
                    elif cm.startswith("fw-ips-scan"):
                        counts["scan"] += pkts
                    elif cm.endswith("flood"):
                        counts["flood"] += pkts
        except Exception:
            pass
        return counts

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            if self._prune_expired_bans(cfg):
                self.save_config(cfg)
            feed_total = sum(int(v.get("count", 0)) for v in cfg.get("feed_stats", {}).values() if isinstance(v, dict))
            geoip_total = sum(int(v.get("count", 0)) for v in cfg.get("geoip_stats", {}).values() if isinstance(v, dict))
            return {
                "config": {k: v for k, v in cfg.items() if k not in ("banned_ips", "feed_stats", "geoip_stats")},
                "banned_ips": cfg.get("banned_ips", []),
                "builtin_feeds": BUILTIN_FEEDS,
                "geoip_countries": [{"code": k, "name": v} for k, v in GEOIP_COUNTRY_NAMES.items()],
                "feed_stats": cfg.get("feed_stats", {}),
                "geoip_stats": cfg.get("geoip_stats", {}),
                "totals": {
                    "banned_count": len(cfg.get("banned_ips", [])),
                    "feed_entries": feed_total,
                    "geoip_entries": geoip_total,
                    "drops": self._get_drop_counters(),
                },
                "ipset_available": self.has_ipset(),
            }

    def start_background_tasks(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="fw-ips-worker")
            self._thread.start()

    def stop_background_tasks(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        ticks = 0
        while not self._stop_event.is_set():
            self._stop_event.wait(60)
            if self._stop_event.is_set():
                break
            ticks += 1
            try:
                cfg = self.load_config()
                if self._prune_expired_bans(cfg):
                    self.save_config(cfg)
                    if cfg.get("enabled"):
                        self.sync_firewall(cfg)
                # Refresh threat feeds every 12 hours when enabled
                if ticks % 720 == 0 and cfg.get("enabled") and (
                    cfg.get("enabled_feeds") or cfg.get("custom_feed_urls") or cfg.get("geoip_enabled")
                ):
                    self.refresh_feeds_and_geoip(actor="ips-scheduler")
            except Exception:
                pass
