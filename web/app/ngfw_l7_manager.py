"""Layer 7 App-ID Control & pfBlockerNG-style DNSBL Manager (via dnsmasq, zero client proxy needed)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)

APP_ID_CATALOG: list[dict[str, Any]] = [
    {
        "id": "social",
        "name": "Redes Sociais",
        "icon": "social",
        "description": "Facebook, Instagram, TikTok, X/Twitter, Snapchat, Threads e LinkedIn.",
        "domains": [
            "facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com",
            "tiktok.com", "tiktokcdn.com", "musical.ly", "twitter.com", "x.com",
            "twimg.com", "snapchat.com", "threads.net", "pinterest.com",
        ],
    },
    {
        "id": "video",
        "name": "Streaming de Vídeo",
        "icon": "video",
        "description": "YouTube, Netflix, Twitch, Prime Video, Disney+ e Globoplay.",
        "domains": [
            "youtube.com", "googlevideo.com", "youtu.be", "ytimg.com",
            "netflix.com", "nflxvideo.net", "twitch.tv", "ttvnw.net",
            "primevideo.com", "disneyplus.com", "globoplay.globo.com", "hbo.com", "max.com",
        ],
    },
    {
        "id": "messaging",
        "name": "Mensageria & Chat",
        "icon": "chat",
        "description": "WhatsApp, Telegram, Discord, Signal e Skype.",
        "domains": [
            "whatsapp.com", "whatsapp.net", "telegram.org", "t.me",
            "discord.com", "discord.gg", "discordapp.com", "signal.org", "web.whatsapp.com",
        ],
    },
    {
        "id": "games",
        "name": "Jogos Online",
        "icon": "game",
        "description": "Steam, Epic Games, Roblox, Riot/Valorant, Battle.net, Xbox e PlayStation.",
        "domains": [
            "steampowered.com", "steamcommunity.com", "steamcontent.com",
            "epicgames.com", "fortnite.com", "roblox.com", "riotgames.com",
            "leagueoflegends.com", "battle.net", "ea.com", "playstation.net", "xboxlive.com",
        ],
    },
    {
        "id": "remote_access",
        "name": "Acesso Remoto",
        "icon": "remote",
        "description": "AnyDesk, TeamViewer, RustDesk, LogMeIn e Parsec.",
        "domains": [
            "anydesk.com", "teamviewer.com", "rustdesk.com", "logmein.com",
            "parsec.app", "splashtop.com", "supremocontrol.com",
        ],
    },
    {
        "id": "p2p_proxy",
        "name": "P2P, Tor & Proxies",
        "icon": "proxy",
        "description": "Tor Project, trackers BitTorrent populares e proxies web anônimos.",
        "domains": [
            "torproject.org", "thepiratebay.org", "1337x.to", "rarbg.to",
            "yts.mx", "hidemyass.com", "proxysite.com", "kproxy.com",
        ],
    },
    {
        "id": "ai_tools",
        "name": "Ferramentas de IA",
        "icon": "ai",
        "description": "ChatGPT, Claude, Perplexity, Midjourney e Character.ai.",
        "domains": [
            "openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
            "perplexity.ai", "midjourney.com", "character.ai", "poe.com",
        ],
    },
    {
        "id": "gambling",
        "name": "Apostas & Bets",
        "icon": "bet",
        "description": "Plataformas de apostas esportivas, cassinos e loterias online.",
        "domains": [
            "bet365.com", "betano.com", "sportingbet.com", "pixbet.com",
            "blaze.com", "stake.com", "1xbet.com", "betfair.com", "kto.com", "estrelabet.com",
        ],
    },
    {
        "id": "crypto_mining",
        "name": "Crypto-Mining & WebMiner",
        "icon": "crypto",
        "description": "Pools Stratum web e scripts de mineração em navegador.",
        "domains": [
            "coinhive.com", "cryptoloot.pro", "minergate.com", "nicehash.com",
            "nanopool.org", "ethermine.org", "f2pool.com", "unmineable.com", "supportxmr.com",
        ],
    },
    {
        "id": "ads_trackers",
        "name": "Ads & Telemetria",
        "icon": "ad",
        "description": "Redes de anúncios invasivos e rastreadores comportamentais.",
        "domains": [
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adnxs.com", "taboola.com", "outbrain.com", "scorecardresearch.com",
            "criteo.com", "popads.net", "propellerads.com",
        ],
    },
    {
        "id": "adult",
        "name": "Conteúdo Adulto",
        "icon": "shield",
        "description": "Principais domínios de conteúdo impróprio (+18).",
        "domains": [
            "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
            "redtube.com", "onlyfans.com", "chaturbate.com", "stripchat.com",
        ],
    },
    {
        "id": "shopping",
        "name": "Marketplaces & Compras",
        "icon": "shop",
        "description": "E-commerce e marketplaces para controle de produtividade.",
        "domains": [
            "mercadolivre.com.br", "shopee.com.br", "aliexpress.com",
            "shein.com", "temu.com", "magazineluiza.com.br", "amazon.com.br",
        ],
    },
]

DNSBL_FEEDS: list[dict[str, str]] = [
    {
        "id": "stevenblack",
        "label": "StevenBlack Unified Hosts",
        "category": "Ads + Malware",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "description": "Lista unificada consagrada de adware, rastreadores e malware.",
    },
    {
        "id": "oisd_small",
        "label": "OISD Small (Baixo Falso-Positivo)",
        "category": "Ads + Phishing",
        "url": "https://small.oisd.nl/domainswild",
        "description": "Otimizada para escritórios e residências sem quebrar sites legítimos.",
    },
    {
        "id": "urlhaus",
        "label": "Abuse.ch URLHaus Hostfile",
        "category": "Malware C2",
        "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
        "description": "Domínios ativos usados para distribuição de malware e botnets.",
    },
    {
        "id": "phishing_army",
        "label": "Phishing Army Extended",
        "category": "Phishing",
        "url": "https://phishing.army/download/phishing_army_blocklist.txt",
        "description": "Proteção contra páginas falsas de bancos, credenciais e golpes.",
    },
    {
        "id": "hagezi_light",
        "label": "HaGeZi Multi Light",
        "category": "Multi-Threat",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
        "description": "Camada leve contra phishing, scam, rastreadores e anúncios.",
    },
]

DEFAULT_L7_CONFIG: dict[str, Any] = {
    "enabled": False,
    "blocked_apps": [],
    "dnsbl_feeds": ["urlhaus", "phishing_army"],
    "custom_blocked_domains": [],
    "whitelist_domains": ["gov.br", "microsoft.com", "windowsupdate.com", "debian.org"],
    "sinkhole_ip": "0.0.0.0",
    "max_domains_per_feed": 25000,
    "last_update": None,
    "feed_counts": {},
}


class NgfwL7Error(RuntimeError):
    """Raised on L7 App-ID or DNSBL validation/apply error."""


def normalize_domain(raw: str) -> str:
    d = (raw or "").strip().lower()
    for prefix in ("https://", "http://", "*.", "www."):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not d or not DOMAIN_RE.match(d):
        raise NgfwL7Error(f"Domínio inválido: '{raw}'")
    return d


def parse_dnsbl_text(text: str, max_entries: int = 25000) -> list[str]:
    """Parse hosts-format, plain domain list, or Adblock/domainswild lines safely."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!", ";", "[")):
            continue
        # Remove inline comments
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        candidate = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::") else parts[0]
        candidate = candidate.lower().lstrip("*.").strip(".")
        if candidate in ("localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"):
            continue
        if DOMAIN_RE.match(candidate) and candidate not in seen:
            seen.add(candidate)
            out.append(candidate)
            if len(out) >= max_entries:
                break
    return out


class NgfwL7Manager:
    def __init__(self, settings: Settings, firewall: NftablesManager):
        self.settings = settings
        self.firewall = firewall
        self.config_file = settings.data_dir / "ngfw_l7.json"
        self.dnsbl_dir = settings.data_dir / "dnsbl"
        self.dnsmasq_dropin = Path("/etc/dnsmasq.d/98-fw-dnsbl.conf")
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

    def detect_zenarmor(self) -> dict[str, Any]:
        installed = bool(shutil.which("eastpect") or Path("/usr/local/zenarmor").exists() or Path("/etc/zenarmor").exists())
        svc_state = "unavailable"
        if installed and shutil.which("systemctl"):
            res = self._run(["systemctl", "is-active", "eastpect"], timeout=4)
            st = (res.stdout or "").strip().lower()
            svc_state = st if st in ("active", "inactive", "failed") else "inactive"
        return {"installed": installed, "service_state": svc_state}

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_L7_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_L7_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _collect_blocked_domains(self, cfg: dict[str, Any]) -> tuple[list[str], dict[str, int]]:
        whitelist = {d.lower().lstrip("*.") for d in (cfg.get("whitelist_domains") or [])}
        app_map = {a["id"]: a for a in APP_ID_CATALOG}
        domains: set[str] = set()
        breakdown = {"apps": 0, "custom": 0, "feeds": 0}

        if not cfg.get("enabled"):
            return [], breakdown

        for app_id in cfg.get("blocked_apps") or []:
            meta = app_map.get(app_id)
            if not meta:
                continue
            for d in meta["domains"]:
                if d not in whitelist:
                    domains.add(d)
                    breakdown["apps"] += 1

        for d in cfg.get("custom_blocked_domains") or []:
            dl = d.lower().strip()
            if dl and dl not in whitelist:
                domains.add(dl)
                breakdown["custom"] += 1

        for feed_id in cfg.get("dnsbl_feeds") or []:
            fp = self.dnsbl_dir / f"{feed_id}.txt"
            if fp.exists():
                try:
                    for ln in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                        d = ln.strip().lower()
                        if d and d not in whitelist and DOMAIN_RE.match(d):
                            domains.add(d)
                            breakdown["feeds"] += 1
                except OSError:
                    pass

        return sorted(domains), breakdown

    def render_dnsmasq_dnsbl(self, cfg: dict[str, Any]) -> str:
        domains, _ = self._collect_blocked_domains(cfg)
        sinkhole = cfg.get("sinkhole_ip") or "0.0.0.0"
        lines = [
            "# Gerado automaticamente pelo FW v8.0 (App-ID L7 & DNSBL)",
            f"# Total de dominios bloqueados: {len(domains)}",
            "",
        ]
        for d in domains:
            lines.append(f"address=/{d}/{sinkhole}")
        return "\n".join(lines) + "\n"

    def _apply_dnsmasq(self, cfg: dict[str, Any]) -> list[str]:
        notes: list[str] = []
        rendered = self.render_dnsmasq_dnsbl(cfg)
        self.dnsbl_dir.mkdir(parents=True, exist_ok=True)
        local_copy = self.dnsbl_dir / "98-fw-dnsbl.conf"
        local_copy.write_text(rendered, encoding="utf-8")

        eng = getattr(self.firewall, "engine_client", None)
        if eng is not None:
            try:
                res = eng.call(
                    "write_dnsmasq_dropin",
                    {
                        "filename": "98-fw-dnsbl.conf",
                        "content": rendered if cfg.get("enabled") else "",
                        "delete_if_empty": True,
                        "validate_syntax": bool(cfg.get("enabled")),
                        "restart_service": True,
                    },
                )
                notes.extend(res.get("notes") or [])
                return notes
            except Exception as exc:
                notes.append(f"Aviso ao gravar DNSBL via fw-engine: {exc}")
                return notes

        if Path("/etc/dnsmasq.d").exists():
            try:
                if cfg.get("enabled"):
                    self.dnsmasq_dropin.write_text(rendered, encoding="utf-8")
                elif self.dnsmasq_dropin.exists():
                    self.dnsmasq_dropin.unlink()
            except OSError as exc:
                notes.append(f"Aviso ao gravar {self.dnsmasq_dropin}: {exc}")
                return notes

        if shutil.which("dnsmasq"):
            test = self._run(["dnsmasq", "--test"], timeout=10)
            if test.returncode != 0:
                notes.append(f"dnsmasq --test falhou: {(test.stderr or test.stdout).strip()[:160]}")
                return notes
            if shutil.which("systemctl"):
                res = self._run(["systemctl", "restart", "dnsmasq"], timeout=15)
                notes.append("dnsmasq atualizado com novas regras L7/DNSBL." if res.returncode == 0 else "Regras gravadas (dnsmasq inativo no momento).")
        else:
            notes.append("Configuração App-ID/DNSBL salva (dnsmasq não instalado neste host).")
        return notes

    def update_settings(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            valid_apps = {a["id"] for a in APP_ID_CATALOG}
            valid_feeds = {f["id"] for f in DNSBL_FEEDS}

            cfg["enabled"] = bool(payload.get("enabled", cfg["enabled"]))
            if "blocked_apps" in payload:
                cfg["blocked_apps"] = [a for a in payload["blocked_apps"] if a in valid_apps]
            if "dnsbl_feeds" in payload:
                cfg["dnsbl_feeds"] = [f for f in payload["dnsbl_feeds"] if f in valid_feeds]
            if "custom_blocked_domains" in payload:
                cfg["custom_blocked_domains"] = list(dict.fromkeys(normalize_domain(d) for d in payload["custom_blocked_domains"] if str(d).strip()))
            if "whitelist_domains" in payload:
                cfg["whitelist_domains"] = list(dict.fromkeys(normalize_domain(d) for d in payload["whitelist_domains"] if str(d).strip()))
            if "sinkhole_ip" in payload and payload["sinkhole_ip"] in ("0.0.0.0", "127.0.0.1"):
                cfg["sinkhole_ip"] = payload["sinkhole_ip"]

            self.save_config(cfg)
            notes = self._apply_dnsmasq(cfg)
            self.firewall.log_audit(
                actor,
                "ngfw_l7_settings",
                f"enabled={cfg['enabled']} · apps={len(cfg['blocked_apps'])} · feeds={len(cfg['dnsbl_feeds'])} · custom={len(cfg['custom_blocked_domains'])}",
            )
            return {"notes": notes, "status": self.get_status()}

    def refresh_feeds(self, actor: str = "admin") -> dict[str, Any]:
        cfg = self.load_config()
        feed_map = {f["id"]: f for f in DNSBL_FEEDS}
        max_per = int(cfg.get("max_domains_per_feed") or 25000)
        self.dnsbl_dir.mkdir(parents=True, exist_ok=True)
        results: dict[str, Any] = {}
        counts = dict(cfg.get("feed_counts") or {})

        for fid in cfg.get("dnsbl_feeds") or []:
            meta = feed_map.get(fid)
            if not meta:
                continue
            try:
                req = urllib.request.Request(meta["url"], headers={"User-Agent": "FW-NGFW/7.0"})
                with urllib.request.urlopen(req, timeout=25) as resp:
                    raw = resp.read(20 * 1024 * 1024).decode("utf-8", errors="ignore")
                domains = parse_dnsbl_text(raw, max_entries=max_per)
                (self.dnsbl_dir / f"{fid}.txt").write_text("\n".join(domains) + "\n", encoding="utf-8")
                counts[fid] = len(domains)
                results[fid] = {"ok": True, "count": len(domains)}
            except Exception as exc:
                results[fid] = {"ok": False, "error": str(exc)[:180]}

        with self._lock:
            latest = self.load_config()
            latest["feed_counts"] = counts
            latest["last_update"] = datetime.now(timezone.utc).isoformat()
            self.save_config(latest)
            notes = self._apply_dnsmasq(latest)

        self.firewall.log_audit(actor, "dnsbl_refresh", f"Feeds atualizados: {sum(1 for r in results.values() if r.get('ok'))}/{len(results)}")
        return {"results": results, "notes": notes, "status": self.get_status()}

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        domains, breakdown = self._collect_blocked_domains(cfg)
        feed_counts = cfg.get("feed_counts") or {}
        feeds = [
            {
                **f,
                "enabled": f["id"] in (cfg.get("dnsbl_feeds") or []),
                "count": int(feed_counts.get(f["id"]) or 0),
            }
            for f in DNSBL_FEEDS
        ]
        apps = [
            {
                **a,
                "blocked": a["id"] in (cfg.get("blocked_apps") or []),
                "domains_count": len(a["domains"]),
            }
            for a in APP_ID_CATALOG
        ]
        return {
            "config": cfg,
            "apps": apps,
            "feeds": feeds,
            "total_blocked_domains": len(domains),
            "breakdown": breakdown,
            "dnsmasq_installed": bool(shutil.which("dnsmasq")),
            "zenarmor": self.detect_zenarmor(),
            "preview_head": "\n".join(self.render_dnsmasq_dnsbl(cfg).splitlines()[:30]),
        }
