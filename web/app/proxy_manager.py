"""Authenticated HTTP/HTTPS Proxy manager (Squid + basic_ncsa_auth) with user/group/domain/category filtering."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import (
    ProxyCategoryUpdate,
    ProxyGroupCreate,
    ProxySettingsUpdate,
    ProxyUserCreate,
)
from .network_manager import NetworkManager
from .vlan_manager import VlanManager
from .zones_manager import ZonesManager

SQUID_CONF_FILE = Path("/etc/squid/squid.conf")
SQUID_ACCESS_LOG = Path("/var/log/squid/access.log")

DEFAULT_CATEGORIES: dict[str, dict[str, Any]] = {
    "redes_sociais": {
        "label": "Redes Sociais",
        "domains": [
            ".facebook.com",
            ".fbcdn.net",
            ".instagram.com",
            ".tiktok.com",
            ".twitter.com",
            ".x.com",
            ".snapchat.com",
            ".threads.net",
            ".reddit.com",
            ".pinterest.com",
        ],
    },
    "streaming": {
        "label": "Streaming & Vídeo",
        "domains": [
            ".youtube.com",
            ".youtu.be",
            ".googlevideo.com",
            ".netflix.com",
            ".twitch.tv",
            ".primevideo.com",
            ".disneyplus.com",
            ".max.com",
            ".spotify.com",
            ".globoplay.globo.com",
        ],
    },
    "jogos": {
        "label": "Jogos Online",
        "domains": [
            ".steampowered.com",
            ".steamcommunity.com",
            ".epicgames.com",
            ".roblox.com",
            ".riotgames.com",
            ".leagueoflegends.com",
            ".ea.com",
            ".blizzard.com",
            ".xboxlive.com",
            ".playstation.com",
        ],
    },
    "apostas": {
        "label": "Apostas & Jogos de Azar",
        "domains": [
            ".bet365.com",
            ".betano.com",
            ".betano.bet.br",
            ".sportingbet.com",
            ".pixbet.com",
            ".blaze.com",
            ".stake.com",
            ".1xbet.com",
        ],
    },
    "adulto": {
        "label": "Conteúdo Adulto",
        "domains": [
            ".pornhub.com",
            ".xvideos.com",
            ".xnxx.com",
            ".onlyfans.com",
            ".redtube.com",
            ".xhamster.com",
        ],
    },
    "downloads_p2p": {
        "label": "Torrents & Downloads P2P",
        "domains": [
            ".thepiratebay.org",
            ".1337x.to",
            ".utorrent.com",
            ".bittorrent.com",
            ".mega.nz",
            ".mediafire.com",
        ],
    },
    "ia_mensageria": {
        "label": "Chats & IA",
        "domains": [
            ".discord.com",
            ".discordapp.com",
            ".telegram.org",
            ".web.whatsapp.com",
            ".character.ai",
        ],
    },
    "anuncios_trackers": {
        "label": "Anúncios & Rastreadores",
        "domains": [
            ".doubleclick.net",
            ".googlesyndication.com",
            ".googleadservices.com",
            ".adservice.google.com",
            ".ads.twitter.com",
            ".analytics.tiktok.com",
        ],
    },
}

DEFAULT_GROUPS: list[dict[str, Any]] = [
    {
        "name": "administradores",
        "description": "Acesso irrestrito à Internet (TI / Diretoria)",
        "policy": "allow_except_blocked",
        "blocked_categories": [],
        "blocked_domains": [],
        "allowed_domains": [],
        "time_window": None,
    },
    {
        "name": "padrao",
        "description": "Perfil corporativo padrão (bloqueia adulto, apostas e P2P)",
        "policy": "allow_except_blocked",
        "blocked_categories": ["adulto", "apostas", "downloads_p2p"],
        "blocked_domains": [],
        "allowed_domains": [],
        "time_window": None,
    },
    {
        "name": "restrito",
        "description": "Perfil restrito (bloqueia redes sociais, streaming, jogos, apostas, adulto e P2P)",
        "policy": "allow_except_blocked",
        "blocked_categories": [
            "redes_sociais",
            "streaming",
            "jogos",
            "apostas",
            "adulto",
            "downloads_p2p",
        ],
        "blocked_domains": [],
        "allowed_domains": [],
        "time_window": None,
    },
]


class ProxyError(RuntimeError):
    """Raised when Squid proxy configuration, auth, or service control fails."""


def _find_ncsa_auth_binary() -> str:
    for candidate in (
        "/usr/lib/squid/basic_ncsa_auth",
        "/usr/lib/squid3/basic_ncsa_auth",
        "/usr/lib64/squid/basic_ncsa_auth",
    ):
        if Path(candidate).exists():
            return candidate
    return "/usr/lib/squid/basic_ncsa_auth"


def _safe_acl_id(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", raw)


class ProxyManager:
    def __init__(
        self,
        settings: Settings,
        network: NetworkManager,
        firewall: IptablesManager,
        zones: ZonesManager,
        vlans: VlanManager,
        dhcp_manager: Optional[Any] = None,
        squid_conf_file: Path = SQUID_CONF_FILE,
        access_log_file: Path = SQUID_ACCESS_LOG,
    ):
        self.settings = settings
        self.network = network
        self.firewall = firewall
        self.zones = zones
        self.vlans = vlans
        self.dhcp = dhcp_manager
        self.squid_conf_file = squid_conf_file
        self.access_log_file = access_log_file

        self.config_file = settings.data_dir / "proxy.json"
        self.passwd_file = settings.data_dir / "proxy_passwd"
        self.lists_dir = settings.data_dir / "proxy_lists"
        self._lock = threading.RLock()

    def _run(
        self,
        args: list[str],
        stdin_text: Optional[str] = None,
        timeout: int = 10,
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

    # --- Default Config & Persistence ---

    def _detect_local_subnets(self) -> list[str]:
        subnets: list[str] = []
        seen: set[str] = set()
        try:
            zones_st = self.zones.get_zones_status()
            for p in zones_st.get("ports", []):
                if p.get("role") not in ("LAN", "LAN_BACKUP"):
                    continue
                cidr = (p.get("live_ipv4") or [None])[0] or p.get("address")
                if cidr:
                    net = str(ipaddress.IPv4Interface(cidr).network)
                    if net not in seen:
                        seen.add(net)
                        subnets.append(net)
            for v in self.vlans.list_status().get("vlans", []):
                cidr = (v.get("live_ipv4") or [None])[0] or v.get("address")
                if cidr:
                    net = str(ipaddress.IPv4Interface(cidr).network)
                    if net not in seen:
                        seen.add(net)
                        subnets.append(net)
        except Exception:
            pass
        return subnets or ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

    def _default_config(self) -> dict[str, Any]:
        return {
            "enabled": False,
            "port": 3128,
            "require_auth": True,
            "auth_realm": "FW Proxy - Autenticacao Obrigatoria",
            "allowed_subnets": self._detect_local_subnets(),
            "bypass_ips": [],
            "force_proxy_block_direct": False,
            "wpad_dhcp_enabled": True,
            "ensure_firewall_input": True,
            "global_blocked_categories": ["adulto", "apostas"],
            "global_blocked_domains": [],
            "global_allowed_domains": [],
            "categories": json.loads(json.dumps(DEFAULT_CATEGORIES)),
            "groups": json.loads(json.dumps(DEFAULT_GROUPS)),
            "users": [],
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            if self.config_file.exists():
                try:
                    data = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        defaults = self._default_config()
                        for k, v in defaults.items():
                            data.setdefault(k, v)
                        return data
                except (OSError, json.JSONDecodeError):
                    pass
            return self._default_config()

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    # --- Password File Management (htpasswd compatible with basic_ncsa_auth) ---

    def _hash_password(self, username: str, password: str) -> str:
        """Generate a crypt/SHA-512 htpasswd line compatible with Squid basic_ncsa_auth."""
        # Prefer htpasswd -n -b -5 (SHA-512 crypt, natively supported by glibc crypt & basic_ncsa_auth)
        res = self._run(["htpasswd", "-n", "-b", "-5", username, password])
        if res.returncode == 0 and ":" in res.stdout:
            return res.stdout.strip().splitlines()[0]
        # Fallback to MD5 apr1 / crypt via htpasswd -n -b -m
        res2 = self._run(["htpasswd", "-n", "-b", "-m", username, password])
        if res2.returncode == 0 and ":" in res2.stdout:
            return res2.stdout.strip().splitlines()[0]
        # Fallback to openssl passwd -6 (SHA-512)
        res3 = self._run(["openssl", "passwd", "-6", "-stdin"], stdin_text=password + "\n")
        if res3.returncode == 0 and res3.stdout.strip():
            return f"{username}:{res3.stdout.strip()}"
        raise ProxyError(
            "Não foi possível gerar hash de senha (instale 'apache2-utils' ou 'openssl')."
        )

    def _write_passwd_file(self, users: list[dict[str, Any]]) -> None:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.settings.data_dir, 0o755)
        except OSError:
            pass
        lines: list[str] = []
        for u in users:
            if not u.get("enabled", True):
                # Disabled users are intentionally omitted from proxy_passwd so auth fails immediately
                continue
            pw_hash = u.get("password_hash")
            if pw_hash:
                if pw_hash.startswith(f"{u['username']}:"):
                    lines.append(pw_hash)
                else:
                    lines.append(f"{u['username']}:{pw_hash}")
        self.passwd_file.write_text(("\n".join(lines) + "\n") if lines else "", encoding="utf-8")
        try:
            # Readable by squid/proxy user
            os.chmod(self.passwd_file, 0o644)
        except OSError:
            pass

    def _write_domain_list_file(self, filename: str, domains: list[str]) -> Optional[Path]:
        if not domains:
            return None
        self.lists_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.lists_dir, 0o755)
        except OSError:
            pass
        target = self.lists_dir / filename
        target.write_text("\n".join(domains) + "\n", encoding="utf-8")
        try:
            os.chmod(target, 0o644)
        except OSError:
            pass
        return target

    # --- Squid Configuration Renderer ---

    def render_squid_config(self, cfg: dict[str, Any]) -> str:
        """Render a complete, deterministic Squid config and materialize its domain list files."""
        self.lists_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.settings.data_dir, 0o755)
            os.chmod(self.lists_dir, 0o755)
        except OSError:
            pass
        # Clean stale list files before writing fresh ones
        for old in self.lists_dir.glob("*.txt"):
            try:
                old.unlink()
            except OSError:
                pass

        port = int(cfg.get("port", 3128))
        require_auth = bool(cfg.get("require_auth", True))
        auth_realm = cfg.get("auth_realm", "FW Proxy - Autenticacao Obrigatoria")
        detected_nets = self._detect_local_subnets()
        configured_nets = cfg.get("allowed_subnets") or []
        # Always include currently active LAN/LAN_BACKUP/VLAN subnets so local clients never hit 403 before 407
        allowed_subnets = list(dict.fromkeys([*configured_nets, *detected_nets]))
        bypass_ips = cfg.get("bypass_ips") or []
        categories: dict[str, dict[str, Any]] = cfg.get("categories") or {}
        groups: list[dict[str, Any]] = cfg.get("groups") or []
        users: list[dict[str, Any]] = cfg.get("users") or []
        enabled_users = [u for u in users if u.get("enabled", True)]

        self._write_passwd_file(users)

        lines: list[str] = [
            "# Gerado automaticamente pelo FW (Proxy Autenticado & Filtro Web)",
            "# Nao edite manualmente se gerenciar o proxy pelo painel web.",
            "",
            f"http_port 0.0.0.0:{port}",
            "visible_hostname fw-proxy",
            "forwarded_for delete",
            "via off",
            "cache deny all",
            f"access_log daemon:{self.access_log_file} squid",
            "",
            "# Portas seguras",
            "acl SSL_ports port 443",
            "acl Safe_ports port 80",
            "acl Safe_ports port 443",
            "acl Safe_ports port 21",
            "acl Safe_ports port 1025-65535",
            "acl CONNECT method CONNECT",
            "",
            "# Redes locais autorizadas a usar o proxy",
        ]
        for net in allowed_subnets:
            lines.append(f"acl localnet src {net}")

        if bypass_ips:
            lines.append("")
            lines.append("# IPs liberados sem autenticacao (bypass)")
            for ip in bypass_ips:
                lines.append(f"acl bypass_hosts src {ip}")

        # Auth helper
        ncsa_bin = _find_ncsa_auth_binary()
        if require_auth:
            lines.extend(
                [
                    "",
                    "# Autenticacao basica por login e senha",
                    f"auth_param basic program {ncsa_bin} {self.passwd_file}",
                    "auth_param basic children 5 startup=1 idle=1",
                    f"auth_param basic realm {auth_realm}",
                    "auth_param basic credentialsttl 2 hours",
                    "acl authenticated proxy_auth REQUIRED",
                ]
            )

        # Global allow/block domain lists
        global_allow_path = self._write_domain_list_file(
            "global_allowed.txt", cfg.get("global_allowed_domains") or []
        )
        global_block_path = self._write_domain_list_file(
            "global_blocked.txt", cfg.get("global_blocked_domains") or []
        )

        lines.append("")
        lines.append("# Listas de Categorias e Dominios")
        if global_allow_path:
            lines.append(f'acl global_allowed dstdomain "{global_allow_path}"')
        if global_block_path:
            lines.append(f'acl global_blocked dstdomain "{global_block_path}"')

        cat_acls: dict[str, str] = {}
        for cat_id, cat_data in categories.items():
            doms = cat_data.get("domains") or []
            p = self._write_domain_list_file(f"cat_{_safe_acl_id(cat_id)}.txt", doms)
            if p:
                acl_name = f"cat_{_safe_acl_id(cat_id)}"
                lines.append(f'acl {acl_name} dstdomain "{p}"')
                cat_acls[cat_id] = acl_name

        # Per-user ACLs (for users with custom rules)
        user_rule_blocks: list[str] = []
        if require_auth:
            for u in enabled_users:
                uname = u["username"]
                u_allow = u.get("allowed_domains") or []
                u_block = u.get("blocked_domains") or []
                if not u_allow and not u_block:
                    continue
                uid = _safe_acl_id(uname)
                lines.append(f"acl usr_{uid} proxy_auth {uname}")
                if u_allow:
                    p = self._write_domain_list_file(f"usr_{uid}_allow.txt", u_allow)
                    if p:
                        lines.append(f'acl usr_{uid}_allow dstdomain "{p}"')
                        user_rule_blocks.append(f"http_access allow usr_{uid} usr_{uid}_allow")
                if u_block:
                    p = self._write_domain_list_file(f"usr_{uid}_block.txt", u_block)
                    if p:
                        lines.append(f'acl usr_{uid}_block dstdomain "{p}"')
                        user_rule_blocks.append(f"http_access deny usr_{uid} usr_{uid}_block")

        # Per-group ACLs
        group_rule_blocks: list[str] = []
        if require_auth:
            users_by_group: dict[str, list[str]] = {}
            for u in enabled_users:
                users_by_group.setdefault(u.get("group", "padrao"), []).append(u["username"])

            for grp in groups:
                gname = grp["name"]
                members = users_by_group.get(gname, [])
                if not members:
                    continue
                gid = _safe_acl_id(gname)
                lines.append(f"acl grp_{gid} proxy_auth {' '.join(members)}")

                time_acl = None
                if grp.get("time_window"):
                    time_acl = f"grp_{gid}_time"
                    lines.append(f"acl {time_acl} time SMTWHFA {grp['time_window']}")

                g_allow_acl = None
                g_allow_path = self._write_domain_list_file(
                    f"grp_{gid}_allow.txt", grp.get("allowed_domains") or []
                )
                if g_allow_path:
                    g_allow_acl = f"grp_{gid}_allow"
                    lines.append(f'acl {g_allow_acl} dstdomain "{g_allow_path}"')

                g_block_acl = None
                g_block_path = self._write_domain_list_file(
                    f"grp_{gid}_block.txt", grp.get("blocked_domains") or []
                )
                if g_block_path:
                    g_block_acl = f"grp_{gid}_block"
                    lines.append(f'acl {g_block_acl} dstdomain "{g_block_path}"')

                # Emit ordered http_access rules for this group
                group_rule_blocks.append(f"# Regras do grupo '{gname}' ({grp.get('policy')})")
                if time_acl:
                    group_rule_blocks.append(f"http_access deny grp_{gid} !{time_acl}")

                if grp.get("policy") == "deny_except_allowed":
                    # Strict Whitelist mode: ONLY allowed domains pass; everything else denied
                    if g_allow_acl:
                        group_rule_blocks.append(f"http_access allow grp_{gid} {g_allow_acl}")
                    group_rule_blocks.append(f"http_access deny grp_{gid}")
                else:
                    # Blacklist mode: allow explicit group whitelist, deny group domains & categories, then allow group
                    if g_allow_acl:
                        group_rule_blocks.append(f"http_access allow grp_{gid} {g_allow_acl}")
                    if g_block_acl:
                        group_rule_blocks.append(f"http_access deny grp_{gid} {g_block_acl}")
                    for cid in grp.get("blocked_categories") or []:
                        if cid in cat_acls:
                            group_rule_blocks.append(f"http_access deny grp_{gid} {cat_acls[cid]}")
                    group_rule_blocks.append(f"http_access allow grp_{gid}")

        # Assemble http_access chain in exact priority order
        lines.extend(
            [
                "",
                "# Politicas de acesso (avaliadas em ordem)",
                "http_access deny !Safe_ports",
                "http_access deny CONNECT !SSL_ports",
                "http_access allow localhost",
                "http_access deny !localnet",
            ]
        )
        if bypass_ips:
            lines.append("http_access allow bypass_hosts")
        if global_allow_path:
            lines.append("http_access allow global_allowed")

        if require_auth:
            lines.append("http_access deny !authenticated")

        if user_rule_blocks:
            lines.append("")
            lines.append("# Regras especificas por usuario")
            lines.extend(user_rule_blocks)

        if group_rule_blocks:
            lines.append("")
            lines.extend(group_rule_blocks)

        # Global blocks (apply to users without a matched group or when auth is off)
        lines.append("")
        lines.append("# Bloqueios globais")
        if global_block_path:
            lines.append("http_access deny global_blocked")
        for cid in cfg.get("global_blocked_categories") or []:
            if cid in cat_acls:
                lines.append(f"http_access deny {cat_acls[cid]}")

        if require_auth:
            lines.append("http_access allow authenticated")
        else:
            lines.append("http_access allow localnet")

        lines.extend(
            [
                "http_access deny all",
                "",
            ]
        )
        return "\n".join(lines)

    # --- Firewall Rules for Proxy (INPUT port allow + Optional Force Proxy blocking direct 80/443) ---

    def _get_local_and_wan_ifaces(self) -> tuple[list[str], list[str]]:
        local_ifaces: list[str] = []
        wan_ifaces: list[str] = []
        try:
            for p in self.zones.get_zones_status().get("ports", []):
                iface = p.get("interface")
                if not iface:
                    continue
                if p.get("role") in ("WAN1", "WAN2"):
                    wan_ifaces.append(iface)
                elif p.get("role") in ("LAN", "LAN_BACKUP"):
                    local_ifaces.append(iface)
            for v in self.vlans.list_status().get("vlans", []):
                if v.get("ifname"):
                    local_ifaces.append(v["ifname"])
        except Exception:
            pass
        return list(dict.fromkeys(local_ifaces)), list(dict.fromkeys(wan_ifaces))

    def _sync_proxy_firewall_rules(self, cfg: dict[str, Any]) -> list[str]:
        # Remove old proxy-managed rules first
        data = self.firewall.list_table("filter")
        for chain in data["chains"]:
            if chain["name"] not in ("INPUT", "FORWARD"):
                continue
            nums = [
                r["num"]
                for r in chain["rules"]
                if (r.get("comment") or "").startswith("fw-proxy-")
            ]
            for num in sorted(nums, reverse=True):
                try:
                    self.firewall._exec_iptables("filter", ["-D", chain["name"], str(num)])
                except IptablesError:
                    pass

        if not cfg.get("enabled"):
            return []

        executed: list[str] = []
        port = str(cfg.get("port", 3128))
        local_ifaces, wan_ifaces = self._get_local_and_wan_ifaces()

        # 1. Allow proxy port AND WPAD/PAC web port in INPUT on local interfaces
        if cfg.get("ensure_firewall_input", True):
            panel_port = str(self.settings.port)
            ports_to_allow = [(port, "in")]
            if panel_port != port:
                ports_to_allow.append((panel_port, "wpad"))
            if local_ifaces:
                for iface in local_ifaces:
                    for pnum, kind in ports_to_allow:
                        args = [
                            "-I",
                            "INPUT",
                            "1",
                            "-i",
                            iface,
                            "-p",
                            "tcp",
                            "--dport",
                            pnum,
                            "-m",
                            "comment",
                            "--comment",
                            f"fw-proxy-{kind}-{iface}",
                            "-j",
                            "ACCEPT",
                        ]
                        self.firewall._exec_iptables("filter", args)
                        executed.append(f"iptables -t filter {' '.join(args)}")
            else:
                for pnum, kind in ports_to_allow:
                    args = [
                        "-I",
                        "INPUT",
                        "1",
                        "-p",
                        "tcp",
                        "--dport",
                        pnum,
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-proxy-{kind}-all",
                        "-j",
                        "ACCEPT",
                    ]
                    self.firewall._exec_iptables("filter", args)
                    executed.append(f"iptables -t filter {' '.join(args)}")

        # 2. Optional Force Proxy: block direct HTTP/HTTPS (TCP 80,443 + UDP 443 QUIC) with instant REJECT
        # so browsers do not hang 30s on TCP timeout and immediately use Proxy/WPAD!
        if cfg.get("force_proxy_block_direct", False) and local_ifaces and wan_ifaces:
            for lif in local_ifaces:
                for wif in wan_ifaces:
                    tcp_rej_args = [
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        lif,
                        "-o",
                        wif,
                        "-p",
                        "tcp",
                        "-m",
                        "multiport",
                        "--dports",
                        "80,443",
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-proxy-force-{lif}-{wif}",
                        "-j",
                        "REJECT",
                        "--reject-with",
                        "tcp-reset",
                    ]
                    self.firewall._exec_iptables("filter", tcp_rej_args)
                    executed.append(f"iptables -t filter {' '.join(tcp_rej_args)}")

                    quic_args = [
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        lif,
                        "-o",
                        wif,
                        "-p",
                        "udp",
                        "--dport",
                        "443",
                        "-m",
                        "comment",
                        "--comment",
                        f"fw-proxy-force-quic-{lif}-{wif}",
                        "-j",
                        "REJECT",
                        "--reject-with",
                        "icmp-port-unreachable",
                    ]
                    self.firewall._exec_iptables("filter", quic_args)
                    executed.append(f"iptables -t filter {' '.join(quic_args)}")

            # Insert bypass_ips ABOVE the forced REJECT rules so exempt servers still reach 80/443 directly
            for bip in cfg.get("bypass_ips") or []:
                byp_args = [
                    "-I",
                    "FORWARD",
                    "1",
                    "-s",
                    bip,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    "80,443",
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-proxy-bypass-{bip}",
                    "-j",
                    "ACCEPT",
                ]
                self.firewall._exec_iptables("filter", byp_args)
                executed.append(f"iptables -t filter {' '.join(byp_args)}")

                byp_quic_args = [
                    "-I",
                    "FORWARD",
                    "1",
                    "-s",
                    bip,
                    "-p",
                    "udp",
                    "--dport",
                    "443",
                    "-m",
                    "comment",
                    "--comment",
                    f"fw-proxy-bypass-quic-{bip}",
                    "-j",
                    "ACCEPT",
                ]
                self.firewall._exec_iptables("filter", byp_quic_args)
                executed.append(f"iptables -t filter {' '.join(byp_quic_args)}")

        return executed

    # --- Service Status & Apply ---

    def _get_squid_status(self) -> dict[str, Any]:
        res = self._run(["squid", "-v"])
        installed = res.returncode == 0
        version = res.stdout.splitlines()[0].strip() if installed and res.stdout else "não instalado"
        active = False
        if Path("/run/systemd/system").is_dir():
            st = self._run(["systemctl", "is-active", "squid"])
            active = st.returncode == 0 and st.stdout.strip() == "active"
        else:
            pg = self._run(["pgrep", "-x", "squid"])
            active = pg.returncode == 0
        return {
            "installed": installed,
            "active": active,
            "version": version,
            "ncsa_auth_available": Path(_find_ncsa_auth_binary()).exists(),
        }

    def _apply_squid(self, cfg: dict[str, Any]) -> dict[str, Any]:
        notes: list[str] = []
        fw_cmds = self._sync_proxy_firewall_rules(cfg)

        if not cfg.get("enabled"):
            if Path("/run/systemd/system").is_dir():
                self._run(["systemctl", "stop", "squid"])
                self._run(["systemctl", "disable", "squid"])
            notes.append("Proxy desativado.")
            return {"notes": notes, "firewall_commands": fw_cmds}

        content = self.render_squid_config(cfg)
        try:
            self.squid_conf_file.parent.mkdir(parents=True, exist_ok=True)
            backup = self.squid_conf_file.with_suffix(".conf.orig")
            if self.squid_conf_file.exists() and not backup.exists():
                shutil.copy2(self.squid_conf_file, backup)
            self.squid_conf_file.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise ProxyError(f"Falha ao gravar {self.squid_conf_file}: {exc}") from exc

        # Validate syntax with squid -k parse
        check = self._run(["squid", "-k", "parse", "-f", str(self.squid_conf_file)], timeout=12)
        if check.returncode != 0:
            err = (check.stderr or check.stdout or "Erro de sintaxe no Squid").strip()
            # Keep only most relevant lines
            tail = "\n".join(err.splitlines()[-8:])
            raise ProxyError(f"Falha na validação do Squid: {tail}")
        notes.append(f"Configuração Squid validada em {self.squid_conf_file}.")

        if Path("/run/systemd/system").is_dir():
            self._run(["systemctl", "enable", "squid"])
            # Reload if running, else restart
            st = self._run(["systemctl", "is-active", "squid"])
            action = "reload" if st.returncode == 0 else "restart"
            svc_res = self._run(["systemctl", action, "squid"], timeout=20)
            if svc_res.returncode != 0:
                svc_res = self._run(["systemctl", "restart", "squid"], timeout=20)
            if svc_res.returncode != 0:
                raise ProxyError(
                    f"Falha ao iniciar serviço squid: {(svc_res.stderr or svc_res.stdout).strip()}"
                )
            notes.append(f"Serviço squid atualizado ({action}).")
        else:
            notes.append("Configuração validada (systemd indisponível neste ambiente).")

        return {"notes": notes, "firewall_commands": fw_cmds}

    # --- Public API ---

    def _sanitize_users(self, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Never return password hashes to the frontend."""
        return [
            {
                "username": u["username"],
                "full_name": u.get("full_name") or "",
                "group": u.get("group", "padrao"),
                "enabled": bool(u.get("enabled", True)),
                "blocked_domains": u.get("blocked_domains") or [],
                "allowed_domains": u.get("allowed_domains") or [],
                "has_password": bool(u.get("password_hash")),
            }
            for u in users
        ]

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        return {
            "service": self._get_squid_status(),
            "enabled": bool(cfg.get("enabled", False)),
            "port": int(cfg.get("port", 3128)),
            "require_auth": bool(cfg.get("require_auth", True)),
            "auth_realm": cfg.get("auth_realm", ""),
            "allowed_subnets": cfg.get("allowed_subnets") or self._detect_local_subnets(),
            "bypass_ips": cfg.get("bypass_ips") or [],
            "force_proxy_block_direct": bool(cfg.get("force_proxy_block_direct", False)),
            "wpad_dhcp_enabled": bool(cfg.get("wpad_dhcp_enabled", True)),
            "ensure_firewall_input": bool(cfg.get("ensure_firewall_input", True)),
            "global_blocked_categories": cfg.get("global_blocked_categories") or [],
            "global_blocked_domains": cfg.get("global_blocked_domains") or [],
            "global_allowed_domains": cfg.get("global_allowed_domains") or [],
            "categories": cfg.get("categories") or {},
            "groups": cfg.get("groups") or [],
            "users": self._sanitize_users(cfg.get("users") or []),
        }

    def update_settings(self, req: ProxySettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg["enabled"] = req.enabled
            cfg["port"] = req.port
            cfg["require_auth"] = req.require_auth
            cfg["auth_realm"] = req.auth_realm
            cfg["allowed_subnets"] = req.allowed_subnets or self._detect_local_subnets()
            cfg["bypass_ips"] = req.bypass_ips
            cfg["force_proxy_block_direct"] = req.force_proxy_block_direct
            cfg["wpad_dhcp_enabled"] = req.wpad_dhcp_enabled
            cfg["ensure_firewall_input"] = req.ensure_firewall_input
            cfg["global_blocked_categories"] = req.global_blocked_categories
            cfg["global_blocked_domains"] = req.global_blocked_domains
            cfg["global_allowed_domains"] = req.global_allowed_domains
            self.save_config(cfg)

            apply_res = self._apply_squid(cfg)
            notes = list(apply_res.get("notes") or [])

            # Sync DHCP Option 252 (WPAD) automatically if DHCP pools are active
            if self.dhcp is not None:
                try:
                    wpad_note = self.dhcp.sync_wpad_from_proxy()
                    if wpad_note:
                        notes.append(wpad_note)
                except Exception as exc:
                    notes.append(f"Aviso WPAD/DHCP: {exc}")

            if req.enabled and req.require_auth:
                active_users = [u for u in (cfg.get("users") or []) if u.get("enabled", True)]
                if not active_users:
                    notes.append(
                        "AVISO: Nenhum usuário ativo cadastrado — crie pelo menos 1 usuário na aba 'Usuários' para liberar o login."
                    )

            apply_res["notes"] = notes
            self.firewall.log_audit(
                actor,
                "proxy_update_settings",
                f"enabled={req.enabled} port={req.port} auth={req.require_auth} force_block={req.force_proxy_block_direct} wpad={req.wpad_dhcp_enabled}",
            )
            return {"saved": True, **apply_res, "status": self.get_status()}

    def upsert_category(self, req: ProxyCategoryUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cats = cfg.get("categories") or {}
            cats[req.id] = {"label": req.label, "domains": req.domains}
            cfg["categories"] = cats
            self.save_config(cfg)
            apply_res = self._apply_squid(cfg) if cfg.get("enabled") else {"notes": [], "firewall_commands": []}
            self.firewall.log_audit(actor, "proxy_upsert_category", f"{req.id} ({len(req.domains)} domínios)")
            return {"category": req.model_dump(), **apply_res, "status": self.get_status()}

    def delete_category(self, cat_id: str, actor: str) -> dict[str, Any]:
        cleaned = cat_id.strip().lower()
        with self._lock:
            cfg = self.load_config()
            cats = cfg.get("categories") or {}
            if cleaned not in cats:
                raise ProxyError(f"Categoria '{cleaned}' não encontrada.")
            del cats[cleaned]
            cfg["categories"] = cats
            cfg["global_blocked_categories"] = [
                c for c in (cfg.get("global_blocked_categories") or []) if c != cleaned
            ]
            for g in cfg.get("groups") or []:
                g["blocked_categories"] = [
                    c for c in (g.get("blocked_categories") or []) if c != cleaned
                ]
            self.save_config(cfg)
            if cfg.get("enabled"):
                self._apply_squid(cfg)
            self.firewall.log_audit(actor, "proxy_delete_category", f"Categoria removida: {cleaned}")
            return {"deleted": cleaned, "status": self.get_status()}

    def upsert_group(self, req: ProxyGroupCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            groups = [g for g in (cfg.get("groups") or []) if g["name"] != req.name]
            groups.append(req.model_dump())
            groups.sort(key=lambda g: g["name"])
            cfg["groups"] = groups
            self.save_config(cfg)
            apply_res = self._apply_squid(cfg) if cfg.get("enabled") else {"notes": [], "firewall_commands": []}
            self.firewall.log_audit(
                actor,
                "proxy_upsert_group",
                f"Grupo '{req.name}' ({req.policy}, {len(req.blocked_categories)} categorias)",
            )
            return {"group": req.model_dump(), **apply_res, "status": self.get_status()}

    def delete_group(self, name: str, actor: str) -> dict[str, Any]:
        cleaned = name.strip().lower()
        with self._lock:
            cfg = self.load_config()
            groups = cfg.get("groups") or []
            if not any(g["name"] == cleaned for g in groups):
                raise ProxyError(f"Grupo '{cleaned}' não encontrado.")
            in_use = [u["username"] for u in (cfg.get("users") or []) if u.get("group") == cleaned]
            if in_use:
                raise ProxyError(
                    f"Grupo '{cleaned}' está em uso pelos usuários: {', '.join(in_use)}. Mova-os antes de excluir."
                )
            cfg["groups"] = [g for g in groups if g["name"] != cleaned]
            self.save_config(cfg)
            if cfg.get("enabled"):
                self._apply_squid(cfg)
            self.firewall.log_audit(actor, "proxy_delete_group", f"Grupo removido: {cleaned}")
            return {"deleted": cleaned, "status": self.get_status()}

    def upsert_user(self, req: ProxyUserCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            group_names = {g["name"] for g in (cfg.get("groups") or [])}
            if req.group not in group_names:
                raise ProxyError(f"Grupo '{req.group}' não existe.")

            users = cfg.get("users") or []
            existing = next((u for u in users if u["username"] == req.username), None)

            if req.password:
                pw_hash = self._hash_password(req.username, req.password)
            elif existing and existing.get("password_hash"):
                pw_hash = existing["password_hash"]
            else:
                raise ProxyError("Senha obrigatória ao criar um novo usuário do proxy.")

            record = {
                "username": req.username,
                "password_hash": pw_hash,
                "full_name": req.full_name or "",
                "group": req.group,
                "enabled": req.enabled,
                "blocked_domains": req.blocked_domains,
                "allowed_domains": req.allowed_domains,
            }
            updated = [u for u in users if u["username"] != req.username]
            updated.append(record)
            updated.sort(key=lambda u: u["username"])
            cfg["users"] = updated
            self.save_config(cfg)
            self._write_passwd_file(updated)

            apply_res = self._apply_squid(cfg) if cfg.get("enabled") else {"notes": [], "firewall_commands": []}
            self.firewall.log_audit(
                actor,
                "proxy_upsert_user",
                f"Usuário '{req.username}' (grupo={req.group}, ativo={req.enabled})",
            )
            return {
                "user": self._sanitize_users([record])[0],
                **apply_res,
                "status": self.get_status(),
            }

    def delete_user(self, username: str, actor: str) -> dict[str, Any]:
        cleaned = username.strip().lower()
        with self._lock:
            cfg = self.load_config()
            users = cfg.get("users") or []
            remaining = [u for u in users if u["username"] != cleaned]
            if len(remaining) == len(users):
                raise ProxyError(f"Usuário '{cleaned}' não encontrado.")
            cfg["users"] = remaining
            self.save_config(cfg)
            self._write_passwd_file(remaining)
            if cfg.get("enabled"):
                self._apply_squid(cfg)
            self.firewall.log_audit(actor, "proxy_delete_user", f"Usuário removido: {cleaned}")
            return {"deleted": cleaned, "status": self.get_status()}

    def verify_user_credentials(self, username: str, password: str) -> Optional[dict[str, Any]]:
        """Verify a username/password against the managed proxy_passwd database (Python 3.13 safe)."""
        cleaned = username.strip().lower()
        if not cleaned or not password:
            return None
        with self._lock:
            cfg = self.load_config()
            user = next(
                (u for u in (cfg.get("users") or []) if u.get("username") == cleaned and u.get("enabled", True)),
                None,
            )
            if not user:
                return None
            if not self.passwd_file.exists():
                self._write_passwd_file(cfg.get("users") or [])

        # Primary verification via Squid's basic_ncsa_auth (supports SHA-512, MD5 apr1, bcrypt, crypt)
        ncsa_bin = _find_ncsa_auth_binary()
        if Path(ncsa_bin).exists() and self.passwd_file.exists():
            res = self._run([ncsa_bin, str(self.passwd_file)], stdin_text=f"{cleaned} {password}\n", timeout=5)
            if res.returncode == 0 and res.stdout.strip().startswith("OK"):
                return self._sanitize_users([user])[0]
            if res.returncode == 0 and res.stdout.strip().startswith("ERR"):
                return None

        # Secondary verification via Apache htpasswd -vb
        if self.passwd_file.exists():
            res2 = self._run(["htpasswd", "-v", "-b", str(self.passwd_file), cleaned, password], timeout=5)
            if res2.returncode == 0:
                return self._sanitize_users([user])[0]
        return None

    # --- PAC / WPAD Auto-Config, 407 Self-Test & Access Logs ---

    def render_pac_file(self, host_header: str, *, respect_enabled: bool = False) -> str:
        cfg = self.load_config()
        if respect_enabled and not cfg.get("enabled", False):
            return 'function FindProxyForURL(url, host) {\n  return "DIRECT";\n}\n'
        port = int(cfg.get("port", 3128))
        proxy_host = host_header.split(":", 1)[0] or "10.10.20.1"
        strict = bool(cfg.get("force_proxy_block_direct", False))
        proxy_directive = f"PROXY {proxy_host}:{port}" if strict else f"PROXY {proxy_host}:{port}; DIRECT"
        return (
            "function FindProxyForURL(url, host) {\n"
            '  if (isPlainHostName(host) || shExpMatch(host, "*.local") || '
            'shExpMatch(host, "127.*") || shExpMatch(host, "10.*") || '
            'shExpMatch(host, "192.168.*") || '
            'isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0") || '
            'isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") || '
            'isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0") || '
            'isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0")) {\n'
            '    return "DIRECT";\n'
            "  }\n"
            f'  return "{proxy_directive}";\n'
            "}\n"
        )

    def _pick_local_probe_ip(self) -> str:
        try:
            for p in self.zones.get_zones_status().get("ports", []):
                if p.get("role") in ("LAN", "LAN_BACKUP"):
                    cidr = (p.get("live_ipv4") or [None])[0] or p.get("address")
                    if cidr:
                        return str(ipaddress.IPv4Interface(cidr).ip)
            for v in self.vlans.list_status().get("vlans", []):
                cidr = (v.get("live_ipv4") or [None])[0] or v.get("address")
                if cidr:
                    return str(ipaddress.IPv4Interface(cidr).ip)
        except Exception:
            pass
        return "127.0.0.1"

    def test_proxy(self) -> dict[str, Any]:
        """Probe the running Squid proxy on a LAN IP to verify HTTP 407 auth popup readiness."""
        cfg = self.load_config()
        svc = self._get_squid_status()
        port = int(cfg.get("port", 3128))
        enabled = bool(cfg.get("enabled", False))
        require_auth = bool(cfg.get("require_auth", True))
        active_users = [u for u in (cfg.get("users") or []) if u.get("enabled", True)]
        passwd_ok = self.passwd_file.exists() and os.access(self.passwd_file, os.R_OK)
        probe_ip = self._pick_local_probe_ip()

        http_status: Optional[int] = None
        status_line = ""
        auth_challenge = ""
        probe_error = ""

        if enabled:
            try:
                with socket.create_connection((probe_ip, port), timeout=3.0) as sock:
                    req = (
                        "GET http://example.com/ HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Connection: close\r\n\r\n"
                    )
                    sock.sendall(req.encode("ascii"))
                    raw = sock.recv(2048).decode("iso-8859-1", errors="ignore")
                lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
                if lines:
                    status_line = lines[0]
                    m = re.search(r"HTTP/\d\.\d\s+(\d{3})", status_line)
                    if m:
                        http_status = int(m.group(1))
                    for ln in lines[1:]:
                        if ln.lower().startswith("proxy-authenticate:"):
                            auth_challenge = ln.split(":", 1)[1].strip()
                            break
            except OSError as exc:
                probe_error = str(exc)

        popup_ready = bool(
            enabled
            and (
                (require_auth and http_status == 407 and "basic" in auth_challenge.lower())
                or (not require_auth and http_status is not None and http_status < 500)
            )
        )

        issues: list[str] = []
        if not enabled:
            issues.append("O Proxy está desativado nas configurações.")
        if enabled and not svc.get("active"):
            issues.append("O serviço 'squid' não está ativo no systemd.")
        if require_auth and not active_users:
            issues.append("Nenhum usuário ativo cadastrado na aba 'Usuários'.")
        if require_auth and not passwd_ok:
            issues.append(f"Arquivo de senhas {self.passwd_file} ausente ou ilegível.")
        if probe_error:
            issues.append(f"Não foi possível conectar em {probe_ip}:{port} ({probe_error}).")
        elif enabled and require_auth and http_status == 403:
            issues.append(
                f"Squid respondeu HTTP 403 em {probe_ip}:{port} em vez de 407 — verifique 'Redes Locais Autorizadas'."
            )
        elif enabled and require_auth and http_status != 407 and probe_ip != "127.0.0.1":
            issues.append(f"Resposta inesperada do Squid: {status_line or 'sem resposta'}.")

        return {
            "ok": popup_ready and (not require_auth or len(active_users) > 0),
            "popup_ready": popup_ready,
            "probe_target": f"{probe_ip}:{port}",
            "http_status": http_status,
            "status_line": status_line,
            "auth_challenge": auth_challenge,
            "squid_active": bool(svc.get("active")),
            "enabled_users": len(active_users),
            "wpad_dhcp_enabled": bool(cfg.get("wpad_dhcp_enabled", True)),
            "wpad_url": f"http://{probe_ip}:{self.settings.port}/wpad.dat",
            "issues": issues,
        }

    def get_access_logs(self, limit: int = 120) -> dict[str, Any]:
        if not self.access_log_file.exists():
            return {"available": False, "entries": []}
        try:
            raw_lines = self.access_log_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return {"available": False, "entries": []}

        entries: list[dict[str, Any]] = []
        for line in reversed(raw_lines[-limit:]):
            parts = line.split()
            if len(parts) < 8:
                continue
            try:
                ts = datetime.fromtimestamp(float(parts[0]), tz=timezone.utc).isoformat()
            except ValueError:
                ts = parts[0]
            client_ip = parts[2]
            result_status = parts[3]
            size = parts[4]
            method = parts[5]
            url = parts[6]
            username = "" if parts[7] == "-" else parts[7]
            denied = "DENIED" in result_status or result_status.endswith("/403")
            auth_req = result_status.endswith("/407")
            entries.append(
                {
                    "timestamp": ts,
                    "client_ip": client_ip,
                    "result": result_status,
                    "bytes": size,
                    "method": method,
                    "url": url,
                    "username": username or "—",
                    "action": "DENIED" if denied else "AUTH" if auth_req else "ALLOWED",
                }
            )
        return {"available": True, "entries": entries}
