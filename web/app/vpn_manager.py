"""WireGuard VPN Server manager with peer management, .conf export, QR SVG, and live telemetry."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager
from .models import VpnPeerCreate, VpnSettingsUpdate

_P = 2**255 - 19
_A24 = 121665

WG_CONFIG_DIR = Path("/etc/wireguard")

DEFAULT_VPN_CONFIG: dict[str, Any] = {
    "enabled": False,
    "interface": "wg0",
    "listen_port": 51820,
    "address_cidr": "10.8.0.1/24",
    "endpoint_host": None,
    "dns_servers": "1.1.1.1, 8.8.8.8",
    "allowed_lan_subnets": ["0.0.0.0/0"],
    "mtu": 1420,
    "server_private_key": "",
    "server_public_key": "",
    "peers": [],
}


class VpnError(RuntimeError):
    """Raised when a WireGuard VPN operation fails."""


def _x25519_clamp(scalar: bytes) -> int:
    b = bytearray(scalar)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _x25519(k: int, u: int) -> int:
    x1 = u % _P
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = pow(da + cb, 2, _P)
        z3 = (x1 * pow(da - cb, 2, _P)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * (aa + _A24 * e)) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P)) % _P


def generate_wireguard_keypair() -> tuple[str, str]:
    """Generate a valid Curve25519 WireGuard private/public keypair (uses `wg` if present, else RFC 7748)."""
    if shutil.which("wg"):
        try:
            priv_res = subprocess.run(["wg", "genkey"], capture_output=True, text=True, timeout=5, check=False)
            if priv_res.returncode == 0 and priv_res.stdout.strip():
                priv = priv_res.stdout.strip()
                pub_res = subprocess.run(["wg", "pubkey"], input=priv + "\n", capture_output=True, text=True, timeout=5, check=False)
                if pub_res.returncode == 0 and pub_res.stdout.strip():
                    return priv, pub_res.stdout.strip()
        except Exception:
            pass

    priv_raw = bytearray(secrets.token_bytes(32))
    priv_raw[0] &= 248
    priv_raw[31] &= 127
    priv_raw[31] |= 64
    priv_b64 = base64.b64encode(bytes(priv_raw)).decode("ascii")
    pub_int = _x25519(_x25519_clamp(bytes(priv_raw)), 9)
    pub_b64 = base64.b64encode(pub_int.to_bytes(32, "little")).decode("ascii")
    return priv_b64, pub_b64


def generate_wireguard_psk() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class VpnManager:
    def __init__(
        self,
        settings: Settings,
        firewall: IptablesManager,
        zones_manager: Optional[Any] = None,
    ):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.config_file = settings.data_dir / "vpn.json"
        self._lock = threading.RLock()

    def _run(self, args: list[str], stdin_text: Optional[str] = None, timeout: int = 12) -> subprocess.CompletedProcess[str]:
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

    def has_wireguard(self) -> bool:
        return shutil.which("wg") is not None and shutil.which("wg-quick") is not None

    def has_qrencode(self) -> bool:
        return shutil.which("qrencode") is not None

    def _ensure_server_keys(self, cfg: dict[str, Any]) -> dict[str, Any]:
        if not cfg.get("server_private_key") or not cfg.get("server_public_key"):
            priv, pub = generate_wireguard_keypair()
            cfg["server_private_key"] = priv
            cfg["server_public_key"] = pub
        return cfg

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_VPN_CONFIG))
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

    def _allocate_peer_ip(self, cfg: dict[str, Any], requested_ip: Optional[str]) -> str:
        iface = ipaddress.IPv4Interface(cfg["address_cidr"])
        net = iface.network
        used = {str(iface.ip)}
        for p in cfg.get("peers", []):
            if p.get("tunnel_ip"):
                used.add(p["tunnel_ip"])

        if requested_ip:
            addr = ipaddress.IPv4Address(requested_ip)
            if addr not in net or addr == net.network_address or addr == net.broadcast_address:
                raise VpnError(f"IP '{requested_ip}' está fora da sub-rede da VPN ({net}).")
            if requested_ip in used:
                raise VpnError(f"IP '{requested_ip}' já está em uso por outro peer.")
            return requested_ip

        for host in net.hosts():
            s = str(host)
            if s not in used:
                return s
        raise VpnError(f"Sem IPs livres disponíveis na sub-rede VPN ({net}).")

    def render_server_config(self, cfg: dict[str, Any]) -> str:
        lines = [
            "# Gerado automaticamente pelo FW (VPN WireGuard)",
            "[Interface]",
            f"Address = {cfg['address_cidr']}",
            f"ListenPort = {cfg['listen_port']}",
            f"PrivateKey = {cfg['server_private_key']}",
            f"MTU = {cfg.get('mtu', 1420)}",
            "",
        ]
        for peer in cfg.get("peers", []):
            if not peer.get("enabled", True):
                continue
            allowed = f"{peer['tunnel_ip']}/32"
            if peer.get("allowed_ips_extra"):
                allowed += f", {peer['allowed_ips_extra']}"
            lines.extend([
                f"# Peer: {peer['name']}",
                "[Peer]",
                f"PublicKey = {peer['public_key']}",
                f"PresharedKey = {peer['preshared_key']}",
                f"AllowedIPs = {allowed}",
                "",
            ])
        return "\n".join(lines)

    def render_peer_config(self, cfg: dict[str, Any], peer: dict[str, Any]) -> str:
        endpoint_host = (cfg.get("endpoint_host") or "<IP_PUBLICO_DO_FIREWALL>").strip()
        if peer.get("full_tunnel", True):
            allowed_ips = "0.0.0.0/0, ::/0"
        else:
            subnets = cfg.get("allowed_lan_subnets") or ["10.10.20.0/24"]
            server_net = str(ipaddress.IPv4Interface(cfg["address_cidr"]).network)
            allowed_list = list(dict.fromkeys([server_net, *subnets]))
            allowed_ips = ", ".join(allowed_list)

        lines = [
            f"# Cliente WireGuard — {peer['name']}",
            "[Interface]",
            f"PrivateKey = {peer['private_key']}",
            f"Address = {peer['tunnel_ip']}/32",
            f"DNS = {cfg.get('dns_servers', '1.1.1.1, 8.8.8.8')}",
            f"MTU = {cfg.get('mtu', 1420)}",
            "",
            "[Peer]",
            f"PublicKey = {cfg['server_public_key']}",
            f"PresharedKey = {peer['preshared_key']}",
            f"Endpoint = {endpoint_host}:{cfg['listen_port']}",
            f"AllowedIPs = {allowed_ips}",
            f"PersistentKeepalive = {peer.get('keepalive', 25)}",
            "",
        ]
        return "\n".join(lines)

    def _generate_qr_svg(self, text: str) -> Optional[str]:
        if not self.has_qrencode():
            return None
        res = self._run(["qrencode", "-t", "SVG", "-m", "2", "-o", "-", text], timeout=6)
        if res.returncode == 0 and "<svg" in res.stdout:
            return res.stdout
        return None

    def _remove_wg_firewall_rules(self) -> None:
        for table in ("filter", "nat"):
            try:
                data = self.firewall.list_table(table)
                for c in data["chains"]:
                    nums = [r["num"] for r in c["rules"] if (r.get("comment") or "").startswith("fw-wg-")]
                    for num in sorted(nums, reverse=True):
                        self.firewall._exec_iptables(table, ["-D", c["name"], str(num)])
            except IptablesError:
                pass

    def _sync_wg_firewall_rules(self, cfg: dict[str, Any]) -> list[str]:
        executed: list[str] = []
        self._remove_wg_firewall_rules()
        if not cfg.get("enabled"):
            return executed

        wg_if = cfg.get("interface", "wg0")
        port = str(int(cfg.get("listen_port", 51820)))
        vpn_cidr = str(ipaddress.IPv4Interface(cfg["address_cidr"]).network)

        rules: list[tuple[str, list[str]]] = [
            ("filter", ["-I", "INPUT", "1", "-p", "udp", "--dport", port, "-m", "comment", "--comment", "fw-wg-port", "-j", "ACCEPT"]),
            ("filter", ["-I", "FORWARD", "1", "-i", wg_if, "-m", "comment", "--comment", "fw-wg-fwd-in", "-j", "ACCEPT"]),
            ("filter", ["-I", "FORWARD", "1", "-o", wg_if, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-m", "comment", "--comment", "fw-wg-fwd-out", "-j", "ACCEPT"]),
        ]
        wan_ifaces: list[str] = []
        if self.zones:
            try:
                zcfg = self.zones.load_config()
                wan_ifaces = [p["interface"] for p in zcfg.get("ports", []) if p.get("role") in ("WAN1", "WAN2") and p.get("interface")]
            except Exception:
                pass
        for w in wan_ifaces:
            rules.append(("nat", ["-A", "POSTROUTING", "-s", vpn_cidr, "-o", w, "-m", "comment", "--comment", f"fw-wg-nat-{w}", "-j", "MASQUERADE"]))

        for table, args in rules:
            try:
                self.firewall._exec_iptables(table, args)
                executed.append(f"iptables -t {table} {' '.join(args)}")
            except IptablesError:
                pass
        return executed

    def _apply_service(self, cfg: dict[str, Any]) -> list[str]:
        notes: list[str] = []
        wg_if = cfg.get("interface", "wg0")
        conf_path = WG_CONFIG_DIR / f"{wg_if}.conf"
        self._sync_wg_firewall_rules(cfg)

        try:
            WG_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            conf_path.write_text(self.render_server_config(cfg), encoding="utf-8")
            os.chmod(conf_path, 0o600)
            notes.append(f"Configuração gravada em {conf_path}")
        except OSError as exc:
            notes.append(f"Aviso ao gravar {conf_path}: {exc}")

        if not self.has_wireguard():
            notes.append("Utilitários WireGuard (wg/wg-quick) não encontrados neste ambiente.")
            return notes

        if cfg.get("enabled"):
            self._run(["wg-quick", "down", wg_if], timeout=10)
            res = self._run(["wg-quick", "up", wg_if], timeout=15)
            if res.returncode == 0:
                notes.append(f"Interface {wg_if} iniciada com sucesso.")
                self._run(["systemctl", "enable", f"wg-quick@{wg_if}"], timeout=8)
            else:
                notes.append(f"Aviso ao iniciar {wg_if}: {(res.stderr or res.stdout).strip()}")
        else:
            self._run(["wg-quick", "down", wg_if], timeout=10)
            self._run(["systemctl", "disable", f"wg-quick@{wg_if}"], timeout=8)
            notes.append(f"Interface {wg_if} desativada.")
        return notes

    def _read_live_peers(self, wg_if: str) -> dict[str, dict[str, Any]]:
        live: dict[str, dict[str, Any]] = {}
        if not self.has_wireguard():
            return live
        res = self._run(["wg", "show", wg_if, "dump"], timeout=5)
        if res.returncode != 0 or not res.stdout.strip():
            return live
        lines = res.stdout.strip().splitlines()
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            pubkey, _psk, endpoint, allowed, handshake, rx_bytes, tx_bytes, keepalive = parts[:8]
            hs_int = int(handshake) if handshake.isdigit() else 0
            live[pubkey] = {
                "endpoint": "" if endpoint == "(none)" else endpoint,
                "allowed_ips": allowed,
                "last_handshake_epoch": hs_int,
                "last_handshake_iso": datetime.fromtimestamp(hs_int, timezone.utc).isoformat() if hs_int > 0 else None,
                "rx_bytes": int(rx_bytes) if rx_bytes.isdigit() else 0,
                "tx_bytes": int(tx_bytes) if tx_bytes.isdigit() else 0,
                "keepalive": keepalive,
            }
        return live

    def update_settings(self, req: VpnSettingsUpdate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self._ensure_server_keys(self.load_config())
            data = req.model_dump()
            cfg.update(data)
            self.save_config(cfg)
            notes = self._apply_service(cfg)
            self.firewall.log_audit(
                actor,
                "vpn_settings",
                f"WireGuard {cfg['interface']} {'ativo' if req.enabled else 'inativo'} (porta {req.listen_port}/udp)",
            )
            return {"notes": notes, "status": self.get_status()}

    def add_peer(self, req: VpnPeerCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self._ensure_server_keys(self.load_config())
            tunnel_ip = self._allocate_peer_ip(cfg, req.tunnel_ip)
            priv, pub = generate_wireguard_keypair()
            psk = generate_wireguard_psk()
            peer = {
                "id": uuid.uuid4().hex[:10],
                "name": req.name,
                "tunnel_ip": tunnel_ip,
                "public_key": pub,
                "private_key": priv,
                "preshared_key": psk,
                "full_tunnel": req.full_tunnel,
                "allowed_ips_extra": (req.allowed_ips_extra or "").strip() or None,
                "keepalive": req.keepalive,
                "enabled": req.enabled,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            cfg.setdefault("peers", []).append(peer)
            self.save_config(cfg)
            notes = self._apply_service(cfg) if cfg.get("enabled") else []
            self.firewall.log_audit(actor, "vpn_peer_add", f"Peer '{req.name}' ({tunnel_ip})")
            return {
                "peer": {k: v for k, v in peer.items() if k not in ("private_key", "preshared_key")},
                "notes": notes,
                "status": self.get_status(),
            }

    def toggle_peer(self, peer_id: str, enabled: bool, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            found = None
            for p in cfg.get("peers", []):
                if p.get("id") == peer_id:
                    p["enabled"] = bool(enabled)
                    found = p
                    break
            if not found:
                raise VpnError(f"Peer '{peer_id}' não encontrado.")
            self.save_config(cfg)
            if cfg.get("enabled"):
                self._apply_service(cfg)
            self.firewall.log_audit(actor, "vpn_peer_toggle", f"Peer '{found['name']}' {'ativado' if enabled else 'pausado'}")
            return {"status": self.get_status()}

    def delete_peer(self, peer_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            target = next((p for p in cfg.get("peers", []) if p.get("id") == peer_id), None)
            if not target:
                raise VpnError(f"Peer '{peer_id}' não encontrado.")
            cfg["peers"] = [p for p in cfg.get("peers", []) if p.get("id") != peer_id]
            self.save_config(cfg)
            if cfg.get("enabled"):
                self._apply_service(cfg)
            self.firewall.log_audit(actor, "vpn_peer_delete", f"Peer '{target['name']}' removido")
            return {"deleted": peer_id, "status": self.get_status()}

    def get_peer_bundle(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            cfg = self._ensure_server_keys(self.load_config())
            peer = next((p for p in cfg.get("peers", []) if p.get("id") == peer_id), None)
            if not peer:
                raise VpnError(f"Peer '{peer_id}' não encontrado.")
            conf_text = self.render_peer_config(cfg, peer)
            qr_svg = self._generate_qr_svg(conf_text)
            return {
                "id": peer["id"],
                "name": peer["name"],
                "tunnel_ip": peer["tunnel_ip"],
                "config_text": conf_text,
                "qr_svg": qr_svg,
                "qrencode_available": self.has_qrencode(),
            }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._ensure_server_keys(self.load_config())
            live = self._read_live_peers(cfg.get("interface", "wg0"))
            public_peers = []
            connected_count = 0
            for p in cfg.get("peers", []):
                lp = live.get(p["public_key"], {})
                hs = lp.get("last_handshake_epoch") or 0
                is_connected = hs > 0 and (datetime.now(timezone.utc).timestamp() - hs) < 180
                if is_connected:
                    connected_count += 1
                public_peers.append({
                    "id": p["id"],
                    "name": p["name"],
                    "tunnel_ip": p["tunnel_ip"],
                    "public_key": p["public_key"],
                    "full_tunnel": p.get("full_tunnel", True),
                    "allowed_ips_extra": p.get("allowed_ips_extra"),
                    "keepalive": p.get("keepalive", 25),
                    "enabled": p.get("enabled", True),
                    "created_at": p.get("created_at"),
                    "connected": is_connected,
                    "endpoint": lp.get("endpoint", ""),
                    "last_handshake": lp.get("last_handshake_iso"),
                    "rx_bytes": lp.get("rx_bytes", 0),
                    "tx_bytes": lp.get("tx_bytes", 0),
                })

            return {
                "config": {
                    "enabled": cfg.get("enabled", False),
                    "interface": cfg.get("interface", "wg0"),
                    "listen_port": cfg.get("listen_port", 51820),
                    "address_cidr": cfg.get("address_cidr", "10.8.0.1/24"),
                    "endpoint_host": cfg.get("endpoint_host"),
                    "dns_servers": cfg.get("dns_servers", "1.1.1.1, 8.8.8.8"),
                    "allowed_lan_subnets": cfg.get("allowed_lan_subnets", ["0.0.0.0/0"]),
                    "mtu": cfg.get("mtu", 1420),
                    "server_public_key": cfg.get("server_public_key", ""),
                },
                "peers": public_peers,
                "connected_peers": connected_count,
                "wireguard_available": self.has_wireguard(),
                "qrencode_available": self.has_qrencode(),
            }
