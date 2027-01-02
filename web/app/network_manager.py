"""Network inspection and routing helpers (interfaces, routes, ip_forward, conntrack)."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Any

from .config import Settings
from .models import StaticRouteCreate

IP_FORWARD_PATH = Path("/proc/sys/net/ipv4/ip_forward")
CONNTRACK_KV_RE = re.compile(r"([a-z]+)=([^\s]+)")


class NetworkError(RuntimeError):
    """Raised when a system network command fails."""


class NetworkManager:
    def __init__(self, settings: Settings, engine_client: Any = None):
        self.settings = settings
        self.engine_client = engine_client

    def _run(self, args: list[str], timeout: int = 8) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise NetworkError(f"Binário não encontrado: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise NetworkError(f"Tempo limite excedido ao executar: {' '.join(args)}") from exc

    def get_hostname(self) -> str:
        return socket.gethostname()

    def get_ip_forward(self) -> bool:
        try:
            return IP_FORWARD_PATH.read_text(encoding="utf-8").strip() == "1"
        except OSError:
            return False

    def set_ip_forward(self, enabled: bool) -> bool:
        if self.engine_client is not None:
            try:
                res = self.engine_client.call("set_ip_forward", {"enabled": bool(enabled)})
                return bool((res or {}).get("ip_forward"))
            except Exception as exc:
                raise NetworkError(str(exc)) from exc
        value = "1" if enabled else "0"
        try:
            IP_FORWARD_PATH.write_text(value + "\n", encoding="utf-8")
            return self.get_ip_forward()
        except OSError as exc:
            # Fallback to sysctl -w
            res = self._run(["sysctl", "-w", f"net.ipv4.ip_forward={value}"])
            if res.returncode != 0:
                raise NetworkError(
                    "Não foi possível alterar net.ipv4.ip_forward "
                    "(verifique se o container tem --sysctl net.ipv4.ip_forward=1 ou NET_ADMIN)."
                ) from exc
            return self.get_ip_forward()

    def get_interfaces(self) -> list[dict[str, Any]]:
        if self.engine_client is not None:
            try:
                return list(self.engine_client.call("list_interfaces"))
            except Exception as exc:
                raise NetworkError(str(exc)) from exc
        res = self._run([self.settings.ip_bin, "-j", "addr", "show"])
        if res.returncode != 0:
            raise NetworkError(res.stderr.strip() or "Falha ao listar interfaces de rede.")
        try:
            raw_list = json.loads(res.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise NetworkError("Saída JSON inválida do comando ip addr.") from exc

        interfaces: list[dict[str, Any]] = []
        for item in raw_list:
            ipv4 = []
            ipv6 = []
            for addr in item.get("addr_info", []):
                cidr = f"{addr.get('local')}/{addr.get('prefixlen')}"
                if addr.get("family") == "inet":
                    ipv4.append(cidr)
                elif addr.get("family") == "inet6":
                    ipv6.append(cidr)

            interfaces.append(
                {
                    "name": item.get("ifname", ""),
                    "state": item.get("operstate", "UNKNOWN"),
                    "mtu": item.get("mtu"),
                    "mac": item.get("address", ""),
                    "flags": item.get("flags", []),
                    "ipv4": ipv4,
                    "ipv6": ipv6,
                }
            )
        return interfaces

    def get_routes(self) -> list[dict[str, Any]]:
        if self.engine_client is not None:
            try:
                return list(self.engine_client.call("list_routes"))
            except Exception as exc:
                raise NetworkError(str(exc)) from exc
        res = self._run([self.settings.ip_bin, "-j", "route", "show"])
        if res.returncode != 0:
            raise NetworkError(res.stderr.strip() or "Falha ao listar rotas.")
        try:
            raw_routes = json.loads(res.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise NetworkError("Saída JSON inválida do comando ip route.") from exc

        routes: list[dict[str, Any]] = []
        for r in raw_routes:
            routes.append(
                {
                    "dst": r.get("dst", ""),
                    "gateway": r.get("gateway", ""),
                    "dev": r.get("dev", ""),
                    "protocol": r.get("protocol", ""),
                    "scope": r.get("scope", ""),
                    "prefsrc": r.get("prefsrc", ""),
                    "metric": r.get("metric"),
                }
            )
        return routes

    def add_route(self, route: StaticRouteCreate) -> None:
        if self.engine_client is not None:
            try:
                self.engine_client.call(
                    "manage_route",
                    {"op": "replace", "destination": route.destination, "gateway": route.gateway, "device": route.device},
                )
                return
            except Exception as exc:
                raise NetworkError(str(exc)) from exc
        cmd = [self.settings.ip_bin, "route", "replace", route.destination]
        if route.gateway:
            cmd.extend(["via", route.gateway])
        if route.device:
            cmd.extend(["dev", route.device])
        res = self._run(cmd)
        if res.returncode != 0:
            raise NetworkError(res.stderr.strip() or "Falha ao adicionar rota estática.")

    def delete_route(self, destination: str, gateway: str | None = None, device: str | None = None) -> None:
        if self.engine_client is not None:
            try:
                self.engine_client.call(
                    "manage_route",
                    {"op": "delete", "destination": destination, "gateway": gateway, "device": device},
                )
                return
            except Exception as exc:
                raise NetworkError(str(exc)) from exc
        cmd = [self.settings.ip_bin, "route", "del", destination]
        if gateway:
            cmd.extend(["via", gateway])
        if device:
            cmd.extend(["dev", device])
        res = self._run(cmd)
        if res.returncode != 0:
            raise NetworkError(res.stderr.strip() or "Falha ao remover rota estática.")

    def get_connections(self, limit: int = 150) -> dict[str, Any]:
        """Return active conntrack entries if available, gracefully degrading otherwise."""
        if self.engine_client is not None:
            try:
                return dict(self.engine_client.call("list_conntrack", {"limit": int(limit)}))
            except Exception as exc:
                return {
                    "available": False,
                    "source": "fw-engine",
                    "error": str(exc),
                    "entries": [],
                    "total": 0,
                }
        res = self._run([self.settings.conntrack_bin, "-L"], timeout=6)
        if res.returncode != 0:
            # Fallback: try /proc/net/nf_conntrack
            nf_path = Path("/proc/net/nf_conntrack")
            if nf_path.exists():
                try:
                    lines = nf_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                    return {
                        "available": True,
                        "source": "/proc/net/nf_conntrack",
                        "entries": self._parse_conntrack_lines(lines[:limit]),
                        "total": len(lines),
                    }
                except OSError:
                    pass
            return {
                "available": False,
                "source": "conntrack",
                "error": "Tabela conntrack indisponível neste namespace/kernel (ativa em servidores Debian/Linux com módulo nf_conntrack_netlink).",
                "entries": [],
                "total": 0,
            }

        lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
        return {
            "available": True,
            "source": "conntrack",
            "entries": self._parse_conntrack_lines(lines[:limit]),
            "total": len(lines),
        }

    def _parse_conntrack_lines(self, lines: list[str]) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for line in lines:
            tokens = line.split()
            if len(tokens) < 4:
                continue
            proto = tokens[0]
            if proto in ("ipv4", "ipv6") and len(tokens) > 2:
                proto = tokens[2]
            state = ""
            for known in (
                "ESTABLISHED",
                "SYN_SENT",
                "SYN_RECV",
                "FIN_WAIT",
                "CLOSE_WAIT",
                "LAST_ACK",
                "TIME_WAIT",
                "CLOSE",
                "LISTEN",
            ):
                if known in tokens:
                    state = known
                    break

            pairs = CONNTRACK_KV_RE.findall(line)
            # First occurrence is original tuple; second is reply tuple
            orig: dict[str, str] = {}
            reply: dict[str, str] = {}
            for k, v in pairs:
                if k not in orig:
                    orig[k] = v
                elif k not in reply:
                    reply[k] = v

            entries.append(
                {
                    "protocol": proto,
                    "state": state or ("ASSURED" if "[ASSURED]" in line else "ACTIVE"),
                    "src": orig.get("src", "-"),
                    "sport": orig.get("sport", "-"),
                    "dst": orig.get("dst", "-"),
                    "dport": orig.get("dport", "-"),
                    "reply_src": reply.get("src", "-"),
                    "reply_dst": reply.get("dst", "-"),
                    "raw": line,
                }
            )
        return entries

    def get_kernel_logs(self, limit: int = 120) -> dict[str, Any]:
        """Read recent firewall LOG packet entries from journalctl -k or dmesg."""
        if self.engine_client is not None:
            try:
                return dict(self.engine_client.call("get_kernel_logs", {"limit": int(limit)}))
            except Exception as exc:
                return {"available": False, "source": "fw-engine", "error": str(exc), "entries": []}
        raw_lines: list[str] = []
        source = "journalctl"

        res = self._run(
            ["journalctl", "-k", "--no-pager", "-n", str(max(limit * 3, 200)), "-o", "short-iso"],
            timeout=6,
        )
        if res.returncode == 0 and res.stdout.strip():
            raw_lines = res.stdout.splitlines()
        else:
            source = "dmesg"
            res_dm = self._run(["dmesg", "-T", "--color=never"], timeout=6)
            if res_dm.returncode == 0 and res_dm.stdout.strip():
                raw_lines = res_dm.stdout.splitlines()[-max(limit * 3, 200) :]
            else:
                return {
                    "available": False,
                    "source": "kernel",
                    "error": "Logs do kernel indisponíveis neste ambiente (disponível nativamente em VM Debian/Linux).",
                    "entries": [],
                }

        entries: list[dict[str, Any]] = []
        for line in reversed(raw_lines):
            if "IN=" not in line or "OUT=" not in line:
                continue
            upper_kv = dict(re.findall(r"\b([A-Z]+)=([^\s]*)", line))
            entries.append(
                {
                    "in_interface": upper_kv.get("IN", "-") or "-",
                    "out_interface": upper_kv.get("OUT", "-") or "-",
                    "src": upper_kv.get("SRC", "-"),
                    "dst": upper_kv.get("DST", "-"),
                    "proto": upper_kv.get("PROTO", "-"),
                    "spt": upper_kv.get("SPT", "-"),
                    "dpt": upper_kv.get("DPT", "-"),
                    "raw": line.strip(),
                }
            )
            if len(entries) >= limit:
                break

        return {
            "available": True,
            "source": source,
            "entries": entries,
        }

    def get_system_info(self) -> dict[str, Any]:
        os_name = "Linux"
        os_release = Path("/etc/os-release")
        if os_release.exists():
            for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("PRETTY_NAME="):
                    os_name = line.split("=", 1)[1].strip().strip('"')
                    break
        uname = os.uname()
        return {
            "hostname": self.get_hostname(),
            "os": os_name,
            "kernel": uname.release,
            "arch": uname.machine,
            "ip_forward": self.get_ip_forward(),
            "pid": os.getpid(),
        }
