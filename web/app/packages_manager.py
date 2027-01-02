"""Firewall Package & Module Manager (allowlisted apt/dpkg status, live install/remove jobs & repair)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager

# Curated allowlist of all FW packages — never accept arbitrary package names from the API.
FIREWALL_PACKAGES: list[dict[str, Any]] = [
    # Núcleo do Firewall
    {
        "name": "nftables",
        "aliases": [],
        "label": "Motor nftables (inet)",
        "category": "Núcleo",
        "description": "Plano de dados atômico unificado IPv4/IPv6 com sets/maps O(1) nativos.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "conntrack",
        "aliases": [],
        "label": "Conntrack Tools",
        "category": "Núcleo",
        "description": "Monitoramento e limpeza de conexões ativas (NAT / sessões).",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "iproute2",
        "aliases": [],
        "label": "IPRoute2 & TC",
        "category": "Núcleo",
        "description": "Rotas, Dual-WAN/PBR, ECMP e controle de banda QoS (tc HTB/CAKE).",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "vlan",
        "aliases": [],
        "label": "Suporte VLAN 802.1Q",
        "category": "Núcleo",
        "description": "Criação de subinterfaces VLAN trunk no mesmo cabo físico.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "iputils-ping",
        "aliases": [],
        "label": "Ping (ICMP)",
        "category": "Núcleo",
        "description": "Health-check Dual-WAN failover e diagnóstico de latência.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "traceroute",
        "aliases": [],
        "label": "Traceroute",
        "category": "Núcleo",
        "description": "Rastreamento de saltos na caixa de diagnóstico do sistema.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "tcpdump",
        "aliases": [],
        "label": "TCPDump (Captura)",
        "category": "Núcleo",
        "description": "Análise e captura de pacotes ao vivo no painel web.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "net-tools",
        "aliases": [],
        "label": "Net-Tools",
        "category": "Núcleo",
        "description": "Utilitários clássicos de inspeção de rede (arp, netstat).",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "bind9-dnsutils",
        "aliases": ["dnsutils"],
        "label": "DNS Utils (dig)",
        "category": "Núcleo",
        "description": "Consultas DNS (dig/nslookup) para diagnóstico de resolução.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "curl",
        "aliases": [],
        "label": "cURL HTTP Client",
        "category": "Núcleo",
        "description": "Download de threat feeds, testes HTTP e webhooks de alerta.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "openssl",
        "aliases": [],
        "label": "OpenSSL",
        "category": "Núcleo",
        "description": "Geração de certificados TLS do painel e inspeção SNI.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "procps",
        "aliases": [],
        "label": "Procps (sysctl/ps)",
        "category": "Núcleo",
        "description": "Gerenciamento de ip_forward, tuning TCP/BBR e métricas.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "ca-certificates",
        "aliases": [],
        "label": "Certificados CA",
        "category": "Núcleo",
        "description": "Autoridades certificadoras raiz para HTTPS/feeds externos.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # DHCP & Rede
    {
        "name": "dnsmasq",
        "aliases": [],
        "label": "Servidor DHCP & Filtro DNS",
        "category": "DHCP & Rede",
        "description": "Pools DHCP por LAN/VLAN, reservas estáticas e bloqueio DNS.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # Proxy & Web
    {
        "name": "squid-openssl",
        "aliases": [],
        "label": "Proxy Squid (OpenSSL/SNI)",
        "category": "Proxy & Web",
        "description": "Proxy explícito e inspeção transparente HTTP/HTTPS por SNI.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "apache2-utils",
        "aliases": [],
        "label": "htpasswd (Auth Proxy)",
        "category": "Proxy & Web",
        "description": "Gerenciamento de senhas de usuários para autenticação no Squid.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "ldap-utils",
        "aliases": [],
        "label": "LDAP / AD Utils (ZTNA)",
        "category": "Proxy & Web",
        "description": "Utilitários ldapsearch para testar e validar integração ZTNA com LDAP / Active Directory.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # VPN WireGuard
    {
        "name": "wireguard-tools",
        "aliases": [],
        "label": "VPN WireGuard (wg/wg-quick)",
        "category": "VPN WireGuard",
        "description": "Servidor VPN moderno de alta velocidade em kernel space.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "qrencode",
        "aliases": [],
        "label": "QR Code SVG (VPN)",
        "category": "VPN WireGuard",
        "description": "Gera QR Codes instantâneos para celulares importarem a VPN.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # IDS / IPS (Suricata)
    {
        "name": "suricata",
        "aliases": [],
        "label": "Suricata IDS/IPS (EVE JSON)",
        "category": "IDS/IPS",
        "description": "Motor multi-thread IDS/IPS (NFQUEUE, HTTP/DNS/TLS/JA3). No Debian 13 exige CPU SSE4.2.",
        "essential": False,
        "requires_sse42": True,
        "optional_repo": False,
    },
    {
        "name": "suricata-update",
        "aliases": [],
        "label": "Suricata-Update (Feeds)",
        "category": "IDS/IPS",
        "description": "Sincroniza feeds ET Open, OISF Traffic ID, SSLBL, JA3 e Threat Hunting.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "ethtool",
        "aliases": [],
        "label": "Ethtool (NIC Offload)",
        "category": "IDS/IPS",
        "description": "Inspeciona GRO/LRO/TSO/GSO nas placas de rede para precisão máxima do Suricata.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # NGFW (Reputação, Forense & SIEM)
    {
        "name": "crowdsec",
        "aliases": [],
        "label": "CrowdSec Engine",
        "category": "NGFW & SIEM",
        "description": "Reputação colaborativa de IP (prefira /usr/local/bin/fw-install-crowdsec.sh para 1.8.x).",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": True,
    },
    {
        "name": "crowdsec-firewall-bouncer-nftables",
        "aliases": ["crowdsec-firewall-bouncer"],
        "label": "CrowdSec nftables Bouncer",
        "category": "NGFW & SIEM",
        "description": "Aplica bloqueios automáticos do CrowdSec direto em sets nativos nftables.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": True,
    },
    {
        "name": "zeek-lts",
        "aliases": ["zeek", "zeek-core"],
        "label": "Zeek NSM (Forense)",
        "category": "NGFW & SIEM",
        "description": "Logs passivos de protocolos (use /usr/local/bin/fw-install-zeek.sh no Debian 12/13).",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": True,
    },
    {
        "name": "wazuh-agent",
        "aliases": [],
        "label": "Wazuh Agent (SIEM)",
        "category": "NGFW & SIEM",
        "description": "Agente opcional para envio nativo ao Wazuh Manager (ou use o exportador Syslog/GELF embutido).",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": True,
    },
    # eBPF / XDP (Fase 3 Fast-Path & Anti-DDoS)
    {
        "name": "clang",
        "aliases": [],
        "label": "Clang (Compilador eBPF)",
        "category": "eBPF / XDP",
        "description": "Compila o filtro de borda fw_xdp.c para bytecode BPF nativo do kernel.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "llvm",
        "aliases": [],
        "label": "LLVM Toolchain",
        "category": "eBPF / XDP",
        "description": "Utilitários LLVM para verificação e geração de objetos eBPF/XDP.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "bpftool",
        "aliases": [],
        "label": "BPFTool (Mapas & XDP)",
        "category": "eBPF / XDP",
        "description": "Carrega programas XDP, acopla nas NICs WAN e sincroniza BPF Maps em tempo real.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "libbpf-dev",
        "aliases": [],
        "label": "libbpf Headers (Dev)",
        "category": "eBPF / XDP",
        "description": "Cabeçalhos bpf_helpers.h e bpf_endian.h exigidos para compilar fw_xdp.c.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # DPI Camada 7 (Fase 4 nDPI)
    {
        "name": "libndpi-bin",
        "aliases": [],
        "label": "nDPI Reader (DPI L7)",
        "category": "DPI Camada 7",
        "description": "Inspeção profunda de pacotes (ntop nDPI) para detectar QUIC, AnyDesk, TeamViewer, Tor, BitTorrent, VPNs e VoIP.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    # Base Web
    {
        "name": "python3",
        "aliases": [],
        "label": "Python 3 Runtime",
        "category": "Base Web",
        "description": "Interpretador principal da API e do console web FW.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "python3-venv",
        "aliases": [],
        "label": "Python 3 VirtualEnv",
        "category": "Base Web",
        "description": "Ambiente isolado /opt/fw/.venv usado pelo serviço systemd.",
        "essential": True,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "python3-pip",
        "aliases": [],
        "label": "Python 3 Pip",
        "category": "Base Web",
        "description": "Gerenciador de dependências Python usado nas atualizações.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
    {
        "name": "git",
        "aliases": [],
        "label": "Git",
        "category": "Base Web",
        "description": "Atualização contínua do firewall via git pull.",
        "essential": False,
        "requires_sse42": False,
        "optional_repo": False,
    },
]

PACKAGE_MAP: dict[str, dict[str, Any]] = {p["name"]: p for p in FIREWALL_PACKAGES}


class PackagesError(RuntimeError):
    """Raised when a package management action is invalid or unavailable."""


def detect_cpu_sse42() -> bool:
    arch = platform.machine().lower()
    if arch not in ("x86_64", "amd64"):
        return True
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
        for line in cpuinfo.splitlines():
            if line.lower().startswith("flags"):
                tokens = set(line.split(":", 1)[1].strip().split())
                return "sse4_2" in tokens
    except OSError:
        pass
    return False


def parse_dpkg_query_output(stdout: str) -> dict[str, dict[str, str]]:
    """Parse dpkg-query -W tab-separated output into status map."""
    found: dict[str, dict[str, str]] = {}
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        pkg_name = parts[0].strip()
        abbrev = parts[1].strip()
        version = parts[2].strip()
        # abbrev format: 3 chars e.g. 'ii ' (installed), 'iU ' (unpacked), 'rc ' (removed config only), 'iF ' (half-configured)
        state = "missing"
        if abbrev.startswith("ii"):
            state = "installed"
        elif abbrev[:2] in ("iU", "iF", "iH", "it", "iW") or (len(abbrev) >= 2 and abbrev[1] in ("U", "F", "H")):
            state = "broken"
        elif abbrev.startswith("rc"):
            state = "removed"
        elif abbrev and abbrev[0] in ("p", "u"):
            state = "missing"
        found[pkg_name] = {
            "state": state,
            "abbrev": abbrev,
            "version": version,
        }
    return found


class PackagesManager:
    def __init__(self, settings: Settings, firewall: NftablesManager, engine_client: Optional[Any] = None):
        self.settings = settings
        self.firewall = firewall
        self._explicit_engine = engine_client
        self._lock = threading.RLock()
        self._apt_cache_checked_at: float = 0.0
        self._apt_available_map: dict[str, bool] = {}
        self._job: dict[str, Any] = {
            "running": False,
            "action": None,
            "targets": [],
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "progress_pct": 0,
            "message": "Ocioso",
            "logs": deque(maxlen=400),
        }

    @property
    def _engine(self) -> Optional[Any]:
        return self._explicit_engine if self._explicit_engine is not None else getattr(self.firewall, "engine_client", None)

    def _run(self, args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))

    def _has_apt(self) -> bool:
        if self._engine is not None:
            try:
                return bool(self._engine.call("packages_status").get("has_apt"))
            except Exception:
                return False
        return bool(shutil.which("apt-get")) and bool(shutil.which("dpkg-query"))

    def _query_dpkg(self) -> dict[str, dict[str, str]]:
        if self._engine is not None:
            try:
                return dict(self._engine.call("packages_status").get("dpkg") or {})
            except Exception:
                return {}
        if not shutil.which("dpkg-query"):
            return {}
        res = self._run(
            ["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n"],
            timeout=15,
        )
        return parse_dpkg_query_output(res.stdout or "")

    def _find_sse42_broken_packages(self) -> list[str]:
        if not shutil.which("dpkg-query"):
            return []
        res = self._run(
            ["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Pre-Depends} ${Depends}\n"],
            timeout=15,
        )
        out: list[str] = []
        for line in (res.stdout or "").splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            pkg, abbrev, deps = parts[0].strip(), parts[1].strip(), parts[2]
            if pkg in ("sse4.2-support", "suricata", "libhyperscan5") or "sse4.2-support" in deps:
                if not abbrev.startswith("pn") and not abbrev.startswith("un"):
                    out.append(pkg)
        # Keep deterministic purge order (dependents before sse4.2-support)
        ordered = [p for p in out if p != "sse4.2-support"]
        if "sse4.2-support" in out:
            ordered.append("sse4.2-support")
        return list(dict.fromkeys(ordered))

    def _check_apt_availability(self, force: bool = False) -> dict[str, bool]:
        now = time.time()
        if not force and self._apt_available_map and (now - self._apt_cache_checked_at < 60):
            return self._apt_available_map
        avail: dict[str, bool] = {}
        if not shutil.which("apt-cache"):
            return avail
        for pkg in FIREWALL_PACKAGES:
            if not pkg.get("optional_repo"):
                avail[pkg["name"]] = True
                continue
            res = self._run(["apt-cache", "show", pkg["name"]], timeout=5)
            avail[pkg["name"]] = res.returncode == 0 and bool((res.stdout or "").strip())
        self._apt_available_map = avail
        self._apt_cache_checked_at = now
        return avail

    def get_status(self, force_apt_check: bool = False) -> dict[str, Any]:
        has_apt = self._has_apt()
        has_sse42 = detect_cpu_sse42()
        arch = platform.machine()
        dpkg_map = self._query_dpkg()
        apt_avail = self._check_apt_availability(force=force_apt_check) if has_apt else {}

        broken_total: list[str] = [name for name, info in dpkg_map.items() if info["state"] == "broken"]
        items: list[dict[str, Any]] = []
        counts = {
            "total": len(FIREWALL_PACKAGES),
            "installed": 0,
            "missing": 0,
            "missing_compatible": 0,
            "broken": 0,
            "incompatible": 0,
            "unavailable_repo": 0,
            "essential": 0,
            "essential_installed": 0,
        }

        for meta in FIREWALL_PACKAGES:
            name = meta["name"]
            matched_name = name
            d_info = dpkg_map.get(name)
            if not d_info or d_info["state"] in ("missing", "removed"):
                for alias in meta.get("aliases") or []:
                    alt = dpkg_map.get(alias)
                    if alt and alt["state"] in ("installed", "broken"):
                        d_info = alt
                        matched_name = alias
                        break

            raw_state = d_info["state"] if d_info else "missing"
            version = d_info["version"] if (d_info and raw_state in ("installed", "broken")) else ""
            sse42_blocked = bool(meta.get("requires_sse42") and not has_sse42)
            repo_available = apt_avail.get(name, not bool(meta.get("optional_repo"))) if has_apt else False

            if raw_state == "installed":
                display_state = "installed"
                counts["installed"] += 1
                if meta["essential"]:
                    counts["essential_installed"] += 1
            elif raw_state == "broken":
                display_state = "broken"
                counts["broken"] += 1
            elif sse42_blocked:
                display_state = "incompatible_cpu"
                counts["incompatible"] += 1
            elif meta.get("optional_repo") and has_apt and not repo_available:
                display_state = "unavailable_repo"
                counts["unavailable_repo"] += 1
            else:
                display_state = "missing"
                counts["missing"] += 1
                if has_apt:
                    counts["missing_compatible"] += 1

            if meta["essential"]:
                counts["essential"] += 1

            can_install = bool(has_apt and not sse42_blocked and (repo_available or not meta.get("optional_repo")))
            can_remove = bool(has_apt and not meta["essential"] and raw_state in ("installed", "broken"))

            items.append({
                "name": name,
                "matched_package": matched_name if raw_state in ("installed", "broken") else name,
                "label": meta["label"],
                "category": meta["category"],
                "description": meta["description"],
                "essential": bool(meta["essential"]),
                "requires_sse42": bool(meta.get("requires_sse42")),
                "optional_repo": bool(meta.get("optional_repo")),
                "state": display_state,
                "version": version,
                "can_install": can_install,
                "can_remove": can_remove,
                "note": (
                    "Requer instrução de CPU SSE4.2 (use CPU 'host' na VM)."
                    if sse42_blocked and raw_state != "installed"
                    else ("Indisponível no repositório apt padrão do Debian 12/13." if meta.get("optional_repo") and has_apt and not repo_available and raw_state != "installed" else "")
                ),
            })

        # Compute completion % relative to installable/compatible packages
        installable_total = counts["installed"] + counts["missing"] + counts["broken"]
        progress_pct = round((counts["installed"] / max(1, installable_total)) * 100) if installable_total else 0

        categories = list(dict.fromkeys(p["category"] for p in FIREWALL_PACKAGES))
        return {
            "apt_available": has_apt,
            "arch": arch,
            "has_sse42": has_sse42,
            "broken_packages": sorted(broken_total)[:40],
            "broken_count": len(broken_total),
            "progress_pct": progress_pct,
            "counts": counts,
            "categories": categories,
            "packages": items,
            "job": self.get_job_status(),
        }

    def get_job_status(self) -> dict[str, Any]:
        if self._engine is not None:
            try:
                raw = self._engine.call("package_job_status", timeout=5.0)
                return {
                    "running": bool(raw.get("running")),
                    "action": raw.get("action"),
                    "targets": [raw["package"]] if raw.get("package") else [],
                    "started_at": raw.get("started_at"),
                    "finished_at": raw.get("finished_at"),
                    "exit_code": 0 if raw.get("ok") is True else (1 if raw.get("ok") is False else None),
                    "progress_pct": 100 if raw.get("ok") is True else (50 if raw.get("running") else 0),
                    "message": "Em andamento via fw-engine…" if raw.get("running") else ("Concluído" if raw.get("ok") else "Ocioso"),
                    "logs": list(raw.get("log") or []),
                }
            except Exception as exc:
                return {"running": False, "action": None, "targets": [], "started_at": None, "finished_at": None, "exit_code": 1, "progress_pct": 0, "message": str(exc), "logs": []}
        with self._lock:
            return {
                "running": bool(self._job["running"]),
                "action": self._job["action"],
                "targets": list(self._job["targets"]),
                "started_at": self._job["started_at"],
                "finished_at": self._job["finished_at"],
                "exit_code": self._job["exit_code"],
                "progress_pct": int(self._job["progress_pct"]),
                "message": str(self._job["message"]),
                "logs": list(self._job["logs"]),
            }

    def _append_log(self, line: str) -> None:
        with self._lock:
            self._job["logs"].append(line.rstrip("\r\n"))

    def _start_job(self, action: str, targets: list[str], message: str, commands: list[tuple[str, list[str]]], actor: str) -> dict[str, Any]:
        with self._lock:
            if self._job["running"]:
                raise PackagesError("Já existe uma operação de pacotes em andamento. Aguarde concluir.")
            self._job = {
                "running": True,
                "action": action,
                "targets": list(targets),
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "exit_code": None,
                "progress_pct": 5,
                "message": message,
                "logs": deque(maxlen=400),
            }

        def runner() -> None:
            env = os.environ.copy()
            env["DEBIAN_FRONTEND"] = "noninteractive"
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + env.get("PATH", "")
            last_code = 0
            total_steps = max(1, len(commands))
            try:
                for idx, (label, cmd) in enumerate(commands):
                    with self._lock:
                        self._job["message"] = label
                        self._job["progress_pct"] = min(95, max(5, int((idx / total_steps) * 90) + 5))
                    self._append_log(f"$ {' '.join(cmd)}")
                    try:
                        proc = subprocess.Popen(
                            cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            text=True,
                            env=env,
                        )
                        if proc.stdout:
                            for raw_line in proc.stdout:
                                clean = raw_line.rstrip("\r\n")
                                if clean:
                                    self._append_log(clean)
                        last_code = proc.wait(timeout=300)
                    except Exception as exc:
                        self._append_log(f"[ERRO] {exc}")
                        last_code = 1
                        break
                    if last_code != 0 and cmd[0] != "dpkg":
                        self._append_log(f"[AVISO] Comando terminou com código {last_code}.")
                        break
            finally:
                with self._lock:
                    self._job["running"] = False
                    self._job["exit_code"] = last_code
                    self._job["progress_pct"] = 100
                    self._job["finished_at"] = datetime.now(timezone.utc).isoformat()
                    self._job["message"] = "Concluído com sucesso." if last_code == 0 else f"Finalizado com aviso/erro (código {last_code})."
                self._apt_cache_checked_at = 0.0
                self.firewall.log_audit(actor, f"packages_{action}", f"{', '.join(targets) or 'sistema'} (exit={last_code})")

        threading.Thread(target=runner, daemon=True, name=f"fw-pkg-{action}").start()
        return self.get_job_status()

    def install_package(self, name: str, actor: str) -> dict[str, Any]:
        meta = PACKAGE_MAP.get(name)
        if not meta:
            raise PackagesError(f"Pacote '{name}' não faz parte do catálogo permitido do firewall.")
        if self._engine is not None:
            try:
                self._engine.call("package_install", {"package": name}, actor=actor, timeout=15.0)
                return self.get_job_status()
            except Exception as exc:
                raise PackagesError(str(exc)) from exc
        if not self._has_apt():
            raise PackagesError("Gerenciador apt-get/dpkg indisponível neste ambiente.")
        if meta.get("requires_sse42") and not detect_cpu_sse42():
            raise PackagesError(
                f"O pacote '{name}' exige instrução de CPU SSE4.2 (libhyperscan5). "
                "Altere o tipo de CPU da VM para 'host' (host-passthrough), reinicie e tente novamente."
            )
        if meta.get("optional_repo"):
            avail = self._check_apt_availability(force=True)
            if not avail.get(name):
                raise PackagesError(
                    f"O pacote '{name}' não está disponível nos repositórios apt configurados neste Debian."
                )
        cmds = [
            ("Atualizando índice apt…", ["apt-get", "update", "-qq"]),
            (f"Instalando {name}…", ["apt-get", "install", "-y", "--no-install-recommends", "--", name]),
        ]
        return self._start_job("install", [name], f"Instalando {name}…", cmds, actor)

    def remove_package(self, name: str, actor: str) -> dict[str, Any]:
        meta = PACKAGE_MAP.get(name)
        if not meta:
            raise PackagesError(f"Pacote '{name}' não faz parte do catálogo permitido do firewall.")
        if meta.get("essential"):
            raise PackagesError(f"O pacote '{name}' é essencial para o funcionamento do firewall e não pode ser removido pelo painel.")
        if self._engine is not None:
            try:
                self._engine.call("package_remove", {"package": name}, actor=actor, timeout=15.0)
                return self.get_job_status()
            except Exception as exc:
                raise PackagesError(str(exc)) from exc
        if not self._has_apt():
            raise PackagesError("Gerenciador apt-get/dpkg indisponível neste ambiente.")
        cmds = [
            (f"Removendo {name}…", ["apt-get", "remove", "-y", "--", name]),
        ]
        return self._start_job("remove", [name], f"Removendo {name}…", cmds, actor)

    def install_missing(self, actor: str) -> dict[str, Any]:
        if not self._has_apt():
            raise PackagesError("Gerenciador apt-get/dpkg indisponível neste ambiente.")
        st = self.get_status(force_apt_check=True)
        missing = [p["name"] for p in st["packages"] if p["state"] == "missing" and p["can_install"]]
        if not missing:
            raise PackagesError("Todos os pacotes compatíveis já estão instalados.")
        cmds = [
            ("Atualizando índice apt…", ["apt-get", "update", "-qq"]),
            (
                f"Instalando {len(missing)} pacotes pendentes…",
                ["apt-get", "install", "-y", "--no-install-recommends", *missing],
            ),
        ]
        return self._start_job("install_missing", missing, f"Instalando {len(missing)} pacotes compatíveis…", cmds, actor)

    def update_index(self, actor: str) -> dict[str, Any]:
        if not self._has_apt():
            raise PackagesError("Gerenciador apt-get/dpkg indisponível neste ambiente.")
        cmds = [("Atualizando índices apt-get update…", ["apt-get", "update"])]
        return self._start_job("update_index", ["apt-get"], "Atualizando listas de pacotes…", cmds, actor)

    def repair_dpkg(self, actor: str) -> dict[str, Any]:
        if not self._has_apt():
            raise PackagesError("Gerenciador apt-get/dpkg indisponível neste ambiente.")
        cmds: list[tuple[str, list[str]]] = []
        removed_targets: list[str] = []
        if not detect_cpu_sse42():
            sse_broken = self._find_sse42_broken_packages()
            if sse_broken:
                removed_targets = sse_broken
                cmds.append((
                    f"Removendo {len(sse_broken)} pacotes incompatíveis sem SSE4.2…",
                    ["dpkg", "--purge", "--force-depends", "--force-remove-reinstreq", *sse_broken],
                ))
        cmds.append(("Configurando pacotes pendentes (dpkg --configure -a)…", ["dpkg", "--configure", "-a"]))
        cmds.append(("Corrigindo dependências (apt-get -f install)…", ["apt-get", "-f", "install", "-y", "--no-install-recommends"]))
        return self._start_job("repair", removed_targets or ["dpkg"], "Reparando estado dpkg/apt…", cmds, actor)
