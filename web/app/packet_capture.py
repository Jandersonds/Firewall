"""Safe live packet capture analyzer powered by tcpdump (strictly validated, shell=False)."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from collections import Counter
from typing import Any, Optional

from .models import PacketCaptureRequest

TCPDUMP_LINE_RE = re.compile(
    r"^(?P<ts>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<rest>.+)$"
)
IP_LINE_RE = re.compile(
    r"\bIP6?\s+(?P<src>[^\s]+?)\s+>\s+(?P<dst>[^\s:]+):\s*(?P<info>.*)$"
)
LENGTH_RE = re.compile(r"\blength\s+(\d+)\b")


class PacketCaptureError(RuntimeError):
    """Raised when packet capture fails or tcpdump is unavailable."""


def _split_addr_port(endpoint: str) -> tuple[str, Optional[str]]:
    # Format from tcpdump -nn: "10.10.20.5.54321" or "1.1.1.1.443" or "10.10.20.5"
    parts = endpoint.split(".")
    if len(parts) == 5 and parts[-1].isdigit():
        candidate_ip = ".".join(parts[:4])
        try:
            ipaddress.IPv4Address(candidate_ip)
            return candidate_ip, parts[-1]
        except ValueError:
            pass
    return endpoint, None


def _detect_protocol(info: str, src_port: Optional[str], dst_port: Optional[str]) -> str:
    upper = info.upper()
    ports = {src_port, dst_port}
    if "ICMP" in upper:
        return "ICMP"
    if "ARP" in upper:
        return "ARP"
    if "53" in ports or "DOMAIN" in upper:
        return "DNS"
    if "443" in ports:
        return "HTTPS"
    if "80" in ports:
        return "HTTP"
    if "22" in ports:
        return "SSH"
    if "FLAGS [" in upper or "TCP" in upper:
        return "TCP"
    if "UDP" in upper:
        return "UDP"
    return "OTHER"


def parse_tcpdump_output(raw_text: str) -> dict[str, Any]:
    packets: list[dict[str, Any]] = []
    proto_counts: Counter[str] = Counter()
    talker_counts: Counter[str] = Counter()

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("tcpdump:", "listening on", "packets ", "0 packets")):
            continue
        if "packets captured" in line or "packets received by filter" in line or "packets dropped by kernel" in line:
            continue

        m = TCPDUMP_LINE_RE.match(line)
        ts = m.group("ts") if m else ""
        rest = m.group("rest") if m else line

        ip_m = IP_LINE_RE.search(rest)
        if ip_m:
            src_raw = ip_m.group("src")
            dst_raw = ip_m.group("dst")
            info = ip_m.group("info").strip()
            src_ip, src_port = _split_addr_port(src_raw)
            dst_ip, dst_port = _split_addr_port(dst_raw)
            proto = _detect_protocol(info, src_port, dst_port)
            talker_counts[src_ip] += 1
        elif rest.upper().startswith("ARP"):
            src_raw = "-"
            dst_raw = "-"
            src_ip = ""
            dst_ip = ""
            src_port = None
            dst_port = None
            info = rest
            proto = "ARP"
        else:
            src_raw = "-"
            dst_raw = "-"
            src_ip = ""
            dst_ip = ""
            src_port = None
            dst_port = None
            info = rest
            proto = "OTHER"

        len_m = LENGTH_RE.search(info)
        pkt_len = int(len_m.group(1)) if len_m else 0
        proto_counts[proto] += 1

        packets.append({
            "timestamp": ts,
            "protocol": proto,
            "src": src_raw,
            "src_ip": src_ip,
            "dst": dst_raw,
            "dst_ip": dst_ip,
            "length": pkt_len,
            "info": info[:180],
            "raw": line[:260],
        })

    return {
        "packets": packets,
        "count": len(packets),
        "protocol_summary": [{"protocol": k, "count": v} for k, v in proto_counts.most_common()],
        "top_talkers": [{"ip": k, "packets": v} for k, v in talker_counts.most_common(8)],
    }


def build_bpf_filter(req: PacketCaptureRequest) -> list[str]:
    terms: list[str] = []
    if req.protocol != "all":
        if req.protocol == "dns":
            terms.append("port 53")
        elif req.protocol == "http":
            terms.append("tcp port 80")
        elif req.protocol == "https":
            terms.append("tcp port 443")
        elif req.protocol in ("tcp", "udp", "icmp", "arp"):
            terms.append(req.protocol)
    if req.host:
        terms.append(f"host {req.host}")
    if req.port:
        terms.append(f"port {int(req.port)}")
    if not terms:
        return []
    expr = " and ".join(terms)
    return [expr]


def run_packet_capture(
    req: PacketCaptureRequest,
    engine_client: Any = None,
    actor: str = "system",
) -> dict[str, Any]:
    if engine_client is not None:
        return dict(
            engine_client.call(
                "run_packet_capture",
                {
                    "interface": req.interface,
                    "protocol": req.protocol,
                    "host": req.host,
                    "port": req.port,
                    "count": int(req.count),
                    "timeout_seconds": int(req.timeout_seconds),
                },
                actor=actor,
                timeout=max(20.0, float(req.timeout_seconds) + 8.0),
            )
        )
    tcpdump_bin = shutil.which("tcpdump")
    if not tcpdump_bin:
        return {
            "available": False,
            "interface": req.interface,
            "error": "Utilitário 'tcpdump' não encontrado neste ambiente.",
            "packets": [],
            "count": 0,
            "protocol_summary": [],
            "top_talkers": [],
            "raw_output": "",
        }

    cmd = [tcpdump_bin, "-i", req.interface, "-nn", "-l", "-c", str(req.count)]
    cmd.extend(build_bpf_filter(req))

    timeout_sec = max(3, min(15, int(req.timeout_seconds)))
    stdout_text = ""
    stderr_text = ""
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        stdout_text = res.stdout or ""
        stderr_text = res.stderr or ""
        if res.returncode != 0 and not stdout_text.strip():
            # Clean benign message when permission missing
            return {
                "available": False,
                "interface": req.interface,
                "error": (stderr_text or "Falha ao capturar pacotes.").strip()[:300],
                "command": " ".join(cmd),
                "packets": [],
                "count": 0,
                "protocol_summary": [],
                "top_talkers": [],
                "raw_output": "",
            }
    except subprocess.TimeoutExpired as exc:
        if isinstance(exc.stdout, bytes):
            stdout_text = exc.stdout.decode("utf-8", errors="ignore")
        elif exc.stdout:
            stdout_text = exc.stdout
        if isinstance(exc.stderr, bytes):
            stderr_text = exc.stderr.decode("utf-8", errors="ignore")
        elif exc.stderr:
            stderr_text = exc.stderr

    parsed = parse_tcpdump_output(stdout_text)
    return {
        "available": True,
        "interface": req.interface,
        "command": " ".join(cmd),
        "raw_output": stdout_text.strip()[:20000],
        **parsed,
    }
