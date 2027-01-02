"""Prometheus Exposition Format (0.0.4) exporter and access control guard for GET /metrics."""

from __future__ import annotations

import hmac
import ipaddress
from typing import Any

from fastapi import Request

from .auth import extract_token_from_request, verify_token
from .config import Settings

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

DEFAULT_METRICS_CIDRS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)


def _escape_label(value: Any) -> str:
    return str(value or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def is_metrics_authorized(request: Request, settings: Settings) -> bool:
    """Allow /metrics via configured Bearer token, authenticated panel session, or management CIDR."""
    configured_token = (getattr(settings, "metrics_token", "") or "").strip()
    auth_header = request.headers.get("Authorization", "")
    if configured_token:
        if auth_header.startswith("Bearer "):
            provided = auth_header[7:].strip()
            return hmac.compare_digest(provided, configured_token)
        return False

    # Allow logged-in admin sessions (cookie or Bearer session token)
    tok = extract_token_from_request(request)
    if tok and verify_token(tok, settings):
        return True

    # Otherwise restrict to management CIDRs (loopback + RFC1918 by default)
    raw_cidrs = getattr(settings, "metrics_allowed_cidrs", None) or DEFAULT_METRICS_CIDRS
    client_host = (request.client.host if request.client else "").strip()
    try:
        client_ip = ipaddress.ip_address(client_host)
    except ValueError:
        return False
    for raw in raw_cidrs:
        try:
            if client_ip in ipaddress.ip_network(str(raw).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def render_prometheus_metrics(snapshot: dict[str, Any], engine_up: bool = True) -> str:
    """Render Prometheus text exposition metrics from a telemetry snapshot."""
    lines: list[str] = [
        "# HELP fw_engine_up Whether the privileged fw-engine RPC daemon is reachable (1=up, 0=down).",
        "# TYPE fw_engine_up gauge",
        f"fw_engine_up {1 if engine_up else 0}",
    ]

    if not snapshot:
        return "\n".join(lines) + "\n"

    health = snapshot.get("health") or {}
    cpu_pct = float(health.get("cpu_pct") or 0.0)
    ram_pct = float((health.get("memory") or {}).get("pct") or 0.0)
    ct = health.get("conntrack") or {}
    ct_count = int(ct.get("count") or 0)
    ct_max = int(ct.get("max") or 0)

    lines.extend([
        "# HELP fw_cpu_percent Current host CPU utilization percentage.",
        "# TYPE fw_cpu_percent gauge",
        f"fw_cpu_percent {cpu_pct:.2f}",
        "# HELP fw_memory_percent Current host memory utilization percentage.",
        "# TYPE fw_memory_percent gauge",
        f"fw_memory_percent {ram_pct:.2f}",
        "# HELP fw_conntrack_entries Active Netfilter conntrack entries.",
        "# TYPE fw_conntrack_entries gauge",
        f"fw_conntrack_entries {ct_count}",
        "# HELP fw_conntrack_limit Configured Netfilter conntrack maximum entries.",
        "# TYPE fw_conntrack_limit gauge",
        f"fw_conntrack_limit {ct_max}",
    ])

    # Per-interface metrics
    ifaces = snapshot.get("interfaces") or []
    if ifaces:
        lines.extend([
            "# HELP fw_interface_rx_bytes_total Total received bytes on interface.",
            "# TYPE fw_interface_rx_bytes_total counter",
            "# HELP fw_interface_tx_bytes_total Total transmitted bytes on interface.",
            "# TYPE fw_interface_tx_bytes_total counter",
            "# HELP fw_interface_rx_packets_total Total received packets on interface.",
            "# TYPE fw_interface_rx_packets_total counter",
            "# HELP fw_interface_tx_packets_total Total transmitted packets on interface.",
            "# TYPE fw_interface_tx_packets_total counter",
            "# HELP fw_interface_rx_bps Current receive throughput in bits per second.",
            "# TYPE fw_interface_rx_bps gauge",
            "# HELP fw_interface_tx_bps Current transmit throughput in bits per second.",
            "# TYPE fw_interface_tx_bps gauge",
            "# HELP fw_interface_up Interface operational link state (1=up, 0=down).",
            "# TYPE fw_interface_up gauge",
        ])
        for iface in ifaces:
            name = _escape_label(iface.get("name", ""))
            role = _escape_label(iface.get("role") or "UNASSIGNED")
            labels = f'interface="{name}",role="{role}"'
            up = 1 if str(iface.get("status") or "").lower() == "up" else 0
            lines.append(f"fw_interface_rx_bytes_total{{{labels}}} {int(iface.get('rx_bytes') or 0)}")
            lines.append(f"fw_interface_tx_bytes_total{{{labels}}} {int(iface.get('tx_bytes') or 0)}")
            lines.append(f"fw_interface_rx_packets_total{{{labels}}} {int(iface.get('rx_packets') or 0)}")
            lines.append(f"fw_interface_tx_packets_total{{{labels}}} {int(iface.get('tx_packets') or 0)}")
            lines.append(f"fw_interface_rx_bps{{{labels}}} {int(iface.get('rx_bps') or 0)}")
            lines.append(f"fw_interface_tx_bps{{{labels}}} {int(iface.get('tx_bps') or 0)}")
            lines.append(f"fw_interface_up{{{labels}}} {up}")

    # nftables O(1) set element counts
    sets_counts = snapshot.get("nft_sets") or []
    if sets_counts:
        lines.extend([
            "# HELP fw_nft_set_elements Active element count in nftables O(1) sets.",
            "# TYPE fw_nft_set_elements gauge",
        ])
        for s in sets_counts:
            sname = _escape_label(s.get("name", ""))
            tbl = _escape_label(s.get("table", "filter"))
            lines.append(f'fw_nft_set_elements{{set="{sname}",table="{tbl}"}} {int(s.get("count") or 0)}')

    # Core security engine health
    services = snapshot.get("services") or {}
    if isinstance(services, list):
        svc_pairs = [(str(s.get("unit") or s.get("name") or ""), str(s.get("state") or "")) for s in services]
    elif isinstance(services, dict):
        svc_pairs = [(str(k), str(v)) for k, v in services.items()]
    else:
        svc_pairs = []

    if svc_pairs:
        lines.extend([
            "# HELP fw_service_up Core NGFW engine systemd service state (1=active, 0=other).",
            "# TYPE fw_service_up gauge",
        ])
        for unit, state in svc_pairs:
            if not unit:
                continue
            val = 1 if state.lower() == "active" else 0
            lines.append(f'fw_service_up{{service="{_escape_label(unit)}"}} {val}')

    return "\n".join(lines) + "\n"
