"""Privileged FW v8.0 engine daemon (root, Unix Domain Socket, SO_PEERCRED, Ring-Buffer)."""

from __future__ import annotations

import asyncio
import grp
import json
import logging
import os
import pwd
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings, load_settings
from .engine_protocol import (
    ALLOWED_PACKAGES,
    DEFAULT_ENGINE_SOCKET,
    ESSENTIAL_PACKAGES,
    MAX_RPC_MESSAGE_BYTES,
    RpcResponse,
    validate_rpc_request,
)
from .network_manager import NetworkManager
from .nftables_manager import NftablesError, NftablesManager, parse_nft_json_table
from .packages_manager import FIREWALL_PACKAGES, detect_cpu_sse42, parse_dpkg_query_output
from .packet_capture import run_packet_capture as exec_tcpdump_capture
from .models import PacketCaptureRequest, StaticRouteCreate
from .traffic_monitor import parse_proc_net_dev
from .ndpi_manager import _run_ndpi_scan_direct
from .soar_engine import SoarEngine
from .ztna_manager import (
    generate_internal_ca_direct,
    get_ca_info_direct,
    init_ssl_db_direct,
    test_ldap_connection_direct,
    write_ldap_secret_direct,
)
from .xdp_manager import (
    XDP_PROG_PIN,
    apply_xdp_direct,
    build_xdp_object,
    detach_xdp_direct,
    detect_xdp_toolchain,
    read_xdp_stats_direct,
    sync_xdp_maps_direct,
    update_xdp_entry_direct,
)

LOG = logging.getLogger("fw.engine")

MONITORED_SERVICES = ("suricata", "crowdsec", "zeek", "dnsmasq", "squid")
DNSMASQ_DIR = Path("/etc/dnsmasq.d")
DNSMASQ_MAIN = Path("/etc/dnsmasq.conf")
SQUID_CONF = Path("/etc/squid/squid.conf")
SQUID_SNI_PEM = Path("/etc/fw/squid-sni.pem")
SURICATA_DIR = Path("/etc/suricata")
CROWDSEC_ACQUIS = Path("/etc/crowdsec/acquis.d/fw-ngfw.yaml")
WIREGUARD_DIR = Path("/etc/wireguard")
ZONES_IFACES_FILE = Path("/etc/network/interfaces.d/99-fw-zones")
VLANS_IFACES_FILE = Path("/etc/network/interfaces.d/99-fw-vlans")
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)


def _resolve_uid_gid(user: str, group: str) -> tuple[Optional[int], Optional[int]]:
    uid: Optional[int] = None
    gid: Optional[int] = None
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        pass
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        pass
    return uid, gid


def read_peer_credentials(sock: socket.socket) -> Optional[tuple[int, int, int]]:
    """Read Linux SO_PEERCRED (pid, uid, gid) from a connected AF_UNIX socket."""
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", creds)
        return int(pid), int(uid), int(gid)
    except OSError:
        return None


def is_peer_authorized(
    creds: Optional[tuple[int, int, int]],
    allowed_uids: set[int],
    allowed_gids: set[int],
) -> bool:
    """Allow root (uid 0) or strictly matching (uid in allowed_uids and gid in allowed_gids)."""
    if creds is None:
        return False
    _pid, uid, gid = creds
    if uid == 0:
        return True
    return uid in allowed_uids and gid in allowed_gids


class TelemetryRingBuffer:
    """In-memory 2s/30min ring buffer (900 samples) with batched 60s SQLite persistence."""

    def __init__(
        self,
        settings: Settings,
        nft: NftablesManager,
        max_samples: int = 900,
        interval_sec: float = 2.0,
        flush_interval_sec: float = 60.0,
        db_path: Optional[Path] = None,
    ):
        self.settings = settings
        self.nft = nft
        self.max_samples = max_samples
        self.interval_sec = interval_sec
        self.flush_interval_sec = flush_interval_sec
        self.db_path = db_path or (settings.data_dir / "metrics.db")

        self._lock = threading.RLock()
        self._ring: deque[dict[str, Any]] = deque(maxlen=max_samples)
        self._iface_history: dict[str, deque[dict[str, Any]]] = {}
        self._pending_sql: list[tuple[float, float, float, float, float, int, int]] = []
        self._prev_net: dict[str, dict[str, int]] = {}
        self._prev_cpu: Optional[tuple[int, int]] = None
        self._last_mono: Optional[float] = None
        self._last_flush_mono: float = time.monotonic()
        self._last_slow_mono: float = 0.0
        self._cached_sets: list[dict[str, Any]] = []
        self._cached_services: dict[str, str] = {}
        self._cached_xdp: dict[str, Any] = {
            "available": False,
            "pinned": False,
            "attached": {},
            "total_drops": 0,
            "drop_bytes": 0,
            "drop_pps": 0,
            "counters": {},
            "map_entries": {"whitelist_lpm": 0, "blacklist_hash": 0, "blacklist_lpm": 0},
        }
        self._prev_xdp_drops: Optional[int] = None
        self._prev_xdp_mono: Optional[float] = None
        self._latest_snapshot: dict[str, Any] = {}
        self._since: str = datetime.now(timezone.utc).isoformat()
        self._session_base: dict[str, dict[str, int]] = {}
        self._init_db()

    def _init_db(self) -> None:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(str(self.db_path), timeout=5) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS telemetry_samples (
                        ts REAL PRIMARY KEY,
                        cpu_pct REAL NOT NULL,
                        ram_pct REAL NOT NULL,
                        disk_pct REAL NOT NULL,
                        conntrack_pct REAL NOT NULL,
                        wan_rx_bps INTEGER NOT NULL,
                        wan_tx_bps INTEGER NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_tel_ts ON telemetry_samples(ts)")
                conn.commit()
        except sqlite3.Error as exc:
            LOG.warning("SQLite metrics init failed: %s", exc)

    def _read_cpu_pct(self) -> float:
        try:
            first = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()
            vals = [int(x) for x in first[1:8]]
            total = sum(vals)
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        except (OSError, IndexError, ValueError):
            return 0.0
        if self._prev_cpu is None:
            self._prev_cpu = (total, idle)
            return 0.0
        prev_total, prev_idle = self._prev_cpu
        self._prev_cpu = (total, idle)
        dt = total - prev_total
        di = idle - prev_idle
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, ((dt - di) / dt) * 100.0)), 1)

    def _read_memory(self) -> dict[str, Any]:
        info: dict[str, int] = {}
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    info[parts[0].rstrip(":")] = int(parts[1]) * 1024
        except OSError:
            return {"total_bytes": 0, "used_bytes": 0, "pct": 0.0}
        total = info.get("MemTotal", 0)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        used = max(0, total - avail)
        pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
        return {"total_bytes": total, "used_bytes": used, "available_bytes": avail, "pct": pct}

    def _read_disk(self) -> dict[str, Any]:
        try:
            usage = shutil.disk_usage("/")
            pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
            return {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free, "pct": pct}
        except OSError:
            return {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "pct": 0.0}

    def _read_conntrack(self) -> dict[str, Any]:
        try:
            cnt = int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text(encoding="utf-8").strip())
            mx = int(Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text(encoding="utf-8").strip())
            pct = round((cnt / mx) * 100.0, 1) if mx > 0 else 0.0
            return {"available": True, "count": cnt, "max": mx, "pct": pct}
        except (OSError, ValueError):
            return {"available": False, "count": 0, "max": 0, "pct": 0.0}

    def _read_roles_map(self) -> dict[str, str]:
        roles: dict[str, str] = {}
        zfile = self.settings.data_dir / "interfaces.json"
        if zfile.exists():
            try:
                data = json.loads(zfile.read_text(encoding="utf-8"))
                for p in data.get("ports") or []:
                    if p.get("interface"):
                        roles[str(p["interface"])] = str(p.get("role") or "")
            except (OSError, json.JSONDecodeError):
                pass
        return roles

    def _read_operstate(self, iface: str) -> str:
        try:
            st = (Path("/sys/class/net") / iface / "operstate").read_text(encoding="utf-8").strip().lower()
            return "up" if st == "up" else "down"
        except OSError:
            return "unknown"

    def _refresh_slow_metrics(self) -> None:
        # Refresh nftables O(1) set counts every 10s
        sets_out: list[dict[str, Any]] = []
        try:
            parsed = self.nft.list_table("filter")
            for s in parsed.get("sets") or []:
                sets_out.append({
                    "name": s["name"],
                    "table": "filter",
                    "count": int(s.get("count") or 0),
                })
        except NftablesError:
            pass
        self._cached_sets = sets_out

        # Refresh monitored systemd unit states every 10s
        svc_map: dict[str, str] = {}
        if shutil.which("systemctl"):
            for unit in MONITORED_SERVICES:
                try:
                    res = subprocess.run(
                        ["systemctl", "is-active", unit],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    svc_map[unit] = (res.stdout or res.stderr or "inactive").strip() or "inactive"
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    svc_map[unit] = "unknown"
        else:
            for unit in MONITORED_SERVICES:
                svc_map[unit] = "unknown"
        self._cached_services = svc_map

        # Refresh eBPF/XDP counters & map sizes only when pinned (zero overhead when disabled)
        if XDP_PROG_PIN.exists():
            try:
                xst = read_xdp_stats_direct()
                now_m = time.monotonic()
                drops = int(xst.get("total_drops") or 0)
                drop_pps = 0
                if self._prev_xdp_drops is not None and self._prev_xdp_mono is not None:
                    dt_x = now_m - self._prev_xdp_mono
                    if dt_x >= 0.5:
                        drop_pps = int(round(max(0, drops - self._prev_xdp_drops) / dt_x))
                self._prev_xdp_drops = drops
                self._prev_xdp_mono = now_m
                xst["drop_pps"] = drop_pps
                self._cached_xdp = xst
            except Exception:
                pass
        else:
            self._prev_xdp_drops = None
            self._prev_xdp_mono = None
            self._cached_xdp = {
                "available": False,
                "pinned": False,
                "attached": {},
                "total_drops": 0,
                "drop_bytes": 0,
                "drop_pps": 0,
                "counters": {},
                "map_entries": {"whitelist_lpm": 0, "blacklist_hash": 0, "blacklist_lpm": 0},
            }

    def sample_once(self, force_slow: bool = False) -> dict[str, Any]:
        """Collect one lightweight kernel telemetry sample into the in-memory Ring-Buffer."""
        now_wall = time.time()
        now_mono = time.monotonic()
        ts_iso = datetime.now(timezone.utc).isoformat()

        if force_slow or (now_mono - self._last_slow_mono) >= 10.0:
            self._refresh_slow_metrics()
            self._last_slow_mono = now_mono

        cpu_pct = self._read_cpu_pct()
        mem = self._read_memory()
        disk = self._read_disk()
        ct = self._read_conntrack()
        roles = self._read_roles_map()

        raw_dev = ""
        try:
            raw_dev = Path("/proc/net/dev").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass
        dev_stats = parse_proc_net_dev(raw_dev)

        with self._lock:
            dt = (now_mono - self._last_mono) if self._last_mono is not None else 0.0
            self._last_mono = now_mono
            ifaces_out: list[dict[str, Any]] = []
            wan_rx_bps = 0
            wan_tx_bps = 0

            for name, cur in sorted(dev_stats.items()):
                if name not in self._session_base:
                    self._session_base[name] = dict(cur)
                prev = self._prev_net.get(name)
                rx_bps = 0
                tx_bps = 0
                if prev is not None and dt >= 0.25:
                    d_rx = max(0, cur["rx_bytes"] - prev["rx_bytes"])
                    d_tx = max(0, cur["tx_bytes"] - prev["tx_bytes"])
                    rx_bps = int(round((d_rx * 8) / dt))
                    tx_bps = int(round((d_tx * 8) / dt))
                self._prev_net[name] = dict(cur)

                role = roles.get(name, "")
                if role in ("WAN1", "WAN2"):
                    wan_rx_bps += rx_bps
                    wan_tx_bps += tx_bps

                entry = {
                    "name": name,
                    "role": role or None,
                    "status": self._read_operstate(name),
                    "rx_bytes": cur["rx_bytes"],
                    "tx_bytes": cur["tx_bytes"],
                    "rx_packets": cur["rx_packets"],
                    "tx_packets": cur["tx_packets"],
                    "rx_errors": cur["rx_errors"],
                    "tx_errors": cur["tx_errors"],
                    "rx_drops": cur["rx_drops"],
                    "tx_drops": cur["tx_drops"],
                    "rx_bps": rx_bps,
                    "tx_bps": tx_bps,
                }
                ifaces_out.append(entry)
                dq = self._iface_history.setdefault(name, deque(maxlen=self.max_samples))
                dq.append({"ts": now_wall, "rx_bps": rx_bps, "tx_bps": tx_bps})

            health = {
                "timestamp": ts_iso,
                "cpu_pct": cpu_pct,
                "memory": mem,
                "disk": disk,
                "conntrack": ct,
            }
            xdp_snap = dict(self._cached_xdp)
            sample_doc = {
                "ts": now_wall,
                "timestamp": ts_iso,
                "cpu_pct": cpu_pct,
                "ram_pct": mem["pct"],
                "disk_pct": disk["pct"],
                "conntrack_pct": ct["pct"],
                "wan_rx_bps": wan_rx_bps,
                "wan_tx_bps": wan_tx_bps,
                "xdp_drop_pps": int(xdp_snap.get("drop_pps") or 0),
            }
            self._ring.append(sample_doc)
            self._pending_sql.append((
                now_wall,
                cpu_pct,
                float(mem["pct"]),
                float(disk["pct"]),
                float(ct["pct"]),
                wan_rx_bps,
                wan_tx_bps,
            ))
            self._latest_snapshot = {
                "since": self._since,
                "sampled_at": ts_iso,
                "samples_in_buffer": len(self._ring),
                "max_samples": self.max_samples,
                "interval_sec": self.interval_sec,
                "health": health,
                "interfaces": ifaces_out,
                "nft_sets": list(self._cached_sets),
                "services": dict(self._cached_services),
                "xdp": xdp_snap,
                "wan_rx_bps": wan_rx_bps,
                "wan_tx_bps": wan_tx_bps,
            }

            if (now_mono - self._last_flush_mono) >= self.flush_interval_sec:
                self.flush_sqlite()
                self._last_flush_mono = now_mono

            return dict(self._latest_snapshot)

    def flush_sqlite(self) -> int:
        with self._lock:
            if not self._pending_sql:
                return 0
            # Aggregate batch into one averaged row per flush cycle (or keep compact rows)
            batch = list(self._pending_sql)
            self._pending_sql.clear()
        try:
            cutoff = time.time() - (7 * 86400)
            with sqlite3.connect(str(self.db_path), timeout=5) as conn:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO telemetry_samples
                    (ts, cpu_pct, ram_pct, disk_pct, conntrack_pct, wan_rx_bps, wan_tx_bps)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    batch[:: max(1, len(batch) // 6)] if len(batch) > 6 else batch,
                )
                conn.execute("DELETE FROM telemetry_samples WHERE ts < ?", (cutoff,))
                conn.commit()
            return len(batch)
        except sqlite3.Error as exc:
            LOG.warning("SQLite metrics flush failed: %s", exc)
            return 0

    def get_snapshot(self, window_seconds: int = 300) -> dict[str, Any]:
        with self._lock:
            if not self._latest_snapshot:
                self.sample_once(force_slow=True)
            cutoff = time.time() - max(10, min(1800, int(window_seconds)))
            points = [p for p in self._ring if p["ts"] >= cutoff]
            iface_pts = {
                name: [pt for pt in dq if pt["ts"] >= cutoff]
                for name, dq in self._iface_history.items()
            }
            snap = dict(self._latest_snapshot)
            snap["points"] = points
            snap["interface_points"] = iface_pts
            return snap

    def get_history(self, hours: int = 24) -> dict[str, Any]:
        cutoff = time.time() - (max(1, min(168, int(hours))) * 3600)
        rows: list[dict[str, Any]] = []
        try:
            with sqlite3.connect(str(self.db_path), timeout=5) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.execute(
                    "SELECT ts, cpu_pct, ram_pct, disk_pct, conntrack_pct, wan_rx_bps, wan_tx_bps "
                    "FROM telemetry_samples WHERE ts >= ? ORDER BY ts ASC LIMIT 2000",
                    (cutoff,),
                )
                for r in cur.fetchall():
                    rows.append({
                        "ts": r["ts"],
                        "cpu_pct": r["cpu_pct"],
                        "ram_pct": r["ram_pct"],
                        "disk_pct": r["disk_pct"],
                        "conntrack_pct": r["conntrack_pct"],
                        "wan_rx_bps": r["wan_rx_bps"],
                        "wan_tx_bps": r["wan_tx_bps"],
                    })
        except sqlite3.Error:
            pass
        if not rows:
            with self._lock:
                rows = [p for p in self._ring if p["ts"] >= cutoff]
        return {"hours": hours, "samples": rows}

    def reset_traffic(self) -> dict[str, Any]:
        with self._lock:
            self._ring.clear()
            self._iface_history.clear()
            self._session_base.clear()
            self._since = datetime.now(timezone.utc).isoformat()
        return {"reset": True, "since": self._since}


class EngineDaemon:
    """Privileged JSON-RPC execution engine bound to /run/fw/engine.sock."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        socket_path: Optional[Path] = None,
        allowed_user: str = "fw-ui",
        allowed_group: str = "fw-ui",
        allowed_uids: Optional[set[int]] = None,
        allowed_gids: Optional[set[int]] = None,
        enable_background_loops: bool = True,
    ):
        self.settings = settings or load_settings()
        self.socket_path = Path(socket_path or self.settings.engine_socket_path or DEFAULT_ENGINE_SOCKET)
        self.net = NetworkManager(self.settings)
        self.nft = NftablesManager(self.settings, self.net)
        self.telemetry = TelemetryRingBuffer(self.settings, self.nft)
        self.soar = SoarEngine(self.settings, self.nft)
        self.enable_background_loops = enable_background_loops

        if allowed_uids is not None and allowed_gids is not None:
            self.allowed_uids = set(allowed_uids)
            self.allowed_gids = set(allowed_gids)
        else:
            uid, gid = _resolve_uid_gid(allowed_user, allowed_group)
            self.allowed_uids = {uid} if uid is not None else set()
            self.allowed_gids = {gid} if gid is not None else set()

        self._started_at = time.time()
        self._watchdog_events: deque[dict[str, Any]] = deque(maxlen=100)
        self._pkg_lock = threading.Lock()
        self._pkg_job: dict[str, Any] = {
            "running": False,
            "action": None,
            "package": None,
            "started_at": None,
            "finished_at": None,
            "ok": None,
            "log": [],
        }

        self._handlers = {
            "engine_ping": self._h_ping,
            "get_system_info": self._h_get_system_info,
            "get_nft_version": self._h_get_nft_version,
            "set_ip_forward": self._h_set_ip_forward,
            "apply_nft_ruleset": self._h_apply_nft_ruleset,
            "list_nft_table_json": self._h_list_nft_table_json,
            "list_nft_table_text": self._h_list_nft_table_text,
            "list_nft_chain_json": self._h_list_nft_chain_json,
            "update_nft_set": self._h_update_nft_set,
            "reset_nft_counters": self._h_reset_nft_counters,
            "list_interfaces": self._h_list_interfaces,
            "list_routes": self._h_list_routes,
            "manage_route": self._h_manage_route,
            "apply_ecmp_route": self._h_apply_ecmp_route,
            "list_conntrack": self._h_list_conntrack,
            "list_arp_neigh": self._h_list_arp_neigh,
            "get_kernel_logs": self._h_get_kernel_logs,
            "apply_zones_config": self._h_apply_zones_config,
            "apply_vlans_config": self._h_apply_vlans_config,
            "apply_qos_tc": self._h_apply_qos_tc,
            "wg_gen_keypair": self._h_wg_gen_keypair,
            "apply_wireguard_config": self._h_apply_wireguard_config,
            "wg_status": self._h_wg_status,
            "service_status": self._h_service_status,
            "restart_service": self._h_restart_service,
            "service_enable_disable": self._h_service_enable_disable,
            "write_dnsmasq_dropin": self._h_write_dnsmasq_dropin,
            "dnsmasq_test": self._h_dnsmasq_test,
            "write_squid_config": self._h_write_squid_config,
            "squid_action": self._h_squid_action,
            "htpasswd_hash": self._h_htpasswd_hash,
            "ensure_sni_cert": self._h_ensure_sni_cert,
            "write_suricata_rules": self._h_write_suricata_rules,
            "suricata_action": self._h_suricata_action,
            "ethtool_inspect": self._h_ethtool_inspect,
            "write_crowdsec_acquis": self._h_write_crowdsec_acquis,
            "cscli_action": self._h_cscli_action,
            "write_zeek_config": self._h_write_zeek_config,
            "run_diagnostic_ping": self._h_diag_ping,
            "run_diagnostic_traceroute": self._h_diag_traceroute,
            "run_diagnostic_dns": self._h_diag_dns,
            "run_packet_capture": self._h_packet_capture,
            "packages_status": self._h_packages_status,
            "package_install": self._h_package_install,
            "package_remove": self._h_package_remove,
            "package_job_status": self._h_package_job_status,
            "xdp_status": self._h_xdp_status,
            "xdp_build": self._h_xdp_build,
            "xdp_apply": self._h_xdp_apply,
            "xdp_detach": self._h_xdp_detach,
            "xdp_sync_maps": self._h_xdp_sync_maps,
            "xdp_update_entry": self._h_xdp_update_entry,
            "xdp_read_stats": self._h_xdp_read_stats,
            "soar_status": self._h_soar_status,
            "soar_release_quarantine": self._h_soar_release_quarantine,
            "soar_release_ban": self._h_soar_release_ban,
            "soar_clear_incidents": self._h_soar_clear_incidents,
            "soar_simulate": self._h_soar_simulate,
            "ndpi_scan": self._h_ndpi_scan,
            "write_ztna_ldap_secret": self._h_write_ztna_ldap_secret,
            "ztna_ldap_test": self._h_ztna_ldap_test,
            "ssl_ca_generate": self._h_ssl_ca_generate,
            "ssl_ca_info": self._h_ssl_ca_info,
            "init_ssl_db": self._h_init_ssl_db,
            "get_telemetry_snapshot": self._h_telemetry_snapshot,
            "get_telemetry_history": self._h_telemetry_history,
            "reset_traffic_history": self._h_reset_traffic_history,
            "get_watchdog_events": self._h_watchdog_events,
        }

    # --- Low-level safe exec (shell=False always) ---

    def _run(
        self,
        args: list[str],
        stdin_text: Optional[str] = None,
        timeout: int = 20,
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
        except FileNotFoundError as exc:
            return subprocess.CompletedProcess(args=args, returncode=127, stdout="", stderr=f"Comando não encontrado: {args[0]}")
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(args=args, returncode=124, stdout="", stderr=f"Tempo limite excedido: {args[0]}")

    def _audit(self, actor: str, action: str, details: str, status: str = "ok") -> None:
        self.nft.log_audit(actor, f"rpc:{action}", details, status=status)

    # --- Dispatch ---

    def dispatch(self, raw_payload: dict[str, Any]) -> RpcResponse:
        req_id = str(raw_payload.get("id") or "unknown") if isinstance(raw_payload, dict) else "unknown"
        try:
            req, params = validate_rpc_request(raw_payload)
        except Exception as exc:
            return RpcResponse(id=req_id, ok=False, error={"code": "VALIDATION_ERROR", "message": str(exc)})

        handler = self._handlers.get(req.action)
        if handler is None:
            return RpcResponse(id=req.id, ok=False, error={"code": "FORBIDDEN_ACTION", "message": f"Ação bloqueada: {req.action}"})

        try:
            result = handler(params, req.actor)
            return RpcResponse(id=req.id, ok=True, result=result)
        except (NftablesError, ValueError) as exc:
            return RpcResponse(id=req.id, ok=False, error={"code": "ACTION_ERROR", "message": str(exc)})
        except Exception as exc:
            LOG.exception("RPC action '%s' failed", req.action)
            return RpcResponse(id=req.id, ok=False, error={"code": "INTERNAL_ERROR", "message": str(exc)})

    # --- Handlers ---

    def _h_ping(self, _p: Any, _actor: str) -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "8.0.0",
            "phase": 2,
            "pid": os.getpid(),
            "uptime_seconds": int(time.time() - self._started_at),
            "socket": str(self.socket_path),
            "allowed_packages_count": len(ALLOWED_PACKAGES),
        }

    def _h_get_system_info(self, _p: Any, _actor: str) -> dict[str, Any]:
        return self.net.get_system_info()

    def _h_get_nft_version(self, _p: Any, _actor: str) -> dict[str, Any]:
        return {"version": self.nft.get_version()}

    def _h_set_ip_forward(self, p: Any, actor: str) -> dict[str, Any]:
        val = self.net.set_ip_forward(bool(p.enabled))
        self._audit(actor, "set_ip_forward", f"ip_forward={val}")
        return {"ip_forward": val}

    def _h_apply_nft_ruleset(self, p: Any, actor: str) -> dict[str, Any]:
        # Always dry-run verify when applying non-trivial scripts
        out = self.nft.apply_nft_script(p.script, dry_run=bool(p.dry_run), timeout=int(p.timeout))
        if not p.dry_run:
            self._audit(actor, "apply_nft_ruleset", f"{len(p.script)} bytes aplicados atomicamente")
        return {"output": out}

    def _h_list_nft_table_json(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.nft._list_table_json(p.table)

    def _h_list_nft_table_text(self, p: Any, _actor: str) -> dict[str, Any]:
        tname = f"fw_{p.table}"
        out = self.nft._exec_nft(["list", "table", "inet", tname])
        return {"text": out}

    def _h_list_nft_chain_json(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.nft.list_chain_json(p.table, p.chain)

    def _h_update_nft_set(self, p: Any, actor: str) -> dict[str, Any]:
        if p.op == "add":
            if not p.element:
                raise ValueError("Elemento obrigatório para op=add.")
            self.nft.add_set_element(p.set_name, p.element, timeout=p.timeout, logical_table=p.table)
            self._audit(actor, "update_nft_set", f"@{p.set_name} += {p.element}")
            return {"applied": True, "op": "add", "count": 1}
        if p.op == "delete":
            if not p.element:
                raise ValueError("Elemento obrigatório para op=delete.")
            self.nft.delete_set_element(p.set_name, p.element, logical_table=p.table)
            self._audit(actor, "update_nft_set", f"@{p.set_name} -= {p.element}")
            return {"applied": True, "op": "delete", "count": 1}
        count = self.nft.sync_set_atomic(p.table, p.set_name, p.elements or [])
        self._audit(actor, "update_nft_set", f"@{p.set_name} sync ({count} elementos)")
        return {"applied": True, "op": "sync", "count": count}

    def _h_reset_nft_counters(self, p: Any, actor: str) -> dict[str, Any]:
        self.nft.zero_counters(p.table, p.chain, actor=actor)
        return {"reset": True}

    def _h_list_interfaces(self, _p: Any, _actor: str) -> list[dict[str, Any]]:
        return self.net.get_interfaces()

    def _h_list_routes(self, _p: Any, _actor: str) -> list[dict[str, Any]]:
        return self.net.get_routes()

    def _h_manage_route(self, p: Any, actor: str) -> dict[str, Any]:
        if p.op == "replace":
            cmd = [self.settings.ip_bin, "route", "replace", p.destination]
            if p.gateway:
                cmd.extend(["via", p.gateway])
            if p.device:
                cmd.extend(["dev", p.device])
            if p.metric is not None:
                cmd.extend(["metric", str(int(p.metric))])
            if p.table is not None:
                cmd.extend(["table", str(int(p.table))])
        else:
            cmd = [self.settings.ip_bin, "route", "del", p.destination]
            if p.gateway:
                cmd.extend(["via", p.gateway])
            if p.device:
                cmd.extend(["dev", p.device])
            if p.table is not None:
                cmd.extend(["table", str(int(p.table))])
        res = self._run(cmd)
        if res.returncode != 0:
            raise ValueError(res.stderr.strip() or "Falha ao atualizar rota.")
        self._audit(actor, "manage_route", " ".join(cmd))
        return {"ok": True}

    def _h_apply_ecmp_route(self, p: Any, actor: str) -> dict[str, Any]:
        cmd = [self.settings.ip_bin, "route", "replace", "default"]
        for nh in p.nexthops:
            gw = str(nh.get("gateway") or "").strip()
            dev = str(nh.get("interface") or "").strip()
            weight = max(1, min(100, int(nh.get("weight") or 1)))
            if gw and dev:
                cmd.extend(["nexthop", "via", gw, "dev", dev, "weight", str(weight)])
        res = self._run(cmd)
        if res.returncode != 0:
            raise ValueError(res.stderr.strip() or "Falha ao aplicar rota ECMP.")
        self._audit(actor, "apply_ecmp_route", " ".join(cmd))
        return {"ok": True, "command": " ".join(cmd)}

    def _h_list_conntrack(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.net.get_connections(limit=int(p.limit))

    def _h_list_arp_neigh(self, _p: Any, _actor: str) -> dict[str, Any]:
        res = self._run([self.settings.ip_bin, "-j", "neigh", "show"])
        if res.returncode != 0:
            return {"entries": []}
        try:
            return {"entries": json.loads(res.stdout or "[]")}
        except json.JSONDecodeError:
            return {"entries": []}

    def _h_get_kernel_logs(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.net.get_kernel_logs(limit=int(p.limit))

    def _h_apply_zones_config(self, p: Any, actor: str) -> dict[str, Any]:
        ZONES_IFACES_FILE.parent.mkdir(parents=True, exist_ok=True)
        ZONES_IFACES_FILE.write_text(p.rendered_text, encoding="utf-8")
        self._audit(actor, "apply_zones_config", str(ZONES_IFACES_FILE))
        return {"written": str(ZONES_IFACES_FILE)}

    def _h_apply_vlans_config(self, p: Any, actor: str) -> dict[str, Any]:
        notes: list[str] = []
        if p.load_8021q:
            Path("/etc/modules-load.d/fw-vlan.conf").write_text("8021q\n", encoding="utf-8")
            self._run(["modprobe", "8021q"], timeout=5)
        VLANS_IFACES_FILE.parent.mkdir(parents=True, exist_ok=True)
        VLANS_IFACES_FILE.write_text(p.rendered_text, encoding="utf-8")
        notes.append(f"Arquivo atualizado: {VLANS_IFACES_FILE}")
        for ifname in p.remove_ifaces:
            self._run([self.settings.ip_bin, "link", "del", ifname], timeout=6)
        for v in p.ensure_ifaces:
            parent = str(v.get("parent_interface") or "")
            vid = int(v.get("vlan_id") or 0)
            ifname = str(v.get("ifname") or "")
            addr = str(v.get("address") or "")
            if parent and ifname and 1 <= vid <= 4094:
                self._run([self.settings.ip_bin, "link", "add", "link", parent, "name", ifname, "type", "vlan", "id", str(vid)], timeout=6)
                if addr:
                    self._run([self.settings.ip_bin, "addr", "replace", addr, "dev", ifname], timeout=6)
                self._run([self.settings.ip_bin, "link", "set", ifname, "up"], timeout=6)
                notes.append(f"VLAN ativa: {ifname}")
        self._audit(actor, "apply_vlans_config", f"{len(p.ensure_ifaces)} criadas, {len(p.remove_ifaces)} removidas")
        return {"notes": notes}

    def _h_apply_qos_tc(self, p: Any, actor: str) -> dict[str, Any]:
        executed = 0
        errors: list[str] = []
        for args in p.commands:
            if not args or args[0] not in ("qdisc", "class", "filter"):
                errors.append(f"Subcomando tc rejeitado: {args[:1]}")
                continue
            res = self._run(["tc", *args], timeout=10)
            if res.returncode == 0:
                executed += 1
            else:
                errors.append((res.stderr or res.stdout).strip()[:160])
        self._audit(actor, "apply_qos_tc", f"{executed} comandos tc executados")
        return {"executed": executed, "errors": errors}

    def _h_wg_gen_keypair(self, _p: Any, _actor: str) -> dict[str, Any]:
        priv = self._run(["wg", "genkey"], timeout=5)
        if priv.returncode != 0 or not priv.stdout.strip():
            raise ValueError("Falha ao gerar chave privada WireGuard.")
        priv_key = priv.stdout.strip()
        pub = self._run(["wg", "pubkey"], stdin_text=priv_key + "\n", timeout=5)
        if pub.returncode != 0 or not pub.stdout.strip():
            raise ValueError("Falha ao derivar chave pública WireGuard.")
        return {"private_key": priv_key, "public_key": pub.stdout.strip()}

    def _h_apply_wireguard_config(self, p: Any, actor: str) -> dict[str, Any]:
        WIREGUARD_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(WIREGUARD_DIR, 0o700)
        cfg_file = WIREGUARD_DIR / f"{p.interface}.conf"
        cfg_file.write_text(p.config_text, encoding="utf-8")
        os.chmod(cfg_file, 0o600)
        unit = f"wg-quick@{p.interface}"
        if p.enabled:
            self._run(["systemctl", "enable", unit], timeout=10)
            res = self._run(["systemctl", "restart", unit], timeout=15)
        else:
            res = self._run(["systemctl", "stop", unit], timeout=15)
            self._run(["systemctl", "disable", unit], timeout=10)
        self._audit(actor, "apply_wireguard_config", f"{p.interface} enabled={p.enabled}")
        return {"ok": res.returncode == 0, "output": (res.stdout + res.stderr).strip()[:500]}

    def _h_wg_status(self, p: Any, _actor: str) -> dict[str, Any]:
        res = self._run(["wg", "show", p.interface, "dump"], timeout=6)
        return {"ok": res.returncode == 0, "dump": res.stdout}

    def _h_service_status(self, p: Any, _actor: str) -> dict[str, Any]:
        res = self._run(["systemctl", "is-active", p.unit], timeout=5)
        return {"unit": p.unit, "state": (res.stdout or res.stderr or "inactive").strip() or "inactive"}

    def _h_restart_service(self, p: Any, actor: str) -> dict[str, Any]:
        res = self._run(["systemctl", "restart", p.unit], timeout=30)
        ok = res.returncode == 0
        self._audit(actor, "restart_service", f"{p.unit} -> {'ok' if ok else 'erro'}")
        return {"unit": p.unit, "ok": ok, "output": (res.stdout + res.stderr).strip()[:400]}

    def _h_service_enable_disable(self, p: Any, actor: str) -> dict[str, Any]:
        op = "enable" if p.enabled else "disable"
        res = self._run(["systemctl", op, p.unit], timeout=15)
        self._audit(actor, "service_enable_disable", f"{op} {p.unit}")
        return {"unit": p.unit, "ok": res.returncode == 0, "output": (res.stdout + res.stderr).strip()[:400]}

    def _h_write_dnsmasq_dropin(self, p: Any, actor: str) -> dict[str, Any]:
        target = DNSMASQ_DIR / p.filename
        DNSMASQ_DIR.mkdir(parents=True, exist_ok=True)
        if p.ensure_conf_dir and DNSMASQ_MAIN.exists():
            txt = DNSMASQ_MAIN.read_text(encoding="utf-8", errors="ignore")
            if "conf-dir=/etc/dnsmasq.d" not in txt:
                with DNSMASQ_MAIN.open("a", encoding="utf-8") as fh:
                    fh.write("\nconf-dir=/etc/dnsmasq.d/,*.conf\n")
        if p.delete_if_empty and not p.content.strip():
            if target.exists():
                target.unlink()
        else:
            tmp = target.with_suffix(".tmp")
            tmp.write_text(p.content, encoding="utf-8")
            os.chmod(tmp, 0o644)
            tmp.replace(target)

        notes: list[str] = []
        if p.validate_syntax and target.exists():
            tst = self._run(["dnsmasq", "--test", f"--conf-file={target}"], timeout=10)
            if tst.returncode != 0:
                raise ValueError(f"Erro na sintaxe dnsmasq ({p.filename}): {(tst.stderr or tst.stdout).strip()[:300]}")
            notes.append("Sintaxe dnsmasq validada.")
        if p.restart_service:
            self._run(["systemctl", "enable", "dnsmasq"], timeout=10)
            rst = self._run(["systemctl", "restart", "dnsmasq"], timeout=20)
            if rst.returncode != 0:
                raise ValueError(f"Falha ao reiniciar dnsmasq: {(rst.stderr or rst.stdout).strip()[:300]}")
            notes.append("dnsmasq reiniciado.")
        self._audit(actor, "write_dnsmasq_dropin", f"{p.filename} ({len(p.content)} bytes)")
        return {"ok": True, "path": str(target), "notes": notes}

    def _h_dnsmasq_test(self, p: Any, _actor: str) -> dict[str, Any]:
        cmd = ["dnsmasq", "--test"]
        if p.dropin_filename:
            cmd.append(f"--conf-file={DNSMASQ_DIR / p.dropin_filename}")
        res = self._run(cmd, timeout=10)
        return {"ok": res.returncode == 0, "output": (res.stdout + res.stderr).strip()[:500]}

    def _h_write_squid_config(self, p: Any, actor: str) -> dict[str, Any]:
        SQUID_CONF.parent.mkdir(parents=True, exist_ok=True)
        if p.ensure_ssl_db:
            init_ssl_db_direct()
        SQUID_CONF.write_text(p.content, encoding="utf-8")
        if p.validate_syntax:
            res = self._run(["squid", "-k", "parse", "-f", str(SQUID_CONF)], timeout=15)
            if res.returncode != 0:
                raise ValueError(f"Erro squid.conf: {(res.stderr or res.stdout).strip()[:400]}")
        self._audit(actor, "write_squid_config", f"{SQUID_CONF} atualizado")
        return {"ok": True}

    def _h_squid_action(self, p: Any, actor: str) -> dict[str, Any]:
        cmd_map = {
            "version": ["squid", "-v"],
            "parse": ["squid", "-k", "parse", "-f", str(SQUID_CONF)],
            "reconfigure": ["squid", "-k", "reconfigure"],
            "restart": ["systemctl", "restart", "squid"],
            "start": ["systemctl", "start", "squid"],
            "stop": ["systemctl", "stop", "squid"],
            "enable": ["systemctl", "enable", "squid"],
            "disable": ["systemctl", "disable", "squid"],
        }
        res = self._run(cmd_map[p.op], timeout=25)
        if p.op != "version":
            self._audit(actor, "squid_action", f"op={p.op} rc={res.returncode}")
        return {"ok": res.returncode == 0, "stdout": res.stdout, "stderr": res.stderr}

    def _h_htpasswd_hash(self, p: Any, _actor: str) -> dict[str, Any]:
        res = self._run(["htpasswd", "-nbB", p.username, p.password], timeout=8)
        if res.returncode != 0:
            raise ValueError((res.stderr or res.stdout).strip() or "Falha ao gerar hash htpasswd.")
        return {"line": res.stdout.strip()}

    def _h_ensure_sni_cert(self, p: Any, _actor: str) -> dict[str, Any]:
        if p.force or not SQUID_SNI_PEM.exists():
            res = self._run([
                "openssl", "req", "-new", "-x509", "-nodes", "-days", "3650",
                "-newkey", "rsa:2048",
                "-keyout", str(SQUID_SNI_PEM), "-out", str(SQUID_SNI_PEM),
                "-subj", "/CN=fw-sni-inspector",
            ], timeout=20)
            if res.returncode == 0 and SQUID_SNI_PEM.exists():
                try:
                    proxy_gid = grp.getgrnam("proxy").gr_gid
                    os.chown(SQUID_SNI_PEM, 0, proxy_gid)
                except (KeyError, OSError):
                    pass
                os.chmod(SQUID_SNI_PEM, 0o640)
            return {"ok": res.returncode == 0, "path": str(SQUID_SNI_PEM)}
        return {"ok": True, "path": str(SQUID_SNI_PEM), "existing": True}

    def _h_write_suricata_rules(self, p: Any, actor: str) -> dict[str, Any]:
        SURICATA_DIR.mkdir(parents=True, exist_ok=True)
        dest = SURICATA_DIR / p.filename
        dest.write_text(p.content, encoding="utf-8")
        self._audit(actor, "write_suricata_rules", f"{dest} ({len(p.content)} bytes)")
        return {"ok": True, "path": str(dest)}

    def _h_suricata_action(self, p: Any, actor: str) -> dict[str, Any]:
        if p.op == "version":
            res = self._run(["suricata", "-V"], timeout=6)
        elif p.op == "test_config":
            cfg_path = "/etc/suricata/suricata-fw.yaml" if Path("/etc/suricata/suricata-fw.yaml").exists() else "/etc/suricata/suricata.yaml"
            res = self._run(["suricata", "-T", "-c", cfg_path], timeout=40)
        elif p.op == "reload_rules":
            res = self._run(["systemctl", "reload", "suricata"], timeout=20)
        elif p.op == "update_rules":
            res = self._run(["suricata-update"], timeout=180)
        elif p.op in ("restart", "start", "stop", "enable", "disable"):
            res = self._run(["systemctl", p.op, "suricata"], timeout=30)
        else:
            raise ValueError(f"Operação Suricata inválida: {p.op}")
        if p.op != "version":
            self._audit(actor, "suricata_action", f"op={p.op} rc={res.returncode}")
        return {"ok": res.returncode == 0, "stdout": res.stdout[-4000:], "stderr": res.stderr[-2000:]}

    def _h_ethtool_inspect(self, p: Any, _actor: str) -> dict[str, Any]:
        if p.op == "disable_gro_lro":
            res = self._run(["ethtool", "-K", p.interface, "gro", "off", "lro", "off"], timeout=6)
        else:
            res = self._run(["ethtool", "-k", p.interface], timeout=6)
        return {"ok": res.returncode == 0, "output": (res.stdout + res.stderr).strip()[:4000]}

    def _h_write_crowdsec_acquis(self, p: Any, actor: str) -> dict[str, Any]:
        CROWDSEC_ACQUIS.parent.mkdir(parents=True, exist_ok=True)
        CROWDSEC_ACQUIS.write_text(p.content, encoding="utf-8")
        if p.restart_service:
            self._run(["systemctl", "restart", "crowdsec"], timeout=20)
        self._audit(actor, "write_crowdsec_acquis", str(CROWDSEC_ACQUIS))
        return {"ok": True, "path": str(CROWDSEC_ACQUIS)}

    def _h_cscli_action(self, p: Any, actor: str) -> dict[str, Any]:
        if p.op == "version":
            res = self._run(["cscli", "version"], timeout=6)
        elif p.op == "decisions_list":
            res = self._run(["cscli", "decisions", "list", "-o", "json"], timeout=10)
        elif p.op == "collections_list":
            res = self._run(["cscli", "collections", "list", "-o", "json"], timeout=10)
        elif p.op == "ban":
            if not p.ip:
                raise ValueError("IP obrigatório para ban.")
            cmd = ["cscli", "decisions", "add", "--ip", p.ip, "--duration", p.duration or "4h", "--reason", p.reason or "FW manual"]
            res = self._run(cmd, timeout=12)
            self._audit(actor, "cscli_ban", f"{p.ip} ({p.duration or '4h'})")
        elif p.op == "unban":
            if not p.ip:
                raise ValueError("IP obrigatório para unban.")
            res = self._run(["cscli", "decisions", "delete", "--ip", p.ip], timeout=12)
            self._audit(actor, "cscli_unban", p.ip)
        elif p.op == "hub_update":
            r1 = self._run(["cscli", "hub", "update"], timeout=60)
            r2 = self._run(["cscli", "hub", "upgrade"], timeout=60)
            self._audit(actor, "cscli_hub_update", "ok" if (r1.returncode == 0 and r2.returncode == 0) else "erro")
            return {"ok": r1.returncode == 0 and r2.returncode == 0, "stdout": (r1.stdout + "\n" + r2.stdout)[-3000:], "stderr": (r1.stderr + r2.stderr)[-1000:]}
        else:
            raise ValueError(f"Operação cscli inválida: {p.op}")
        return {"ok": res.returncode == 0, "stdout": res.stdout, "stderr": res.stderr}

    def _h_write_zeek_config(self, p: Any, actor: str) -> dict[str, Any]:
        zdir = Path("/opt/zeek/share/zeek/site")
        if zdir.exists():
            (zdir / "local-fw.zeek").write_text(p.content, encoding="utf-8")
        if p.node_cfg and Path("/opt/zeek/etc").exists():
            Path("/opt/zeek/etc/node.cfg").write_text(p.node_cfg, encoding="utf-8")
        if p.restart_service:
            self._run(["systemctl", "restart", "zeek"], timeout=20)
        self._audit(actor, "write_zeek_config", "local-fw.zeek atualizado")
        return {"ok": True}

    def _h_diag_ping(self, p: Any, _actor: str) -> dict[str, Any]:
        t0 = time.monotonic()
        cmd = ["ping", "-c", str(p.count), "-W", "2"]
        if p.interface:
            cmd.extend(["-I", p.interface])
        cmd.extend(["--", p.target])
        res = self._run(cmd, timeout=20)
        return {
            "ok": res.returncode == 0,
            "tool": "ping",
            "target": p.target,
            "output": (res.stdout + res.stderr).strip()[:6000],
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }

    def _h_diag_traceroute(self, p: Any, _actor: str) -> dict[str, Any]:
        t0 = time.monotonic()
        binary = shutil.which("traceroute") or shutil.which("tracepath")
        if not binary:
            return {"ok": False, "tool": "traceroute", "target": p.target, "output": "Instale 'traceroute' ou 'iputils-tracepath'.", "elapsed_ms": 0}
        res = self._run([binary, "-m", str(p.max_hops), "--", p.target], timeout=25)
        return {
            "ok": res.returncode == 0,
            "tool": "traceroute",
            "target": p.target,
            "output": (res.stdout + res.stderr).strip()[:6000],
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }

    def _h_diag_dns(self, p: Any, _actor: str) -> dict[str, Any]:
        t0 = time.monotonic()
        if shutil.which("dig"):
            res = self._run(["dig", "+short", "+time=3", "+tries=1", p.target], timeout=10)
            out = (res.stdout + res.stderr).strip()
            return {"ok": res.returncode == 0 and bool(out), "tool": "dns", "target": p.target, "output": out, "elapsed_ms": int((time.monotonic() - t0) * 1000)}
        try:
            infos = socket.getaddrinfo(p.target, None)
            ips = sorted({i[4][0] for i in infos})
            return {"ok": True, "tool": "dns", "target": p.target, "output": "\n".join(ips), "elapsed_ms": int((time.monotonic() - t0) * 1000)}
        except socket.gaierror as exc:
            return {"ok": False, "tool": "dns", "target": p.target, "output": str(exc), "elapsed_ms": int((time.monotonic() - t0) * 1000)}

    def _h_packet_capture(self, p: Any, actor: str) -> dict[str, Any]:
        req = PacketCaptureRequest(
            interface=p.interface,
            protocol=p.protocol,
            host=p.host,
            port=p.port,
            count=p.count,
            timeout_seconds=p.timeout_seconds,
        )
        self._audit(actor, "run_packet_capture", f"{req.interface} ({req.protocol}, c={req.count})")
        return exec_tcpdump_capture(req)

    # --- Immutable 29-package allowlist enforced directly in fw-engine ---

    def _h_packages_status(self, _p: Any, _actor: str) -> dict[str, Any]:
        res = self._run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n"], timeout=10)
        parsed = parse_dpkg_query_output(res.stdout if res.returncode == 0 else "")
        return {
            "dpkg": parsed,
            "has_sse42": detect_cpu_sse42(),
            "has_apt": bool(shutil.which("apt-get")),
        }

    def _start_pkg_job(self, action: str, pkg_name: str, actor: str) -> dict[str, Any]:
        # Double-check immutable allowlist independently of schema validation
        if pkg_name not in ALLOWED_PACKAGES:
            raise ValueError(f"Pacote fora da allowlist imutável do fw-engine: {pkg_name!r}")
        if action == "remove" and pkg_name in ESSENTIAL_PACKAGES:
            raise ValueError(f"Pacote essencial não pode ser removido: {pkg_name!r}")
        meta = next((m for m in FIREWALL_PACKAGES if m["name"] == pkg_name), None)
        if action == "install" and meta and meta.get("requires_sse42") and not detect_cpu_sse42():
            raise ValueError(f"'{pkg_name}' requer instrução SSE4.2 na CPU.")

        with self._pkg_lock:
            if self._pkg_job.get("running"):
                raise ValueError("Já existe uma operação apt-get em andamento.")
            self._pkg_job = {
                "running": True,
                "action": action,
                "package": pkg_name,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "ok": None,
                "log": [f"[fw-engine] Iniciando {action} para '{pkg_name}' (allowlist verificada)..."],
            }

        def _worker() -> None:
            env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
            if action == "install":
                cmd = ["apt-get", "install", "-y", "--no-install-recommends", "--", pkg_name]
            else:
                cmd = ["apt-get", "remove", "-y", "--", pkg_name]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    env=env,
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    with self._pkg_lock:
                        self._pkg_job["log"].append(line.rstrip()[:300])
                        if len(self._pkg_job["log"]) > 200:
                            self._pkg_job["log"] = self._pkg_job["log"][-200:]
                rc = proc.wait(timeout=300)
                ok = rc == 0
            except Exception as exc:
                ok = False
                with self._pkg_lock:
                    self._pkg_job["log"].append(f"[ERRO] {exc}")
            with self._pkg_lock:
                self._pkg_job["running"] = False
                self._pkg_job["ok"] = ok
                self._pkg_job["finished_at"] = datetime.now(timezone.utc).isoformat()
            self._audit(actor, f"package_{action}", f"{pkg_name} -> {'ok' if ok else 'erro'}")

        threading.Thread(target=_worker, daemon=True, name=f"fw-apt-{pkg_name}").start()
        return dict(self._pkg_job)

    def _h_package_install(self, p: Any, actor: str) -> dict[str, Any]:
        return self._start_pkg_job("install", p.package, actor)

    def _h_package_remove(self, p: Any, actor: str) -> dict[str, Any]:
        return self._start_pkg_job("remove", p.package, actor)

    def _h_package_job_status(self, _p: Any, _actor: str) -> dict[str, Any]:
        with self._pkg_lock:
            return dict(self._pkg_job)

    def _h_xdp_status(self, _p: Any, _actor: str) -> dict[str, Any]:
        return {
            "toolchain": detect_xdp_toolchain(),
            "stats": read_xdp_stats_direct(),
        }

    def _h_xdp_build(self, _p: Any, actor: str) -> dict[str, Any]:
        res = build_xdp_object()
        self._audit(actor, "xdp_build", f"ok={res.get('ok')} size={res.get('size_bytes', 0)}")
        return res

    def _h_xdp_apply(self, p: Any, actor: str) -> dict[str, Any]:
        res = apply_xdp_direct(
            enabled=bool(p.enabled),
            mode=str(p.mode),
            dry_run=bool(p.dry_run),
            interfaces=list(p.interfaces),
            syn_guard_enabled=bool(p.syn_guard_enabled),
            syn_pps_limit=int(p.syn_pps_limit),
            drop_malformed=bool(p.drop_malformed),
        )
        self._audit(actor, "xdp_apply", f"enabled={p.enabled} mode={p.mode} ok={res.get('ok')}")
        self.telemetry._last_slow_mono = 0.0
        return res

    def _h_xdp_detach(self, p: Any, actor: str) -> dict[str, Any]:
        res = detach_xdp_direct(list(p.interfaces) or None)
        self._audit(actor, "xdp_detach", f"detached={','.join(res.get('detached') or [])}")
        self.telemetry._last_slow_mono = 0.0
        return res

    def _h_xdp_sync_maps(self, p: Any, actor: str) -> dict[str, Any]:
        res = sync_xdp_maps_direct(
            whitelist_cidrs=list(p.whitelist_cidrs),
            blacklist_exact=list(p.blacklist_exact),
            blacklist_cidrs=list(p.blacklist_cidrs),
            source_tag=str(p.source_tag),
            replace=bool(p.replace),
        )
        self._audit(actor, "xdp_sync_maps", f"ok={res.get('ok')} hash={res.get('blacklist_hash', 0)} lpm={res.get('blacklist_lpm', 0)}")
        return res

    def _h_xdp_update_entry(self, p: Any, _actor: str) -> dict[str, Any]:
        return update_xdp_entry_direct(str(p.op), str(p.target), list_type=str(p.list_type), source_tag=str(p.source_tag))

    def _h_xdp_read_stats(self, _p: Any, _actor: str) -> dict[str, Any]:
        return read_xdp_stats_direct()

    def _h_soar_status(self, _p: Any, _actor: str) -> dict[str, Any]:
        return self.soar.get_status()

    def _h_soar_release_quarantine(self, p: Any, actor: str) -> dict[str, Any]:
        return self.soar.release_quarantine(str(p.ip), actor=actor)

    def _h_soar_release_ban(self, p: Any, actor: str) -> dict[str, Any]:
        return self.soar.release_xdp_ban(str(p.ip), actor=actor)

    def _h_soar_clear_incidents(self, _p: Any, actor: str) -> dict[str, Any]:
        return self.soar.clear_incidents(actor=actor)

    def _h_soar_simulate(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.soar.simulate_playbook(str(p.playbook), str(p.target_ip))

    def _h_ndpi_scan(self, p: Any, actor: str) -> dict[str, Any]:
        res = _run_ndpi_scan_direct(str(p.interface), int(p.duration_sec))
        self._audit(actor, "ndpi_scan", f"iface={p.interface} ok={res.get('ok')} flows={res.get('total_flows', 0)}")
        return res

    def _h_write_ztna_ldap_secret(self, p: Any, actor: str) -> dict[str, Any]:
        res = write_ldap_secret_direct(str(p.password))
        self._audit(actor, "write_ztna_ldap_secret", f"has_secret={res.get('has_secret', False)}")
        return res

    def _h_ztna_ldap_test(self, p: Any, actor: str) -> dict[str, Any]:
        res = test_ldap_connection_direct(
            server_uri=str(p.server_uri),
            base_dn=str(p.base_dn),
            bind_dn=str(p.bind_dn),
            user_filter=str(p.user_filter),
            starttls=bool(p.starttls),
            verify_tls=bool(p.verify_tls),
            test_username=str(p.test_username),
        )
        self._audit(actor, "ztna_ldap_test", f"uri={p.server_uri} ok={res.get('ok')}")
        return res

    def _h_ssl_ca_generate(self, p: Any, actor: str) -> dict[str, Any]:
        res = generate_internal_ca_direct(
            common_name=str(p.common_name),
            organization=str(p.organization),
            days=int(p.days),
            force=bool(p.force),
        )
        self._audit(actor, "ssl_ca_generate", f"cn={p.common_name} generated={res.get('generated', False)}")
        return res

    def _h_ssl_ca_info(self, _p: Any, _actor: str) -> dict[str, Any]:
        return get_ca_info_direct()

    def _h_init_ssl_db(self, p: Any, actor: str) -> dict[str, Any]:
        res = init_ssl_db_direct(size_mb=int(p.size_mb))
        self._audit(actor, "init_ssl_db", f"ok={res.get('ok')} size_mb={p.size_mb}")
        return res

    def _h_telemetry_snapshot(self, p: Any, _actor: str) -> dict[str, Any]:
        snap = self.telemetry.get_snapshot(window_seconds=int(p.window_seconds))
        snap["soar"] = self.soar.get_status().get("stats", {})
        return snap

    def _h_telemetry_history(self, p: Any, _actor: str) -> dict[str, Any]:
        return self.telemetry.get_history(hours=int(p.hours))

    def _h_reset_traffic_history(self, _p: Any, actor: str) -> dict[str, Any]:
        self._audit(actor, "reset_traffic_history", "Ring-Buffer zerado")
        return self.telemetry.reset_traffic()

    def _h_watchdog_events(self, p: Any, _actor: str) -> dict[str, Any]:
        return {"events": list(self._watchdog_events)[-int(p.limit):]}

    # --- Asyncio Unix Socket Server & Background Loops ---

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw_sock = writer.get_extra_info("socket")
        creds = read_peer_credentials(raw_sock) if raw_sock is not None else None
        if not is_peer_authorized(creds, self.allowed_uids, self.allowed_gids):
            LOG.warning("Rejected unauthorized Unix socket peer creds=%s", creds)
            self._audit("unknown", "so_peercred_reject", f"Peer bloqueado: creds={creds}", status="error")
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return

        try:
            line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not line:
                return
            if len(line) > MAX_RPC_MESSAGE_BYTES:
                resp = RpcResponse(id="oversize", ok=False, error={"code": "PAYLOAD_TOO_LARGE", "message": "Payload excede 4 MiB."})
            else:
                try:
                    raw_obj = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    resp = RpcResponse(id="bad-json", ok=False, error={"code": "INVALID_JSON", "message": str(exc)})
                else:
                    resp = await asyncio.to_thread(self.dispatch, raw_obj)
            out = (json.dumps(resp.model_dump(), separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            writer.write(out)
            await writer.drain()
        except Exception as exc:
            LOG.warning("RPC client handler error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _telemetry_loop(self, stop_evt: asyncio.Event) -> None:
        while not stop_evt.is_set():
            try:
                await asyncio.to_thread(self.telemetry.sample_once)
            except Exception as exc:
                LOG.warning("Telemetry sample error: %s", exc)
            try:
                await asyncio.wait_for(stop_evt.wait(), timeout=self.telemetry.interval_sec)
            except asyncio.TimeoutError:
                pass

    async def _watchdog_loop(self, stop_evt: asyncio.Event) -> None:
        while not stop_evt.is_set():
            try:
                await asyncio.to_thread(self._check_watchdog_once)
            except Exception as exc:
                LOG.warning("Watchdog error: %s", exc)
            try:
                await asyncio.wait_for(stop_evt.wait(), timeout=60.0)
            except asyncio.TimeoutError:
                pass

    def _check_watchdog_once(self) -> None:
        if not shutil.which("systemctl"):
            return
        checks: list[tuple[str, bool]] = []
        proxy_cfg = self.settings.data_dir / "proxy.json"
        if proxy_cfg.exists():
            try:
                checks.append(("squid", bool(json.loads(proxy_cfg.read_text(encoding="utf-8")).get("enabled"))))
            except (OSError, json.JSONDecodeError):
                pass
        ids_cfg = self.settings.data_dir / "ids_engines.json"
        if ids_cfg.exists():
            try:
                checks.append(("suricata", bool(json.loads(ids_cfg.read_text(encoding="utf-8")).get("suricata_enabled"))))
            except (OSError, json.JSONDecodeError):
                pass
        for unit, expected in checks:
            if not expected:
                continue
            res = self._run(["systemctl", "is-active", unit], timeout=4)
            state = (res.stdout or "").strip()
            if state != "active":
                rst = self._run(["systemctl", "restart", unit], timeout=25)
                evt = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "unit": unit,
                    "previous_state": state,
                    "restarted": rst.returncode == 0,
                }
                self._watchdog_events.append(evt)
                self._audit("watchdog", "auto_restart", f"{unit} ({state}) -> restarted={evt['restarted']}")

    async def serve(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()

        old_umask = os.umask(0o117)
        try:
            server = await asyncio.start_unix_server(
                self._handle_client,
                path=str(self.socket_path),
                limit=MAX_RPC_MESSAGE_BYTES,
            )
        finally:
            os.umask(old_umask)

        # Restrict socket to root:fw-ui 0660
        try:
            gid = next(iter(self.allowed_gids), None)
            if os.geteuid() == 0 and gid is not None:
                os.chown(self.socket_path, 0, gid)
            os.chmod(self.socket_path, 0o660)
        except OSError as exc:
            LOG.warning("Failed to set ownership/mode on %s: %s", self.socket_path, exc)

        stop_evt = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop_evt.set)
            except (NotImplementedError, RuntimeError, ValueError):
                pass

        # Initial base tables & telemetry warm-up
        try:
            self.nft.ensure_base_tables()
        except NftablesError:
            pass
        self.telemetry.sample_once(force_slow=True)

        tasks: list[asyncio.Task[Any]] = []
        if self.enable_background_loops:
            tasks.append(asyncio.create_task(self._telemetry_loop(stop_evt)))
            tasks.append(asyncio.create_task(self._watchdog_loop(stop_evt)))
            tasks.append(asyncio.create_task(self.soar.run_forever(stop_evt)))

        LOG.info("fw-engine daemon listening on %s (allowed_uids=%s allowed_gids=%s)", self.socket_path, self.allowed_uids, self.allowed_gids)
        try:
            await stop_evt.wait()
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.telemetry.flush_sqlite()
            server.close()
            await server.wait_closed()
            if self.socket_path.exists():
                try:
                    self.socket_path.unlink()
                except OSError:
                    pass


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="[fw-engine] %(levelname)s %(message)s")
    daemon = EngineDaemon()
    asyncio.run(daemon.serve())


if __name__ == "__main__":
    main()
