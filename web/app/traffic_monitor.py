"""PRTG-style real-time WAN and network interface bandwidth telemetry (/proc/net/dev + /sys/class/net)."""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .network_manager import NetworkManager
from .vlan_manager import VlanManager
from .zones_manager import ZonesManager

PROC_NET_DEV = Path("/proc/net/dev")
SYS_CLASS_NET = Path("/sys/class/net")

ROLE_SORT_ORDER = {
    "WAN1": 0,
    "WAN2": 1,
    "LAN": 2,
    "LAN_BACKUP": 3,
}


IGNORED_STUB_IFACES = {
    "lo",
    "sit0",
    "gre0",
    "gretap0",
    "erspan0",
    "tunl0",
    "ip6tnl0",
    "ip_vti0",
    "ip6_vti0",
}


def parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    """Parse Linux /proc/net/dev contents into exact per-interface counters."""
    result: dict[str, dict[str, int]] = {}
    for raw_line in (text or "").splitlines():
        if ":" not in raw_line:
            continue
        iface_part, metrics_part = raw_line.split(":", 1)
        iface = iface_part.strip()
        if not iface or iface in IGNORED_STUB_IFACES:
            continue
        cols = metrics_part.split()
        if len(cols) < 16:
            continue
        try:
            result[iface] = {
                "rx_bytes": int(cols[0]),
                "rx_packets": int(cols[1]),
                "rx_errors": int(cols[2]),
                "rx_drops": int(cols[3]),
                "tx_bytes": int(cols[8]),
                "tx_packets": int(cols[9]),
                "tx_errors": int(cols[10]),
                "tx_drops": int(cols[11]),
            }
        except ValueError:
            continue
    return result


class InterfaceTrafficMonitor:
    """Samples Linux NIC counters every 2 seconds and maintains a 30-minute ring buffer."""

    def __init__(
        self,
        network: NetworkManager,
        zones: ZonesManager,
        vlans: VlanManager,
        proc_net_dev: Path = PROC_NET_DEV,
        sys_class_net: Path = SYS_CLASS_NET,
        max_samples: int = 900,
        interval_sec: float = 2.0,
        engine_client: Optional[Any] = None,
    ):
        self.network = network
        self.zones = zones
        self.vlans = vlans
        self.proc_net_dev = proc_net_dev
        self.sys_class_net = sys_class_net
        self.max_samples = max_samples
        self.interval_sec = interval_sec
        self.engine_client = engine_client

        self._lock = threading.RLock()
        self._history: dict[str, deque[dict[str, Any]]] = {}
        self._prev_raw: dict[str, dict[str, int]] = {}
        self._session_base: dict[str, dict[str, int]] = {}
        self._latest_raw: dict[str, dict[str, int]] = {}
        self._last_sample_mono: Optional[float] = None
        self._since: str = datetime.now(timezone.utc).isoformat()

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        try:
            self.sample(force=True)
        except Exception:
            pass

        def _loop() -> None:
            while not self._stop_event.is_set():
                self._stop_event.wait(self.interval_sec)
                if self._stop_event.is_set():
                    break
                try:
                    self.sample(force=True)
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, name="fw-iface-telemetry", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _read_sys_value(self, iface: str, filename: str) -> Optional[str]:
        path = self.sys_class_net / iface / filename
        try:
            return path.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            return None

    def _read_nic_hw(self, iface: str, live_meta: dict[str, Any]) -> dict[str, Any]:
        oper = (self._read_sys_value(iface, "operstate") or live_meta.get("state") or "UNKNOWN").upper()
        carrier_raw = self._read_sys_value(iface, "carrier")
        carrier = carrier_raw == "1" if carrier_raw in ("0", "1") else (oper == "UP")

        speed_raw = self._read_sys_value(iface, "speed")
        speed_mbps: Optional[int] = None
        if speed_raw:
            try:
                sp = int(speed_raw)
                if 0 < sp < 10_000_000:
                    speed_mbps = sp
            except ValueError:
                pass

        mtu = live_meta.get("mtu")
        if mtu is None:
            mtu_raw = self._read_sys_value(iface, "mtu")
            if mtu_raw and mtu_raw.isdigit():
                mtu = int(mtu_raw)

        mac = live_meta.get("mac") or self._read_sys_value(iface, "address") or ""
        return {
            "state": oper,
            "carrier": carrier,
            "speed_mbps": speed_mbps,
            "mtu": mtu,
            "mac": mac,
            "ipv4": live_meta.get("ipv4") or [],
        }

    def sample(self, force: bool = False) -> None:
        """Read /proc/net/dev and append one telemetry point per NIC."""
        with self._lock:
            now_mono = time.monotonic()
            if not force and self._last_sample_mono is not None and (now_mono - self._last_sample_mono) < 0.8:
                return

            try:
                raw_text = self.proc_net_dev.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return

            curr_map = parse_proc_net_dev(raw_text)
            now_epoch = round(time.time(), 1)
            dt = (now_mono - self._last_sample_mono) if self._last_sample_mono is not None else 0.0

            for iface, cur in curr_map.items():
                self._latest_raw[iface] = cur
                if iface not in self._session_base:
                    self._session_base[iface] = dict(cur)
                hist = self._history.setdefault(iface, deque(maxlen=self.max_samples))
                prev = self._prev_raw.get(iface)

                if prev is not None and dt >= 0.2:
                    d_rx_b = max(0, cur["rx_bytes"] - prev["rx_bytes"])
                    d_tx_b = max(0, cur["tx_bytes"] - prev["tx_bytes"])
                    d_rx_p = max(0, cur["rx_packets"] - prev["rx_packets"])
                    d_tx_p = max(0, cur["tx_packets"] - prev["tx_packets"])
                    d_err = max(0, (cur["rx_errors"] + cur["tx_errors"]) - (prev["rx_errors"] + prev["tx_errors"]))
                    d_drop = max(0, (cur["rx_drops"] + cur["tx_drops"]) - (prev["rx_drops"] + prev["tx_drops"]))

                    rx_bps = int(round((d_rx_b * 8.0) / dt))
                    tx_bps = int(round((d_tx_b * 8.0) / dt))
                    rx_pps = round(d_rx_p / dt, 1)
                    tx_pps = round(d_tx_p / dt, 1)
                else:
                    rx_bps = 0
                    tx_bps = 0
                    rx_pps = 0.0
                    tx_pps = 0.0
                    d_err = 0
                    d_drop = 0

                hist.append(
                    {
                        "ts": now_epoch,
                        "rx_bps": rx_bps,
                        "tx_bps": tx_bps,
                        "rx_pps": rx_pps,
                        "tx_pps": tx_pps,
                        "errors_delta": d_err,
                        "drops_delta": d_drop,
                    }
                )
                self._prev_raw[iface] = cur

            self._last_sample_mono = now_mono

    def reset(self) -> None:
        if self.engine_client is not None:
            try:
                self.engine_client.call("reset_traffic_history")
                return
            except Exception:
                pass
        with self._lock:
            self._history.clear()
            self._prev_raw.clear()
            self._session_base.clear()
            self._latest_raw.clear()
            self._last_sample_mono = None
            self._since = datetime.now(timezone.utc).isoformat()
            self.sample(force=True)

    def _get_role_metadata(self) -> dict[str, dict[str, Any]]:
        meta: dict[str, dict[str, Any]] = {}
        try:
            zones_cfg = self.zones.load_config()
            for p in zones_cfg.get("ports", []):
                iface = p.get("interface")
                if iface:
                    role = p.get("role", "")
                    meta[iface] = {
                        "role": role,
                        "label": p.get("label") or role,
                        "is_wan": role in ("WAN1", "WAN2"),
                        "sort_rank": ROLE_SORT_ORDER.get(role, 50),
                    }
        except Exception:
            pass

        try:
            for v in self.vlans.list_status().get("vlans", []):
                ifname = v.get("ifname")
                if ifname and ifname not in meta:
                    vid = v.get("vlan_id")
                    vname = v.get("name") or f"VLAN {vid}"
                    meta[ifname] = {
                        "role": f"VLAN {vid}",
                        "label": f"VLAN {vid} — {vname}",
                        "is_wan": False,
                        "sort_rank": 10 + (int(vid) if vid is not None else 0) / 10000.0,
                    }
        except Exception:
            pass

        return meta

    def _format_from_engine_snapshot(self, snap: dict[str, Any], window_seconds: int) -> dict[str, Any]:
        role_meta = self._get_role_metadata()
        iface_pts = snap.get("interface_points") or {}
        ifaces_out: list[dict[str, Any]] = []
        wan_rx_bps = wan_tx_bps = 0
        wan_rx_total = wan_tx_total = 0

        for item in snap.get("interfaces") or []:
            name = str(item.get("name") or "")
            if not name or name == "lo":
                continue
            rm = role_meta.get(name, {"role": item.get("role") or "NIC", "label": name, "is_wan": False, "sort_rank": 80})
            pts = list(iface_pts.get(name) or [])
            rx_series = [int(p.get("rx_bps") or 0) for p in pts]
            tx_series = [int(p.get("tx_bps") or 0) for p in pts]
            rx_bps = int(item.get("rx_bps") or 0)
            tx_bps = int(item.get("tx_bps") or 0)
            if rm["is_wan"]:
                wan_rx_bps += rx_bps
                wan_tx_bps += tx_bps
                wan_rx_total += int(item.get("rx_bytes") or 0)
                wan_tx_total += int(item.get("tx_bytes") or 0)
            ifaces_out.append({
                "name": name,
                "role": rm["role"],
                "label": rm["label"],
                "is_wan": rm["is_wan"],
                "state": str(item.get("status") or "unknown").upper(),
                "status": str(item.get("status") or "unknown").lower(),
                "speed_mbps": None,
                "ipv4": [],
                "current": {"rx_bps": rx_bps, "tx_bps": tx_bps, "total_bps": rx_bps + tx_bps, "rx_pps": 0.0, "tx_pps": 0.0, "utilization_pct": None},
                "stats": {
                    "avg_rx_bps": int(round(sum(rx_series) / len(rx_series))) if rx_series else 0,
                    "avg_tx_bps": int(round(sum(tx_series) / len(tx_series))) if tx_series else 0,
                    "peak_rx_bps": max(rx_series) if rx_series else 0,
                    "peak_tx_bps": max(tx_series) if tx_series else 0,
                    "rx_bytes_session": int(item.get("rx_bytes") or 0),
                    "tx_bytes_session": int(item.get("tx_bytes") or 0),
                    "rx_bytes_total": int(item.get("rx_bytes") or 0),
                    "tx_bytes_total": int(item.get("tx_bytes") or 0),
                    "rx_errors": int(item.get("rx_errors") or 0),
                    "tx_errors": int(item.get("tx_errors") or 0),
                    "rx_drops": int(item.get("rx_drops") or 0),
                    "tx_drops": int(item.get("tx_drops") or 0),
                },
                "points": pts,
            })

        agg_points = [
            {
                "ts": p.get("ts"),
                "rx_bps": int(p.get("wan_rx_bps") or 0),
                "tx_bps": int(p.get("wan_tx_bps") or 0),
                "xdp_drop_pps": int(p.get("xdp_drop_pps") or 0),
            }
            for p in (snap.get("points") or [])
        ]
        xdp_info = dict(snap.get("xdp") or {})
        wan_rx_series = [p["rx_bps"] for p in agg_points]
        wan_tx_series = [p["tx_bps"] for p in agg_points]
        wan_nics = [i for i in ifaces_out if i["is_wan"]]
        wan_status = "up" if any(n["status"] == "up" for n in wan_nics) else "down"

        return {
            "sample_interval_sec": snap.get("interval_sec", 2.0),
            "window_seconds": window_seconds,
            "since": snap.get("since") or self._since,
            "source": "fw-engine-ringbuffer",
            "xdp": xdp_info,
            "summary": {
                "wan_rx_bps": wan_rx_bps,
                "wan_tx_bps": wan_tx_bps,
                "wan_peak_rx_bps": max(wan_rx_series) if wan_rx_series else 0,
                "wan_peak_tx_bps": max(wan_tx_series) if wan_tx_series else 0,
                "wan_avg_rx_bps": int(round(sum(wan_rx_series) / len(wan_rx_series))) if wan_rx_series else 0,
                "wan_avg_tx_bps": int(round(sum(wan_tx_series) / len(wan_tx_series))) if wan_tx_series else 0,
                "wan_rx_bytes_session": wan_rx_total,
                "wan_tx_bytes_session": wan_tx_total,
                "wan_rx_bytes_total": wan_rx_total,
                "wan_tx_bytes_total": wan_tx_total,
                "sensors_up": sum(1 for i in ifaces_out if i["status"] == "up"),
                "sensors_warning": 0,
                "sensors_down": sum(1 for i in ifaces_out if i["status"] != "up"),
                "sensors_total": len(ifaces_out),
                "total_pps": 0.0,
                "total_errors": sum(i["stats"]["rx_errors"] + i["stats"]["tx_errors"] for i in ifaces_out),
                "total_drops": sum(i["stats"]["rx_drops"] + i["stats"]["tx_drops"] for i in ifaces_out),
                "xdp_drop_pps": int(xdp_info.get("drop_pps") or 0),
                "xdp_total_drops": int(xdp_info.get("total_drops") or 0),
                "xdp_active": bool(xdp_info.get("attached")),
            },
            "wan_aggregate": {
                "name": "__wan_total__",
                "role": "WAN TOTAL",
                "label": "WAN Agregado (" + " + ".join(n["role"] for n in wan_nics) + ")" if wan_nics else "WAN Agregado",
                "is_wan": True,
                "state": "UP" if wan_status == "up" else "DOWN",
                "status": wan_status,
                "speed_mbps": None,
                "ipv4": [],
                "current": {"rx_bps": wan_rx_bps, "tx_bps": wan_tx_bps, "total_bps": wan_rx_bps + wan_tx_bps, "rx_pps": 0.0, "tx_pps": 0.0, "utilization_pct": None},
                "stats": {"avg_rx_bps": 0, "avg_tx_bps": 0, "peak_rx_bps": max(wan_rx_series) if wan_rx_series else 0, "peak_tx_bps": max(wan_tx_series) if wan_tx_series else 0, "rx_bytes_session": wan_rx_total, "tx_bytes_session": wan_tx_total, "rx_bytes_total": wan_rx_total, "tx_bytes_total": wan_tx_total, "rx_errors": 0, "tx_errors": 0, "rx_drops": 0, "tx_drops": 0},
                "points": agg_points,
            },
            "interfaces": ifaces_out,
        }

    def get_dashboard_data(self, window_seconds: int = 300) -> dict[str, Any]:
        """Return PRTG-style telemetry for all NICs plus aggregated WAN throughput."""
        window_seconds = max(60, min(1800, int(window_seconds)))
        if self.engine_client is not None:
            try:
                snap = self.engine_client.call("get_telemetry_snapshot", {"window_seconds": window_seconds}, timeout=5.0)
                return self._format_from_engine_snapshot(snap or {}, window_seconds)
            except Exception:
                pass
        self.sample(force=False)

        live_by_name: dict[str, dict[str, Any]] = {}
        try:
            for item in self.network.get_interfaces():
                if item.get("name"):
                    live_by_name[item["name"]] = item
        except Exception:
            pass

        role_meta = self._get_role_metadata()

        with self._lock:
            cutoff_ts = time.time() - window_seconds
            interfaces_out: list[dict[str, Any]] = []

            all_names = list(dict.fromkeys(list(self._latest_raw.keys()) + list(role_meta.keys())))
            for name in all_names:
                if name == "lo":
                    continue
                raw = self._latest_raw.get(name, {})
                base = self._session_base.get(name, raw)
                rm = role_meta.get(
                    name,
                    {"role": "NIC", "label": name, "is_wan": False, "sort_rank": 80},
                )
                hw = self._read_nic_hw(name, live_by_name.get(name, {}))

                pts = [p for p in self._history.get(name, ()) if p["ts"] >= cutoff_ts]
                latest = pts[-1] if pts else {
                    "ts": round(time.time(), 1),
                    "rx_bps": 0,
                    "tx_bps": 0,
                    "rx_pps": 0.0,
                    "tx_pps": 0.0,
                    "errors_delta": 0,
                    "drops_delta": 0,
                }

                rx_series = [p["rx_bps"] for p in pts]
                tx_series = [p["tx_bps"] for p in pts]
                avg_rx = int(round(sum(rx_series) / len(rx_series))) if rx_series else 0
                avg_tx = int(round(sum(tx_series) / len(tx_series))) if tx_series else 0
                peak_rx = max(rx_series) if rx_series else 0
                peak_tx = max(tx_series) if tx_series else 0

                curr_rx = int(latest["rx_bps"])
                curr_tx = int(latest["tx_bps"])
                curr_total = curr_rx + curr_tx

                util_pct: Optional[float] = None
                if hw["speed_mbps"]:
                    cap_bps = hw["speed_mbps"] * 1_000_000
                    util_pct = round(min(100.0, (max(curr_rx, curr_tx) / cap_bps) * 100.0), 1)

                recent_err = sum(p.get("errors_delta", 0) for p in pts[-15:])
                recent_drop = sum(p.get("drops_delta", 0) for p in pts[-15:])

                if hw["state"] == "DOWN" or not hw["carrier"]:
                    sensor_status = "down"
                elif recent_err > 0 or (util_pct is not None and util_pct >= 80.0):
                    sensor_status = "warning"
                else:
                    sensor_status = "up"

                rx_session = max(0, int(raw.get("rx_bytes", 0)) - int(base.get("rx_bytes", 0)))
                tx_session = max(0, int(raw.get("tx_bytes", 0)) - int(base.get("tx_bytes", 0)))

                interfaces_out.append(
                    {
                        "name": name,
                        "role": rm["role"],
                        "label": rm["label"],
                        "is_wan": bool(rm["is_wan"]),
                        "sort_rank": rm["sort_rank"],
                        "state": hw["state"],
                        "status": sensor_status,
                        "carrier": hw["carrier"],
                        "speed_mbps": hw["speed_mbps"],
                        "mtu": hw["mtu"],
                        "mac": hw["mac"],
                        "ipv4": hw["ipv4"],
                        "current": {
                            "rx_bps": curr_rx,
                            "tx_bps": curr_tx,
                            "total_bps": curr_total,
                            "rx_pps": float(latest["rx_pps"]),
                            "tx_pps": float(latest["tx_pps"]),
                            "utilization_pct": util_pct,
                        },
                        "stats": {
                            "avg_rx_bps": avg_rx,
                            "avg_tx_bps": avg_tx,
                            "peak_rx_bps": peak_rx,
                            "peak_tx_bps": peak_tx,
                            "rx_bytes_session": rx_session,
                            "tx_bytes_session": tx_session,
                            "rx_bytes_total": int(raw.get("rx_bytes", 0)),
                            "tx_bytes_total": int(raw.get("tx_bytes", 0)),
                            "rx_errors": int(raw.get("rx_errors", 0)),
                            "tx_errors": int(raw.get("tx_errors", 0)),
                            "rx_drops": int(raw.get("rx_drops", 0)),
                            "tx_drops": int(raw.get("tx_drops", 0)),
                            "recent_errors": int(recent_err),
                            "recent_drops": int(recent_drop),
                        },
                        "points": [
                            {
                                "ts": p["ts"],
                                "rx_bps": p["rx_bps"],
                                "tx_bps": p["tx_bps"],
                                "rx_pps": p["rx_pps"],
                                "tx_pps": p["tx_pps"],
                            }
                            for p in pts
                        ],
                    }
                )

            interfaces_out.sort(key=lambda item: (item["sort_rank"], item["name"]))

            # Build aggregated WAN sensor (WAN1 + WAN2, or fallback to first UP NIC if no WAN assigned)
            wan_nics = [i for i in interfaces_out if i["is_wan"]]
            if not wan_nics and interfaces_out:
                wan_nics = [interfaces_out[0]]

            agg_by_bucket: dict[int, dict[str, Any]] = {}
            for nic in wan_nics:
                for p in nic["points"]:
                    bucket = int(round(p["ts"] / self.interval_sec)) * int(self.interval_sec)
                    acc = agg_by_bucket.setdefault(
                        bucket,
                        {"ts": float(bucket), "rx_bps": 0, "tx_bps": 0, "rx_pps": 0.0, "tx_pps": 0.0},
                    )
                    acc["rx_bps"] += int(p["rx_bps"])
                    acc["tx_bps"] += int(p["tx_bps"])
                    acc["rx_pps"] = round(acc["rx_pps"] + float(p["rx_pps"]), 1)
                    acc["tx_pps"] = round(acc["tx_pps"] + float(p["tx_pps"]), 1)

            agg_points = [agg_by_bucket[k] for k in sorted(agg_by_bucket.keys())]
            agg_rx_list = [p["rx_bps"] for p in agg_points]
            agg_tx_list = [p["tx_bps"] for p in agg_points]

            wan_rx_bps = sum(n["current"]["rx_bps"] for n in wan_nics)
            wan_tx_bps = sum(n["current"]["tx_bps"] for n in wan_nics)
            wan_rx_pps = round(sum(n["current"]["rx_pps"] for n in wan_nics), 1)
            wan_tx_pps = round(sum(n["current"]["tx_pps"] for n in wan_nics), 1)
            wan_avg_rx = int(round(sum(agg_rx_list) / len(agg_rx_list))) if agg_rx_list else 0
            wan_avg_tx = int(round(sum(agg_tx_list) / len(agg_tx_list))) if agg_tx_list else 0
            wan_peak_rx = max(agg_rx_list) if agg_rx_list else 0
            wan_peak_tx = max(agg_tx_list) if agg_tx_list else 0
            wan_rx_session = sum(n["stats"]["rx_bytes_session"] for n in wan_nics)
            wan_tx_session = sum(n["stats"]["tx_bytes_session"] for n in wan_nics)
            wan_rx_total = sum(n["stats"]["rx_bytes_total"] for n in wan_nics)
            wan_tx_total = sum(n["stats"]["tx_bytes_total"] for n in wan_nics)
            wan_errors = sum(n["stats"]["rx_errors"] + n["stats"]["tx_errors"] for n in wan_nics)
            wan_drops = sum(n["stats"]["rx_drops"] + n["stats"]["tx_drops"] for n in wan_nics)

            wan_speeds = [n["speed_mbps"] for n in wan_nics if n["speed_mbps"]]
            wan_speed_total = sum(wan_speeds) if wan_speeds else None
            wan_status = (
                "up"
                if any(n["status"] == "up" for n in wan_nics)
                else ("warning" if any(n["status"] == "warning" for n in wan_nics) else "down")
            )

            wan_aggregate = {
                "name": "__wan_total__",
                "role": "WAN TOTAL",
                "label": "WAN Agregado (" + " + ".join(n["role"] for n in wan_nics) + ")" if wan_nics else "WAN Agregado",
                "is_wan": True,
                "state": "UP" if wan_status != "down" else "DOWN",
                "status": wan_status,
                "speed_mbps": wan_speed_total,
                "ipv4": [ip for n in wan_nics for ip in n["ipv4"]],
                "current": {
                    "rx_bps": wan_rx_bps,
                    "tx_bps": wan_tx_bps,
                    "total_bps": wan_rx_bps + wan_tx_bps,
                    "rx_pps": wan_rx_pps,
                    "tx_pps": wan_tx_pps,
                    "utilization_pct": (
                        round(min(100.0, (max(wan_rx_bps, wan_tx_bps) / (wan_speed_total * 1_000_000)) * 100.0), 1)
                        if wan_speed_total
                        else None
                    ),
                },
                "stats": {
                    "avg_rx_bps": wan_avg_rx,
                    "avg_tx_bps": wan_avg_tx,
                    "peak_rx_bps": wan_peak_rx,
                    "peak_tx_bps": wan_peak_tx,
                    "rx_bytes_session": wan_rx_session,
                    "tx_bytes_session": wan_tx_session,
                    "rx_bytes_total": wan_rx_total,
                    "tx_bytes_total": wan_tx_total,
                    "rx_errors": wan_errors,
                    "tx_errors": 0,
                    "rx_drops": wan_drops,
                    "tx_drops": 0,
                },
                "points": agg_points,
            }

            # Strip internal sort_rank before returning
            for nic in interfaces_out:
                nic.pop("sort_rank", None)

            summary = {
                "wan_rx_bps": wan_rx_bps,
                "wan_tx_bps": wan_tx_bps,
                "wan_peak_rx_bps": wan_peak_rx,
                "wan_peak_tx_bps": wan_peak_tx,
                "wan_avg_rx_bps": wan_avg_rx,
                "wan_avg_tx_bps": wan_avg_tx,
                "wan_rx_bytes_session": wan_rx_session,
                "wan_tx_bytes_session": wan_tx_session,
                "wan_rx_bytes_total": wan_rx_total,
                "wan_tx_bytes_total": wan_tx_total,
                "sensors_up": sum(1 for i in interfaces_out if i["status"] == "up"),
                "sensors_warning": sum(1 for i in interfaces_out if i["status"] == "warning"),
                "sensors_down": sum(1 for i in interfaces_out if i["status"] == "down"),
                "sensors_total": len(interfaces_out),
                "total_pps": round(sum(i["current"]["rx_pps"] + i["current"]["tx_pps"] for i in interfaces_out), 1),
                "total_errors": sum(i["stats"]["rx_errors"] + i["stats"]["tx_errors"] for i in interfaces_out),
                "total_drops": sum(i["stats"]["rx_drops"] + i["stats"]["tx_drops"] for i in interfaces_out),
            }

            return {
                "sample_interval_sec": self.interval_sec,
                "window_seconds": window_seconds,
                "since": self._since,
                "summary": summary,
                "wan_aggregate": wan_aggregate,
                "interfaces": interfaces_out,
            }
