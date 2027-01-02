"""FW v8.0 Phase 3 — eBPF / XDP Fast-Path & Anti-DDoS Manager + pure BPF map helpers."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import resource
import shutil
import struct
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager

XDP_PIN_DIR = Path("/sys/fs/bpf/fw_xdp")
XDP_PROG_PIN = XDP_PIN_DIR / "prog"
XDP_MAP_WL = XDP_PIN_DIR / "fw_xdp_wl_v4"
XDP_MAP_BL_HASH = XDP_PIN_DIR / "fw_xdp_bl_exact_v4"
XDP_MAP_BL_LPM = XDP_PIN_DIR / "fw_xdp_bl_v4"
XDP_MAP_STATS = XDP_PIN_DIR / "fw_xdp_stats"
XDP_MAP_CFG = XDP_PIN_DIR / "fw_xdp_config"

XDP_STAT_NAMES = {
    0: "pass",
    1: "drop_hash",
    2: "drop_lpm",
    3: "drop_syn",
    4: "drop_malformed",
    5: "whitelist",
    6: "rx_total",
}

XDP_SOURCE_TAGS = {
    "manual": 1,
    "crowdsec": 2,
    "suricata": 3,
    "feed": 4,
    "geoip": 5,
    "ips": 6,
    "soar": 7,
}

DEFAULT_XDP_CONFIG: dict[str, Any] = {
    "enabled": False,
    "dry_run": False,
    "mode": "auto",  # "auto" (drv -> generic fallback) | "drv" | "generic"
    "interfaces": [],  # empty = auto-detect WAN1 & WAN2 from zones
    "sync_ips_bans": True,
    "sync_ips_feeds": True,
    "sync_geoip": True,
    "sync_crowdsec": True,
    "syn_guard_enabled": False,
    "syn_pps_limit": 5000,
    "drop_malformed": True,
    "last_sync_at": None,
    "last_build_at": None,
    "last_error": None,
}

MAX_XDP_LPM_ENTRIES = 50000
MAX_XDP_HASH_ENTRIES = 60000
_IFACE_SAFE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,15}$")


class XdpError(RuntimeError):
    """Raised when an XDP operation fails validation or execution."""


def _find_xdp_source_dir() -> Path:
    here = Path(__file__).resolve().parent / "ebpf"
    if here.exists():
        return here
    opt_dir = Path("/opt/fw/app/ebpf")
    if opt_dir.exists():
        return opt_dir
    return here


def encode_lpm_v4_key_hex(cidr: str) -> list[str]:
    """Encode an IPv4 IP/CIDR into 8 hex byte strings for BPF_MAP_TYPE_LPM_TRIE."""
    net = ipaddress.IPv4Network(cidr.strip(), strict=False)
    raw = struct.pack("<I", net.prefixlen) + net.network_address.packed
    return [f"{b:02x}" for b in raw]


def encode_ipv4_hash_key_hex(ip_str: str) -> list[str]:
    """Encode an IPv4 /32 address into 4 hex byte strings for BPF_MAP_TYPE_HASH."""
    addr = ipaddress.IPv4Address(ip_str.split("/")[0].strip())
    return [f"{b:02x}" for b in addr.packed]


def encode_u32_key_hex(val: int) -> list[str]:
    return [f"{b:02x}" for b in struct.pack("<I", int(val))]


def encode_u64_val_hex(val: int) -> list[str]:
    return [f"{b:02x}" for b in struct.pack("<Q", int(val))]


def split_ipv4_targets(entries: list[str]) -> tuple[list[str], list[str]]:
    """Split IPv4 inputs into (/32 exact IPs, broader CIDR prefixes)."""
    exact: list[str] = []
    cidrs: list[str] = []
    seen_exact: set[str] = set()
    seen_cidrs: set[str] = set()
    for raw in entries:
        s = (raw or "").strip()
        if not s:
            continue
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        if net.prefixlen == 32:
            ip_s = str(net.network_address)
            if ip_s not in seen_exact:
                seen_exact.add(ip_s)
                exact.append(ip_s)
        else:
            cidr_s = str(net)
            if cidr_s not in seen_cidrs:
                seen_cidrs.add(cidr_s)
                cidrs.append(cidr_s)
    return exact[:MAX_XDP_HASH_ENTRIES], cidrs[:MAX_XDP_LPM_ENTRIES]


def _parse_int_or_hex_bytes(raw: Any, fmt: str) -> int:
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        bs = bytes(int(x, 16) for x in raw)
        size = struct.calcsize(fmt)
        if len(bs) >= size:
            return int(struct.unpack(fmt, bs[:size])[0])
    return 0


def parse_bpftool_stats_dump(stdout: str) -> dict[str, Any]:
    """Parse `bpftool -j map dump pinned .../fw_xdp_stats` across BTF & raw-hex formats."""
    totals: dict[str, dict[str, int]] = {
        name: {"packets": 0, "bytes": 0} for name in XDP_STAT_NAMES.values()
    }
    try:
        rows = json.loads(stdout or "[]")
    except json.JSONDecodeError:
        return {"available": False, "counters": totals, "total_drops": 0, "drop_bytes": 0}

    if not isinstance(rows, list):
        return {"available": False, "counters": totals, "total_drops": 0, "drop_bytes": 0}

    for row in rows:
        if not isinstance(row, dict):
            continue
        if "formatted" in row and isinstance(row["formatted"], dict):
            fkey = row["formatted"].get("key")
            idx = int(fkey) if isinstance(fkey, (int, str)) and str(fkey).isdigit() else _parse_int_or_hex_bytes(row.get("key"), "<I")
            fvals = row["formatted"].get("values") or []
            pkts = 0
            bts = 0
            for cpu_entry in fvals:
                val = cpu_entry.get("value") if isinstance(cpu_entry, dict) else None
                if isinstance(val, dict):
                    pkts += int(val.get("packets") or 0)
                    bts += int(val.get("bytes") or 0)
            name = XDP_STAT_NAMES.get(idx)
            if name:
                totals[name]["packets"] += pkts
                totals[name]["bytes"] += bts
            continue

        idx = _parse_int_or_hex_bytes(row.get("key"), "<I")
        name = XDP_STAT_NAMES.get(idx)
        if not name:
            continue
        vals = row.get("values") or []
        for cpu_entry in vals:
            if not isinstance(cpu_entry, dict):
                continue
            val = cpu_entry.get("value")
            if isinstance(val, dict):
                totals[name]["packets"] += int(val.get("packets") or 0)
                totals[name]["bytes"] += int(val.get("bytes") or 0)
            elif isinstance(val, list) and len(val) >= 16:
                bs = bytes(int(x, 16) for x in val[:16])
                p, b = struct.unpack("<QQ", bs)
                totals[name]["packets"] += int(p)
                totals[name]["bytes"] += int(b)

    total_drops = (
        totals["drop_hash"]["packets"]
        + totals["drop_lpm"]["packets"]
        + totals["drop_syn"]["packets"]
        + totals["drop_malformed"]["packets"]
    )
    drop_bytes = (
        totals["drop_hash"]["bytes"]
        + totals["drop_lpm"]["bytes"]
        + totals["drop_syn"]["bytes"]
        + totals["drop_malformed"]["bytes"]
    )
    return {
        "available": True,
        "counters": totals,
        "total_drops": total_drops,
        "drop_bytes": drop_bytes,
    }


def parse_bpftool_net_attached(stdout: str) -> dict[str, dict[str, Any]]:
    """Parse `bpftool -j net list` output into {iface: {mode, name, id}}."""
    out: dict[str, dict[str, Any]] = {}
    try:
        data = json.loads(stdout or "[]")
    except json.JSONDecodeError:
        return out
    items = data if isinstance(data, list) else [data]
    for obj in items:
        if not isinstance(obj, dict):
            continue
        for entry in obj.get("xdp") or []:
            if not isinstance(entry, dict):
                continue
            dev = str(entry.get("devname") or "")
            if not dev:
                continue
            raw_mode = str(entry.get("mode") or "generic").lower()
            mode = "drv" if "driver" in raw_mode or raw_mode == "drv" else ("hw" if "offload" in raw_mode or raw_mode == "hw" else "generic")
            out[dev] = {
                "interface": dev,
                "mode": mode,
                "raw_mode": raw_mode,
                "id": entry.get("id"),
                "name": str(entry.get("name") or ""),
            }
    return out


# --- Low-level privileged operations executed strictly inside fw-engine (root) ---

def _run_cmd(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr=str(exc))


def _ensure_memlock() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    except (OSError, ValueError):
        pass


def detect_xdp_toolchain() -> dict[str, Any]:
    src_dir = _find_xdp_source_dir()
    src_file = src_dir / "fw_xdp.c"
    obj_file = src_dir / "fw_xdp.o"
    clang_bin = shutil.which("clang")
    llc_bin = shutil.which("llc")
    bpftool_bin = shutil.which("bpftool")
    ip_bin = shutil.which("ip")
    libbpf_hdr = Path("/usr/include/bpf/bpf_helpers.h").exists()
    bpffs_mounted = Path("/sys/fs/bpf").is_dir()
    kernel = platform.release()
    return {
        "clang_installed": bool(clang_bin),
        "llvm_installed": bool(llc_bin or clang_bin),
        "bpftool_installed": bool(bpftool_bin),
        "ip_installed": bool(ip_bin),
        "libbpf_headers": libbpf_hdr,
        "bpffs_available": bpffs_mounted,
        "source_exists": src_file.exists(),
        "source_path": str(src_file),
        "object_exists": obj_file.exists(),
        "object_path": str(obj_file),
        "kernel": kernel,
        "arch": platform.machine(),
        "ready_to_build": bool(clang_bin and libbpf_hdr and src_file.exists()),
        "ready_to_attach": bool(bpftool_bin and bpffs_mounted and (obj_file.exists() or (clang_bin and libbpf_hdr and src_file.exists()))),
    }


def _ensure_bpffs_mounted() -> bool:
    bpf_root = Path("/sys/fs/bpf")
    if not bpf_root.exists():
        return False
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
        if " /sys/fs/bpf bpf " in mounts:
            return True
    except OSError:
        pass
    res = _run_cmd(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], timeout=8)
    return res.returncode == 0


def build_xdp_object() -> dict[str, Any]:
    """Compile fw_xdp.c into fw_xdp.o using clang -target bpf."""
    tc = detect_xdp_toolchain()
    if not tc["source_exists"]:
        return {"ok": False, "error": f"Código-fonte não encontrado: {tc['source_path']}"}
    if not tc["clang_installed"]:
        return {"ok": False, "error": "Pacote 'clang' não instalado (instale via Pacotes & Módulos -> eBPF / XDP)."}
    if not tc["libbpf_headers"]:
        return {"ok": False, "error": "Pacote 'libbpf-dev' não instalado (/usr/include/bpf/bpf_helpers.h ausente)."}

    src_dir = Path(tc["source_path"]).parent
    obj_path = src_dir / "fw_xdp.o"
    machine = platform.machine().lower()
    target_arch = "arm64" if machine in ("aarch64", "arm64") else ("arm" if machine.startswith("arm") else "x86")
    multiarch = "aarch64-linux-gnu" if target_arch == "arm64" else "x86_64-linux-gnu"
    gcc_bin = shutil.which("gcc")
    if gcc_bin:
        ma = _run_cmd([gcc_bin, "-print-multiarch"], timeout=5)
        if ma.returncode == 0 and ma.stdout.strip():
            multiarch = ma.stdout.strip()

    cmd = [
        "clang",
        "-O2",
        "-g",
        "-target", "bpf",
        "-Wall",
        "-Wextra",
        f"-D__TARGET_ARCH_{target_arch}",
        f"-I/usr/include/{multiarch}",
        "-c", str(src_dir / "fw_xdp.c"),
        "-o", str(obj_path),
    ]
    res = _run_cmd(cmd, timeout=45)
    if res.returncode != 0:
        return {
            "ok": False,
            "error": (res.stderr or res.stdout or "Erro ao compilar fw_xdp.c").strip()[:2000],
            "command": " ".join(cmd),
        }
    return {
        "ok": True,
        "object_path": str(obj_path),
        "size_bytes": obj_path.stat().st_size if obj_path.exists() else 0,
        "built_at": datetime.now(timezone.utc).isoformat(),
    }


def _update_config_map(enforce_drop: bool, syn_guard: bool, syn_pps_limit: int, drop_malformed: bool) -> None:
    if not XDP_MAP_CFG.exists() or not shutil.which("bpftool"):
        return
    vals = [
        (0, 1 if enforce_drop else 0),
        (1, 1 if syn_guard else 0),
        (2, max(100, min(10_000_000, int(syn_pps_limit)))),
        (3, 1 if drop_malformed else 0),
    ]
    for k, v in vals:
        _run_cmd(
            ["bpftool", "map", "update", "pinned", str(XDP_MAP_CFG), "key", "hex", *encode_u32_key_hex(k), "value", "hex", *encode_u64_val_hex(v)],
            timeout=5,
        )


def _count_map_entries(pin_path: Path) -> int:
    if not pin_path.exists() or not shutil.which("bpftool"):
        return 0
    res = _run_cmd(["bpftool", "-j", "map", "dump", "pinned", str(pin_path)], timeout=8)
    if res.returncode != 0:
        return 0
    try:
        rows = json.loads(res.stdout or "[]")
        return len(rows) if isinstance(rows, list) else 0
    except json.JSONDecodeError:
        return 0


def read_xdp_stats_direct() -> dict[str, Any]:
    """Read pinned per-CPU stats and attached interface map directly (root)."""
    bpftool = shutil.which("bpftool")
    if not bpftool:
        return {
            "available": False,
            "attached": {},
            "counters": {name: {"packets": 0, "bytes": 0} for name in XDP_STAT_NAMES.values()},
            "total_drops": 0,
            "drop_bytes": 0,
            "map_entries": {"whitelist_lpm": 0, "blacklist_hash": 0, "blacklist_lpm": 0},
        }
    attached_res = _run_cmd([bpftool, "-j", "net", "list"], timeout=5)
    attached = parse_bpftool_net_attached(attached_res.stdout) if attached_res.returncode == 0 else {}
    if XDP_MAP_STATS.exists():
        st_res = _run_cmd([bpftool, "-j", "map", "dump", "pinned", str(XDP_MAP_STATS)], timeout=5)
        parsed = parse_bpftool_stats_dump(st_res.stdout) if st_res.returncode == 0 else parse_bpftool_stats_dump("")
    else:
        parsed = parse_bpftool_stats_dump("")
    parsed["attached"] = attached
    parsed["pinned"] = XDP_PROG_PIN.exists()
    parsed["map_entries"] = {
        "whitelist_lpm": _count_map_entries(XDP_MAP_WL),
        "blacklist_hash": _count_map_entries(XDP_MAP_BL_HASH),
        "blacklist_lpm": _count_map_entries(XDP_MAP_BL_LPM),
    }
    return parsed


def _detach_iface(iface: str) -> None:
    if not _IFACE_SAFE_RE.match(iface):
        return
    if shutil.which("bpftool"):
        _run_cmd(["bpftool", "net", "detach", "xdpdrv", "dev", iface], timeout=5)
        _run_cmd(["bpftool", "net", "detach", "xdpgeneric", "dev", iface], timeout=5)
    if shutil.which("ip"):
        _run_cmd(["ip", "link", "set", "dev", iface, "xdp", "off"], timeout=5)


def detach_xdp_direct(interfaces: Optional[list[str]] = None) -> dict[str, Any]:
    targets = list(interfaces or [])
    if not targets and shutil.which("bpftool"):
        res = _run_cmd(["bpftool", "-j", "net", "list"], timeout=5)
        if res.returncode == 0:
            for dev, meta in parse_bpftool_net_attached(res.stdout).items():
                if "fw_xdp" in meta.get("name", ""):
                    targets.append(dev)
    detached: list[str] = []
    for ifc in sorted(set(targets)):
        _detach_iface(ifc)
        detached.append(ifc)
    if not interfaces and XDP_PIN_DIR.exists():
        shutil.rmtree(XDP_PIN_DIR, ignore_errors=True)
    return {"ok": True, "detached": detached}


def apply_xdp_direct(
    enabled: bool,
    mode: str = "auto",
    dry_run: bool = False,
    interfaces: Optional[list[str]] = None,
    syn_guard_enabled: bool = False,
    syn_pps_limit: int = 5000,
    drop_malformed: bool = True,
) -> dict[str, Any]:
    """Load/pin fw_xdp.o, attach to WAN interfaces (auto: drv -> generic), and configure runtime map."""
    if not enabled:
        return detach_xdp_direct(interfaces or None)

    tc = detect_xdp_toolchain()
    if not tc["bpftool_installed"]:
        return {"ok": False, "error": "Pacote 'bpftool' não instalado (Pacotes & Módulos -> eBPF / XDP)."}
    if not _ensure_bpffs_mounted():
        return {"ok": False, "error": "Sistema de arquivos /sys/fs/bpf não está montado ou disponível neste kernel."}

    obj_path = Path(tc["object_path"])
    if not obj_path.exists():
        bres = build_xdp_object()
        if not bres.get("ok"):
            return bres

    _ensure_memlock()
    target_ifaces = [i for i in (interfaces or []) if _IFACE_SAFE_RE.match(i)]
    if not target_ifaces:
        return {"ok": False, "error": "Nenhuma interface WAN válida selecionada para acoplar o filtro XDP."}

    # Load and pin program + maps if not already pinned
    if not XDP_PROG_PIN.exists():
        XDP_PIN_DIR.mkdir(parents=True, exist_ok=True)
        load_res = _run_cmd(
            ["bpftool", "prog", "load", str(obj_path), str(XDP_PROG_PIN), "type", "xdp", "pinmaps", str(XDP_PIN_DIR)],
            timeout=20,
        )
        if load_res.returncode != 0:
            shutil.rmtree(XDP_PIN_DIR, ignore_errors=True)
            return {
                "ok": False,
                "error": f"Falha ao carregar programa eBPF no verificador do kernel: {(load_res.stderr or load_res.stdout).strip()[:800]}",
            }

    _update_config_map(
        enforce_drop=not dry_run,
        syn_guard=syn_guard_enabled,
        syn_pps_limit=syn_pps_limit,
        drop_malformed=drop_malformed,
    )

    attached: dict[str, str] = {}
    errors: list[str] = []
    for ifc in target_ifaces:
        modes_to_try = ["xdpdrv", "xdpgeneric"] if mode == "auto" else (["xdpdrv"] if mode == "drv" else ["xdpgeneric"])
        ok_mode = None
        last_err = ""
        for m in modes_to_try:
            att = _run_cmd(["bpftool", "net", "attach", m, "pinned", str(XDP_PROG_PIN), "dev", ifc, "overwrite"], timeout=10)
            if att.returncode == 0:
                ok_mode = "drv" if m == "xdpdrv" else "generic"
                break
            last_err = (att.stderr or att.stdout).strip()[:300]
        if ok_mode:
            attached[ifc] = ok_mode
        else:
            errors.append(f"{ifc}: {last_err}")

    return {
        "ok": bool(attached),
        "attached": attached,
        "errors": errors,
        "error": "; ".join(errors) if (not attached and errors) else None,
        "stats": read_xdp_stats_direct(),
    }


def _dump_map_keys_hex(pin_path: Path) -> list[list[str]]:
    if not pin_path.exists():
        return []
    res = _run_cmd(["bpftool", "-j", "map", "dump", "pinned", str(pin_path)], timeout=12)
    if res.returncode != 0:
        return []
    try:
        rows = json.loads(res.stdout or "[]")
    except json.JSONDecodeError:
        return []
    keys: list[list[str]] = []
    if isinstance(rows, list):
        for r in rows:
            if isinstance(r, dict) and isinstance(r.get("key"), list):
                keys.append([str(x) for x in r["key"]])
    return keys


def _exec_bpftool_batch(lines: list[str]) -> tuple[bool, str]:
    if not lines:
        return True, ""
    if not shutil.which("bpftool"):
        return False, "bpftool ausente"
    with tempfile.NamedTemporaryFile("w", prefix="fw_xdp_", suffix=".batch", delete=False, encoding="utf-8") as tmp:
        tmp.write("\n".join(lines) + "\n")
        batch_path = Path(tmp.name)
    try:
        os.chmod(batch_path, 0o600)
        res = _run_cmd(["bpftool", "batch", "file", str(batch_path)], timeout=30)
        return res.returncode == 0, (res.stderr or res.stdout).strip()[:600]
    finally:
        try:
            batch_path.unlink(missing_ok=True)
        except OSError:
            pass


def sync_xdp_maps_direct(
    whitelist_cidrs: list[str],
    blacklist_exact: list[str],
    blacklist_cidrs: list[str],
    source_tag: str = "ips",
    replace: bool = True,
) -> dict[str, Any]:
    """Batch-sync whitelist LPM, blacklist exact hash, and blacklist CIDR LPM maps."""
    if not (XDP_MAP_WL.exists() and XDP_MAP_BL_HASH.exists() and XDP_MAP_BL_LPM.exists()):
        return {"ok": False, "skipped": True, "reason": "Mapas BPF ainda não fixados em /sys/fs/bpf/fw_xdp."}

    tag_val = f"{XDP_SOURCE_TAGS.get(source_tag, 1):02x}"
    lines: list[str] = []

    def _build_sync(pin_path: Path, desired: dict[tuple[str, ...], str], val_byte: str) -> int:
        if replace:
            for existing in _dump_map_keys_hex(pin_path):
                kt = tuple(existing)
                if kt not in desired:
                    lines.append(f"map delete pinned {pin_path} key hex {' '.join(existing)}")
        for kt in desired:
            lines.append(f"map update pinned {pin_path} key hex {' '.join(kt)} value hex {val_byte}")
        return len(desired)

    wl_dict = {tuple(encode_lpm_v4_key_hex(c)): "01" for c in whitelist_cidrs[:4000]}
    bl_hash_dict = {tuple(encode_ipv4_hash_key_hex(ip)): tag_val for ip in blacklist_exact[:MAX_XDP_HASH_ENTRIES]}
    bl_lpm_dict = {tuple(encode_lpm_v4_key_hex(c)): tag_val for c in blacklist_cidrs[:MAX_XDP_LPM_ENTRIES]}

    n_wl = _build_sync(XDP_MAP_WL, wl_dict, "01")
    n_bh = _build_sync(XDP_MAP_BL_HASH, bl_hash_dict, tag_val)
    n_bl = _build_sync(XDP_MAP_BL_LPM, bl_lpm_dict, tag_val)

    # Execute in chunks of 4000 lines to keep bpftool batch fast and bounded
    errors: list[str] = []
    for i in range(0, len(lines), 4000):
        ok, err = _exec_bpftool_batch(lines[i:i + 4000])
        if not ok and err:
            errors.append(err)

    return {
        "ok": not errors,
        "whitelist_lpm": n_wl,
        "blacklist_hash": n_bh,
        "blacklist_lpm": n_bl,
        "operations": len(lines),
        "errors": errors,
    }


def update_xdp_entry_direct(op: str, target: str, list_type: str = "blacklist", source_tag: str = "manual") -> dict[str, Any]:
    """O(1) single-entry add/delete directly on pinned BPF hash or LPM trie."""
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError as exc:
        return {"ok": False, "error": f"IP/CIDR inválido: {exc}"}
    if net.version != 4:
        return {"ok": True, "skipped": True, "reason": "XDP Fast-Path atual cobre apenas IPv4."}

    if list_type == "whitelist":
        pin = XDP_MAP_WL
        key_hex = encode_lpm_v4_key_hex(str(net))
    elif net.prefixlen == 32:
        pin = XDP_MAP_BL_HASH
        key_hex = encode_ipv4_hash_key_hex(str(net.network_address))
    else:
        pin = XDP_MAP_BL_LPM
        key_hex = encode_lpm_v4_key_hex(str(net))

    if not pin.exists() or not shutil.which("bpftool"):
        return {"ok": False, "skipped": True, "reason": "Mapa XDP não está ativo."}

    if op == "add":
        val_byte = f"{XDP_SOURCE_TAGS.get(source_tag, 1):02x}"
        res = _run_cmd(["bpftool", "map", "update", "pinned", str(pin), "key", "hex", *key_hex, "value", "hex", val_byte], timeout=5)
    else:
        res = _run_cmd(["bpftool", "map", "delete", "pinned", str(pin), "key", "hex", *key_hex], timeout=5)
        if res.returncode != 0 and "not found" in (res.stderr or "").lower():
            return {"ok": True, "target": str(net), "op": op}
    return {"ok": res.returncode == 0, "target": str(net), "op": op, "error": (res.stderr or "").strip()[:300] or None}


# --- High-level manager used by FastAPI (routes all privileged calls through fw-engine RPC) ---

class XdpManager:
    def __init__(
        self,
        settings: Settings,
        firewall: NftablesManager,
        zones_manager: Optional[Any] = None,
        ips_manager: Optional[Any] = None,
        crowdsec_manager: Optional[Any] = None,
    ):
        self.settings = settings
        self.firewall = firewall
        self.zones = zones_manager
        self.ips = ips_manager
        self.crowdsec = crowdsec_manager
        self.config_file = settings.data_dir / "xdp.json"
        self._lock = threading.RLock()

    @property
    def _eng(self) -> Optional[Any]:
        return getattr(self.firewall, "engine_client", None)

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = json.loads(json.dumps(DEFAULT_XDP_CONFIG))
            if self.config_file.exists():
                try:
                    stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(stored, dict):
                        for k in DEFAULT_XDP_CONFIG:
                            if k in stored:
                                cfg[k] = stored[k]
                except (OSError, json.JSONDecodeError):
                    pass
            return cfg

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def resolve_target_interfaces(self, cfg: dict[str, Any]) -> list[str]:
        explicit = [str(i).strip() for i in (cfg.get("interfaces") or []) if _IFACE_SAFE_RE.match(str(i).strip())]
        if explicit:
            return explicit
        if self.zones:
            try:
                zcfg = self.zones.load_config()
                wans = [
                    str(p["interface"])
                    for p in (zcfg.get("ports") or [])
                    if p.get("role") in ("WAN1", "WAN2") and p.get("interface")
                ]
                if wans:
                    return wans
            except Exception:
                pass
        return []

    def _collect_sync_payload(self, cfg: dict[str, Any]) -> dict[str, list[str]]:
        wl: list[str] = []
        bl_raw: list[str] = []
        if self.ips:
            try:
                icfg = self.ips.load_config()
                wl.extend(str(c) for c in (icfg.get("whitelist_cidrs") or []))
                if cfg.get("sync_ips_bans", True):
                    for b in (icfg.get("banned_ips") or []):
                        if isinstance(b, dict) and b.get("ip"):
                            bl_raw.append(str(b["ip"]))
                feeds_dir = getattr(self.ips, "feeds_dir", self.settings.data_dir / "ips_feeds")
                if feeds_dir.exists():
                    for fpath in sorted(feeds_dir.glob("*.txt")):
                        is_geo = fpath.name.startswith("geo_")
                        if is_geo and not cfg.get("sync_geoip", True):
                            continue
                        if (not is_geo) and not cfg.get("sync_ips_feeds", True):
                            continue
                        try:
                            for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                                ln = line.strip()
                                if ln and not ln.startswith("#"):
                                    bl_raw.append(ln)
                        except OSError:
                            continue
            except Exception:
                pass

        if cfg.get("sync_crowdsec", True) and self.crowdsec:
            try:
                cs_st = self.crowdsec.get_status()
                for d in (cs_st.get("decisions") or []):
                    val = str(d.get("value") or "").strip()
                    if val:
                        bl_raw.append(val)
            except Exception:
                pass

        # Validate whitelist IPv4 CIDRs
        wl_v4: list[str] = []
        for raw in wl:
            try:
                n = ipaddress.ip_network(raw.strip(), strict=False)
                if n.version == 4:
                    wl_v4.append(str(n))
            except ValueError:
                continue

        exact, cidrs = split_ipv4_targets(bl_raw)
        return {"whitelist_cidrs": sorted(set(wl_v4)), "blacklist_exact": exact, "blacklist_cidrs": cidrs}

    def get_status(self) -> dict[str, Any]:
        cfg = self.load_config()
        resolved_ifaces = self.resolve_target_interfaces(cfg)
        if self._eng is not None:
            try:
                raw = self._eng.call("xdp_status", {}, timeout=6.0)
                return {
                    "config": cfg,
                    "resolved_interfaces": resolved_ifaces,
                    "toolchain": raw.get("toolchain") or {},
                    "stats": raw.get("stats") or {},
                    "active": bool((raw.get("stats") or {}).get("attached")),
                }
            except Exception as exc:
                return {
                    "config": cfg,
                    "resolved_interfaces": resolved_ifaces,
                    "toolchain": detect_xdp_toolchain(),
                    "stats": {"available": False, "attached": {}, "total_drops": 0, "map_entries": {}},
                    "active": False,
                    "error": str(exc),
                }
        tc = detect_xdp_toolchain()
        st = read_xdp_stats_direct()
        return {
            "config": cfg,
            "resolved_interfaces": resolved_ifaces,
            "toolchain": tc,
            "stats": st,
            "active": bool(st.get("attached")),
        }

    def get_stats_only(self) -> dict[str, Any]:
        if self._eng is not None:
            try:
                return dict(self._eng.call("xdp_read_stats", {}, timeout=4.0))
            except Exception:
                return {"available": False, "attached": {}, "total_drops": 0, "drop_bytes": 0, "map_entries": {}}
        return read_xdp_stats_direct()

    def build(self, actor: str) -> dict[str, Any]:
        if self._eng is not None:
            res = dict(self._eng.call("xdp_build", {}, timeout=50.0))
        else:
            res = build_xdp_object()
        if res.get("ok"):
            cfg = self.load_config()
            cfg["last_build_at"] = datetime.now(timezone.utc).isoformat()
            cfg["last_error"] = None
            self.save_config(cfg)
            self.firewall.log_audit(actor, "xdp_build", f"fw_xdp.o compilado ({res.get('size_bytes', 0)} bytes)")
        return res

    def apply_settings(self, updates: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            for key in (
                "enabled", "dry_run", "mode", "interfaces",
                "sync_ips_bans", "sync_ips_feeds", "sync_geoip", "sync_crowdsec",
                "syn_guard_enabled", "syn_pps_limit", "drop_malformed",
            ):
                if key in updates and updates[key] is not None:
                    cfg[key] = updates[key]
            self.save_config(cfg)

            ifaces = self.resolve_target_interfaces(cfg)
            payload = {
                "enabled": bool(cfg["enabled"]),
                "mode": str(cfg.get("mode") or "auto"),
                "dry_run": bool(cfg.get("dry_run")),
                "interfaces": ifaces,
                "syn_guard_enabled": bool(cfg.get("syn_guard_enabled")),
                "syn_pps_limit": int(cfg.get("syn_pps_limit") or 5000),
                "drop_malformed": bool(cfg.get("drop_malformed", True)),
            }
            if self._eng is not None:
                res = dict(self._eng.call("xdp_apply", payload, timeout=45.0))
            else:
                res = apply_xdp_direct(**payload)

            if not res.get("ok") and res.get("error"):
                cfg["last_error"] = str(res["error"])[:400]
                self.save_config(cfg)
            else:
                cfg["last_error"] = None
                self.save_config(cfg)

            sync_result: dict[str, Any] = {}
            if cfg["enabled"] and res.get("ok"):
                sync_result = self.sync_maps(actor=actor, replace=True)

            self.firewall.log_audit(
                actor,
                "xdp_settings",
                f"enabled={cfg['enabled']} mode={cfg['mode']} dry_run={cfg['dry_run']} ifaces={','.join(ifaces) or 'auto'}",
            )
            return {"result": res, "sync": sync_result, "status": self.get_status()}

    def sync_maps(self, actor: str = "system", replace: bool = True) -> dict[str, Any]:
        cfg = self.load_config()
        data = self._collect_sync_payload(cfg)
        params = {
            "whitelist_cidrs": data["whitelist_cidrs"],
            "blacklist_exact": data["blacklist_exact"],
            "blacklist_cidrs": data["blacklist_cidrs"],
            "source_tag": "ips",
            "replace": bool(replace),
        }
        if self._eng is not None:
            res = dict(self._eng.call("xdp_sync_maps", params, timeout=40.0))
        else:
            res = sync_xdp_maps_direct(**params)

        cfg["last_sync_at"] = datetime.now(timezone.utc).isoformat()
        self.save_config(cfg)
        if res.get("ok"):
            self.firewall.log_audit(
                actor,
                "xdp_sync",
                f"wl={res.get('whitelist_lpm', 0)} bl_hash={res.get('blacklist_hash', 0)} bl_lpm={res.get('blacklist_lpm', 0)}",
            )
        return res

    def sync_single_ban(self, op: str, target: str, source_tag: str = "manual") -> None:
        """Best-effort hot-path sync called on IPS/Suricata/CrowdSec ban & unban."""
        try:
            cfg = self.load_config()
            if not cfg.get("enabled"):
                return
            if source_tag == "crowdsec" and not cfg.get("sync_crowdsec", True):
                return
            if source_tag in ("manual", "suricata", "ips", "login_bruteforce") and not cfg.get("sync_ips_bans", True):
                return
            tag = source_tag if source_tag in XDP_SOURCE_TAGS else "ips"
            if self._eng is not None:
                self._eng.call(
                    "xdp_update_entry",
                    {"op": op, "target": target, "list_type": "blacklist", "source_tag": tag},
                    timeout=5.0,
                )
            else:
                update_xdp_entry_direct(op, target, list_type="blacklist", source_tag=tag)
        except Exception:
            pass

    def detach(self, actor: str, interfaces: Optional[list[str]] = None) -> dict[str, Any]:
        if self._eng is not None:
            res = dict(self._eng.call("xdp_detach", {"interfaces": interfaces or []}, timeout=15.0))
        else:
            res = detach_xdp_direct(interfaces or None)
        cfg = self.load_config()
        cfg["enabled"] = False
        self.save_config(cfg)
        self.firewall.log_audit(actor, "xdp_detach", f"desacoplado={','.join(res.get('detached') or [])}")
        return {"result": res, "status": self.get_status()}
