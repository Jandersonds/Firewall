"""Native nftables data-plane manager (inet IPv4/IPv6 atomic transactions, O(1) sets & auto-rollback)."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

from .config import Settings
from .models import (
    BUILTIN_CHAINS,
    VALID_TABLES,
    FlushRequest,
    MasqueradeCreate,
    PolicyUpdate,
    PortForwardCreate,
    PresetApplyRequest,
    RuleCreate,
    RuleMoveRequest,
)
from .network_manager import NetworkManager

TABLE_MAP: dict[str, str] = {
    "filter": "fw_filter",
    "nat": "fw_nat",
    "mangle": "fw_mangle",
}

NFT_FAMILY = "inet"

# Static O(1) interval sets (auto-merge avoids overlap failures from Threat Intel feeds)
# Dynamic timeout sets omit auto-merge so per-element TTLs remain accurate on nftables 1.0.x.
BASE_FILTER_SETS: list[dict[str, Any]] = [
    {"name": "ips_whitelist", "type": "ipv4_addr", "flags": ("interval",), "auto_merge": True},
    {"name": "ips_banlist", "type": "ipv4_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "ips_feeds", "type": "ipv4_addr", "flags": ("interval",), "auto_merge": True},
    {"name": "ips_geoip", "type": "ipv4_addr", "flags": ("interval",), "auto_merge": True},
    {"name": "crowdsec_ban_v4", "type": "ipv4_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "crowdsec_ban_v6", "type": "ipv6_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "quarantine_v4", "type": "ipv4_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "ndpi_blocked_v4", "type": "ipv4_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "ztna_authorized_v4", "type": "ipv4_addr", "flags": ("interval", "timeout"), "auto_merge": False},
    {"name": "net_objects_v4", "type": "ipv4_addr", "flags": ("interval",), "auto_merge": True},
    {"name": "fw_syn_in", "type": "ipv4_addr", "flags": ("dynamic", "timeout"), "auto_merge": False, "size": 65535, "timeout": "1m"},
    {"name": "fw_icmp_in", "type": "ipv4_addr", "flags": ("dynamic", "timeout"), "auto_merge": False, "size": 65535, "timeout": "1m"},
    {"name": "fw_syn_fwd", "type": "ipv4_addr", "flags": ("dynamic", "timeout"), "auto_merge": False, "size": 65535, "timeout": "1m"},
    {"name": "fw_icmp_fwd", "type": "ipv4_addr", "flags": ("dynamic", "timeout"), "auto_merge": False, "size": 65535, "timeout": "1m"},
]

ALLOWED_MANAGED_SETS = {s["name"] for s in BASE_FILTER_SETS}

BASE_CHAIN_DEFS: dict[str, dict[str, tuple[str, str, str]]] = {
    "filter": {
        "INPUT": ("filter", "input", "filter"),
        "FORWARD": ("filter", "forward", "filter"),
        "OUTPUT": ("filter", "output", "filter"),
    },
    "nat": {
        "PREROUTING": ("nat", "prerouting", "dstnat"),
        "INPUT": ("nat", "input", "100"),
        "OUTPUT": ("nat", "output", "-100"),
        "POSTROUTING": ("nat", "postrouting", "srcnat"),
    },
    "mangle": {
        "PREROUTING": ("filter", "prerouting", "mangle"),
        "INPUT": ("filter", "input", "mangle"),
        "FORWARD": ("filter", "forward", "mangle"),
        "OUTPUT": ("route", "output", "mangle"),
        "POSTROUTING": ("filter", "postrouting", "mangle"),
    },
}

_UNIT_MAP = {
    "s": "second",
    "sec": "second",
    "second": "second",
    "m": "minute",
    "min": "minute",
    "minute": "minute",
    "h": "hour",
    "hour": "hour",
    "d": "day",
    "day": "day",
}

_REJECT_MAP = {
    "tcp-reset": "tcp reset",
    "icmp-port-unreachable": "icmpx type port-unreachable",
    "icmp-net-unreachable": "icmpx type no-route",
    "icmp-host-unreachable": "icmpx type host-unreachable",
    "icmp-admin-prohibited": "icmpx type admin-prohibited",
    "icmp-proto-unreachable": "icmp type prot-unreachable",
}

_DURATION_RE = re.compile(r"^\d{1,6}[smhd]$")


class NftablesError(RuntimeError):
    """Raised when an nftables command or validation fails."""


def nft_table_name(logical_table: str) -> str:
    if logical_table not in TABLE_MAP:
        raise NftablesError(f"Tabela inválida: {logical_table}")
    return TABLE_MAP[logical_table]


def _nft_quote(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{escaped}"'


def _format_nft_limit(rate: str, burst: Optional[int] = None) -> str:
    cleaned = (rate or "").strip().lower()
    if "/" not in cleaned:
        return cleaned
    num, unit = cleaned.split("/", 1)
    nft_unit = _UNIT_MAP.get(unit, unit)
    out = f"{num}/{nft_unit}"
    if burst is not None and burst > 0:
        out += f" burst {int(burst)} packets"
    return out


def _format_nft_ports(spec: str) -> str:
    parts = [p.strip().replace(":", "-") for p in spec.split(",") if p.strip()]
    if len(parts) == 1:
        return parts[0]
    return "{ " + ", ".join(parts) + " }"


def _ip_family_keyword(cidr_or_ip: str) -> str:
    clean = cidr_or_ip.lstrip("!").strip()
    net = ipaddress.ip_network(clean, strict=False)
    return "ip6" if net.version == 6 else "ip"


def _format_nft_nat_target(kind: str, endpoint: str) -> str:
    ep = endpoint.strip()
    if ep.startswith("["):
        return f"{kind} ip6 to {ep}"
    if ep.count(":") > 1:
        return f"{kind} ip6 to {ep}"
    return f"{kind} ip to {ep}"


def _render_set_def(spec: dict[str, Any]) -> str:
    lines = [f"    set {spec['name']} {{", f"        type {spec['type']}"]
    if spec.get("size"):
        lines.append(f"        size {int(spec['size'])}")
    flags = spec.get("flags") or ()
    if flags:
        lines.append(f"        flags {', '.join(flags)}")
    if spec.get("auto_merge"):
        lines.append("        auto-merge")
    if spec.get("timeout"):
        lines.append(f"        timeout {spec['timeout']}")
    lines.append("    }")
    return "\n".join(lines)


def render_base_tables_nft() -> str:
    """Render the atomic base nftables skeleton covering filter, nat, and mangle (inet family)."""
    blocks: list[str] = []
    for logical in VALID_TABLES:
        tname = TABLE_MAP[logical]
        lines = [f"table {NFT_FAMILY} {tname} {{"]
        if logical == "filter":
            for sdef in BASE_FILTER_SETS:
                lines.append(_render_set_def(sdef))
        for cname, (ctype, chook, cprio) in BASE_CHAIN_DEFS[logical].items():
            lines.append(f"    chain {cname} {{")
            lines.append(f"        type {ctype} hook {chook} priority {cprio}; policy accept;")
            lines.append("    }")
        lines.append("}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def _extract_expr_addr(node: Any) -> str:
    if isinstance(node, str):
        return node
    if isinstance(node, dict):
        if "prefix" in node:
            p = node["prefix"]
            return f"{p.get('addr')}/{p.get('len')}"
        if "set" in node and isinstance(node["set"], list):
            return "{" + ",".join(_extract_expr_addr(x) for x in node["set"][:6]) + ("..." if len(node["set"]) > 6 else "") + "}"
        if "range" in node and isinstance(node["range"], list):
            return "-".join(str(x) for x in node["range"])
    return str(node)


def _format_rule_expr_summary(expr_list: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract normalized UI fields from an nftables JSON rule `expr` array."""
    packets = 0
    bytes_cnt = 0
    target = "—"
    protocol = "all"
    in_if = "*"
    out_if = "*"
    src = "any"
    dst = "any"
    extras: list[str] = []

    for item in expr_list or []:
        if "counter" in item and isinstance(item["counter"], dict):
            packets = int(item["counter"].get("packets") or 0)
            bytes_cnt = int(item["counter"].get("bytes") or 0)
        elif "match" in item and isinstance(item["match"], dict):
            m = item["match"]
            op = m.get("op", "==")
            left = m.get("left", {})
            right = m.get("right")
            neg = "!" if op == "!=" else ""

            if isinstance(left, dict) and "meta" in left:
                key = left["meta"].get("key")
                if key == "iifname":
                    in_if = f"{neg}{right}"
                elif key == "oifname":
                    out_if = f"{neg}{right}"
                elif key == "l4proto":
                    protocol = str(right)
                elif key == "nfproto":
                    extras.append(f"nfproto {op} {right}")
                else:
                    extras.append(f"meta {key} {op} {right}")
            elif isinstance(left, dict) and "payload" in left:
                pl = left["payload"]
                p_proto = pl.get("protocol", "")
                p_field = pl.get("field", "")
                if p_proto in ("ip", "ip6") and p_field == "saddr":
                    src = f"{neg}{_extract_expr_addr(right)}"
                elif p_proto in ("ip", "ip6") and p_field == "daddr":
                    dst = f"{neg}{_extract_expr_addr(right)}"
                elif p_proto == "ether" and p_field == "saddr":
                    src = f"{neg}{right}"
                elif p_proto in ("tcp", "udp") and p_field in ("dport", "sport"):
                    protocol = p_proto
                    label = "dpt" if p_field == "dport" else "spt"
                    extras.append(f"{label}:{neg}{_extract_expr_addr(right)}")
                elif p_proto in ("icmp", "icmpv6"):
                    protocol = p_proto
                    extras.append(f"{p_proto} {p_field}={right}")
                elif p_proto in ("tcp", "udp") and p_field == "flags":
                    extras.append(f"flags {op} {right}")
                else:
                    extras.append(f"{p_proto}.{p_field} {op} {right}")
            elif isinstance(left, dict) and "ct" in left:
                ckey = left["ct"].get("key", "state")
                val = ",".join(right) if isinstance(right, list) else str(right)
                extras.append(f"ct {ckey} {val.upper()}")
            elif isinstance(left, dict) and "&" in left:
                extras.append(f"flags-mask {op} {right}")
        elif "limit" in item and isinstance(item["limit"], dict):
            lim = item["limit"]
            extras.append(f"limit {lim.get('rate')}/{lim.get('per')}")
        elif "accept" in item:
            target = "ACCEPT"
        elif "drop" in item:
            target = "DROP"
        elif "return" in item:
            target = "RETURN"
        elif "masquerade" in item:
            target = "MASQUERADE"
        elif "reject" in item:
            rej = item["reject"] or {}
            rtype = rej.get("type", "")
            rexpr = rej.get("expr", "")
            target = "REJECT"
            if rtype or rexpr:
                extras.append(f"reject {rtype} {rexpr}".strip())
        elif "jump" in item and isinstance(item["jump"], dict):
            target = str(item["jump"].get("target") or "JUMP")
        elif "goto" in item and isinstance(item["goto"], dict):
            target = str(item["goto"].get("target") or "GOTO")
        elif "dnat" in item and isinstance(item["dnat"], dict):
            target = "DNAT"
            d = item["dnat"]
            addr = d.get("addr", "")
            port = d.get("port")
            extras.append(f"to:{addr}{f':{port}' if port else ''}")
        elif "snat" in item and isinstance(item["snat"], dict):
            target = "SNAT"
            s = item["snat"]
            addr = s.get("addr", "")
            port = s.get("port")
            extras.append(f"to:{addr}{f':{port}' if port else ''}")
        elif "redirect" in item:
            target = "REDIRECT"
            rd = item["redirect"] or {}
            if isinstance(rd, dict) and rd.get("port"):
                extras.append(f"redir:{rd['port']}")
        elif "queue" in item and isinstance(item["queue"], dict):
            target = "NFQUEUE"
            extras.append(f"qnum:{item['queue'].get('num', 0)}")
        elif "log" in item and isinstance(item["log"], dict):
            target = "LOG"
            pref = item["log"].get("prefix")
            if pref:
                extras.append(f"prefix:{pref.strip()}")
        elif "mangle" in item and isinstance(item["mangle"], dict):
            target = "MARK"
            val = item["mangle"].get("value")
            extras.append(f"mark:{val}")
        elif "add" in item and isinstance(item["add"], dict):
            extras.append(f"dyn-set:{item['add'].get('set', '')}")

    return {
        "packets": packets,
        "bytes": bytes_cnt,
        "target": target,
        "protocol": protocol,
        "in_interface": in_if,
        "out_interface": out_if,
        "source": src,
        "destination": dst,
        "extra": " ".join(e for e in extras if e).strip(),
    }


def _extract_set_elements(raw_elems: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for el in raw_elems or []:
        if isinstance(el, dict) and "elem" in el:
            inner = el["elem"]
            val = _extract_expr_addr(inner.get("val")) if isinstance(inner, dict) else _extract_expr_addr(inner)
            entry: dict[str, Any] = {"value": val}
            if isinstance(inner, dict):
                if inner.get("timeout") is not None:
                    entry["timeout"] = inner["timeout"]
                if inner.get("expires") is not None:
                    entry["expires"] = inner["expires"]
                if inner.get("comment"):
                    entry["comment"] = inner["comment"]
            items.append(entry)
        else:
            items.append({"value": _extract_expr_addr(el)})
    return items


def parse_nft_json_table(logical_table: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Parse `nft -j list table inet fw_<table>` JSON into normalized chains, rules, and sets."""
    tname = TABLE_MAP.get(logical_table, logical_table)
    objects = payload.get("nftables") if isinstance(payload, dict) else []
    chains_map: dict[str, dict[str, Any]] = {}
    sets_list: list[dict[str, Any]] = []
    jump_refs: dict[str, int] = {}

    for obj in objects or []:
        if not isinstance(obj, dict):
            continue
        if "chain" in obj:
            c = obj["chain"]
            if c.get("table") and c.get("table") != tname:
                continue
            cname = str(c.get("name") or "")
            policy = str(c.get("policy") or "accept").upper() if c.get("hook") else None
            chains_map[cname] = {
                "name": cname,
                "builtin": bool(c.get("hook")) or cname in BUILTIN_CHAINS.get(logical_table, ()),
                "policy": policy,
                "hook": c.get("hook"),
                "type": c.get("type"),
                "prio": c.get("prio"),
                "packets": 0,
                "bytes": 0,
                "references": 0 if not c.get("hook") else None,
                "rules": [],
            }
        elif "set" in obj:
            s = obj["set"]
            if s.get("table") and s.get("table") != tname:
                continue
            elems = _extract_set_elements(s.get("elem"))
            sets_list.append({
                "name": str(s.get("name") or ""),
                "table": logical_table,
                "type": str(s.get("type") or "ipv4_addr"),
                "flags": list(s.get("flags") or []),
                "timeout": s.get("timeout"),
                "size": s.get("size"),
                "count": len(elems),
                "elements": elems[:250],
            })
        elif "rule" in obj:
            r = obj["rule"]
            if r.get("table") and r.get("table") != tname:
                continue
            cname = str(r.get("chain") or "")
            if cname not in chains_map:
                chains_map[cname] = {
                    "name": cname,
                    "builtin": cname in BUILTIN_CHAINS.get(logical_table, ()),
                    "policy": None,
                    "packets": 0,
                    "bytes": 0,
                    "references": 0,
                    "rules": [],
                }
            expr_list = r.get("expr") or []
            parsed = _format_rule_expr_summary(expr_list)
            handle = int(r.get("handle") or 0)
            num = len(chains_map[cname]["rules"]) + 1
            comment = str(r.get("comment") or "")
            chains_map[cname]["packets"] += parsed["packets"]
            chains_map[cname]["bytes"] += parsed["bytes"]

            if parsed["target"] not in ("ACCEPT", "DROP", "REJECT", "RETURN", "MASQUERADE", "DNAT", "SNAT", "REDIRECT", "LOG", "NFQUEUE", "MARK", "—"):
                jump_refs[parsed["target"]] = jump_refs.get(parsed["target"], 0) + 1

            spec = f"{parsed['protocol']} {parsed['in_interface']}->{parsed['out_interface']} {parsed['source']}->{parsed['destination']} {parsed['extra']} -> {parsed['target']}".strip()
            if comment:
                spec += f' comment "{comment}"'

            chains_map[cname]["rules"].append({
                "num": num,
                "handle": handle,
                "packets": parsed["packets"],
                "bytes": parsed["bytes"],
                "target": parsed["target"],
                "protocol": parsed["protocol"],
                "in_interface": parsed["in_interface"],
                "out_interface": parsed["out_interface"],
                "source": parsed["source"],
                "destination": parsed["destination"],
                "extra": parsed["extra"],
                "comment": comment,
                "spec": spec,
            })

    for cname, cnt in jump_refs.items():
        if cname in chains_map and not chains_map[cname]["builtin"]:
            chains_map[cname]["references"] = cnt

    return {"table": logical_table, "chains": list(chains_map.values()), "sets": sets_list}


def parse_nft_chain_counters(payload: dict[str, Any], direction: str) -> dict[str, tuple[int, int]]:
    """Parse `nft -j list chain inet fw_mangle <chain>` counters into {ip: (packets, bytes)}."""
    acct_re = re.compile(r"fw-acct-(?:up|down)-(\d+\.\d+\.\d+\.\d+)")
    parsed: dict[str, tuple[int, int]] = {}
    for obj in (payload.get("nftables") if isinstance(payload, dict) else []) or []:
        r = obj.get("rule") if isinstance(obj, dict) else None
        if not r:
            continue
        comment = str(r.get("comment") or "")
        ip = ""
        m = acct_re.search(comment)
        if m:
            ip = m.group(1)
        summary = _format_rule_expr_summary(r.get("expr") or [])
        if not ip:
            cand = summary["source"] if direction == "up" else summary["destination"]
            try:
                ipaddress.IPv4Address(cand)
                ip = cand
            except ValueError:
                continue
        parsed[ip] = (summary["packets"], summary["bytes"])
    return parsed


def build_nft_rule_expr(rule: RuleCreate) -> str:
    """Compile a validated RuleCreate schema into a pure nftables inet rule expression."""
    parts: list[str] = []

    if rule.in_interface:
        if rule.in_interface.startswith("!"):
            parts.append(f"iifname != {_nft_quote(rule.in_interface[1:])}")
        else:
            parts.append(f"iifname {_nft_quote(rule.in_interface)}")

    if rule.out_interface:
        if rule.out_interface.startswith("!"):
            parts.append(f"oifname != {_nft_quote(rule.out_interface[1:])}")
        else:
            parts.append(f"oifname {_nft_quote(rule.out_interface)}")

    if rule.source:
        fam = _ip_family_keyword(rule.source)
        if rule.source.startswith("!"):
            parts.append(f"{fam} saddr != {rule.source[1:]}")
        else:
            parts.append(f"{fam} saddr {rule.source}")

    if rule.destination:
        fam = _ip_family_keyword(rule.destination)
        if rule.destination.startswith("!"):
            parts.append(f"{fam} daddr != {rule.destination[1:]}")
        else:
            parts.append(f"{fam} daddr {rule.destination}")

    if rule.protocol == "icmp":
        parts.append("meta l4proto icmp")
    elif rule.protocol == "icmpv6":
        parts.append("meta l4proto ipv6-icmp")
    elif rule.protocol in ("gre", "esp", "ah"):
        parts.append(f"meta l4proto {rule.protocol}")
    elif rule.protocol in ("tcp", "udp") and not (rule.sport or rule.dport):
        parts.append(f"meta l4proto {rule.protocol}")

    if rule.sport and rule.protocol in ("tcp", "udp"):
        parts.append(f"{rule.protocol} sport {_format_nft_ports(rule.sport)}")

    if rule.dport and rule.protocol in ("tcp", "udp"):
        parts.append(f"{rule.protocol} dport {_format_nft_ports(rule.dport)}")

    if rule.states:
        st_str = ", ".join(s.lower() for s in rule.states)
        parts.append(f"ct state {{ {st_str} }}")

    if rule.limit:
        parts.append(f"limit rate {_format_nft_limit(rule.limit, rule.limit_burst)}")

    parts.append("counter")

    tgt = rule.target.upper()
    if tgt == "ACCEPT":
        parts.append("accept")
    elif tgt == "DROP":
        parts.append("drop")
    elif tgt == "RETURN":
        parts.append("return")
    elif tgt == "MASQUERADE":
        parts.append("masquerade")
    elif tgt == "DNAT" and rule.to_destination:
        parts.append(_format_nft_nat_target("dnat", rule.to_destination))
    elif tgt == "SNAT" and rule.to_source:
        parts.append(_format_nft_nat_target("snat", rule.to_source))
    elif tgt == "REJECT":
        if rule.reject_with and rule.reject_with in _REJECT_MAP:
            parts.append(f"reject with {_REJECT_MAP[rule.reject_with]}")
        elif rule.protocol == "tcp":
            parts.append("reject with tcp reset")
        else:
            parts.append("reject with icmpx type port-unreachable")
    elif tgt == "LOG":
        prefix = f"{rule.log_prefix} " if rule.log_prefix else "FW-LOG: "
        parts.append(f"log prefix {_nft_quote(prefix)}")
    else:
        parts.append(f"jump {rule.target}")

    if rule.comment:
        parts.append(f"comment {_nft_quote(rule.comment)}")

    return " ".join(parts)


class NftablesManager:
    """Atomic nftables data-plane controller (family inet: fw_filter, fw_nat, fw_mangle)."""

    def __init__(self, settings: Settings, network: NetworkManager, engine_client: Optional[Any] = None):
        self.settings = settings
        self.network = network
        self.engine_client = engine_client
        self._lock = threading.RLock()
        self._rollback_lock = threading.Lock()
        self._pending_rollback: Optional[dict[str, Any]] = None
        self._rollback_timer: Optional[threading.Timer] = None
        self._dirty: bool = False
        self._bootstrapped: bool = False

        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.settings.snapshots_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

    # --- Low-level execution ---

    def _run(
        self,
        args: list[str],
        stdin_text: Optional[str] = None,
        timeout: int = 15,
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
            raise NftablesError(f"Comando não encontrado: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise NftablesError(f"Tempo limite excedido: {' '.join(args)}") from exc

    def _exec_nft(self, args: list[str], stdin_text: Optional[str] = None, timeout: int = 15) -> str:
        cmd = [self.settings.nft_bin, *args]
        res = self._run(cmd, stdin_text=stdin_text, timeout=timeout)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Erro desconhecido no nftables").strip()
            raise NftablesError(err)
        return res.stdout

    def apply_nft_script(self, script: str, dry_run: bool = False, timeout: int = 20) -> str:
        """Apply an nftables script in a single 100% atomic kernel transaction via `nft -f -` or fw-engine RPC."""
        if self.engine_client is not None:
            try:
                res = self.engine_client.call(
                    "apply_nft_ruleset",
                    {"script": script, "dry_run": bool(dry_run), "timeout": int(timeout)},
                    timeout=max(25.0, float(timeout) + 5.0),
                )
                return str((res or {}).get("output") or "")
            except Exception as exc:
                raise NftablesError(str(exc)) from exc
        args = ["-c", "-f", "-"] if dry_run else ["-f", "-"]
        return self._exec_nft(args, stdin_text=script, timeout=timeout)

    def exec_rule_batch(self, lines: list[str], dry_run: bool = False) -> None:
        clean = [ln.strip() for ln in lines if ln and ln.strip()]
        if not clean:
            return
        self.apply_nft_script("\n".join(clean) + "\n", dry_run=dry_run)

    build_nft_rule_expr = staticmethod(build_nft_rule_expr)

    def get_version(self) -> str:
        if self.engine_client is not None:
            try:
                res = self.engine_client.call("get_nft_version", timeout=5.0)
                return str((res or {}).get("version") or "nft ausente")
            except Exception:
                return "engine indisponível"
        try:
            res = self._run([self.settings.nft_bin, "--version"])
        except NftablesError:
            return "nft ausente"
        if res.returncode == 0:
            return res.stdout.strip()
        return "desconhecida"

    def ensure_base_tables(self, force: bool = False) -> None:
        if self._bootstrapped and not force:
            return
        with self._lock:
            self.apply_nft_script(render_base_tables_nft())
            self._bootstrapped = True

    def _list_table_json(self, logical_table: str) -> dict[str, Any]:
        if self.engine_client is not None:
            try:
                return self.engine_client.call("list_nft_table_json", {"table": logical_table}, timeout=12.0)
            except Exception as exc:
                raise NftablesError(str(exc)) from exc
        tname = nft_table_name(logical_table)
        try:
            out = self._exec_nft(["-j", "list", "table", NFT_FAMILY, tname])
        except NftablesError as exc:
            if "No such file or directory" in str(exc):
                self.ensure_base_tables(force=True)
                out = self._exec_nft(["-j", "list", "table", NFT_FAMILY, tname])
            else:
                raise
        try:
            return json.loads(out or "{}")
        except json.JSONDecodeError as exc:
            raise NftablesError(f"Saída JSON inválida do nftables: {exc}") from exc

    def list_chain_json(self, logical_table: str, chain: str) -> dict[str, Any]:
        if self.engine_client is not None:
            try:
                return self.engine_client.call(
                    "list_nft_chain_json",
                    {"table": logical_table, "chain": chain},
                    timeout=10.0,
                )
            except Exception as exc:
                raise NftablesError(str(exc)) from exc
        tname = nft_table_name(logical_table)
        out = self._exec_nft(["-j", "list", "chain", NFT_FAMILY, tname, chain])
        try:
            return json.loads(out or "{}")
        except json.JSONDecodeError as exc:
            raise NftablesError(f"Saída JSON inválida ao ler chain {chain}: {exc}") from exc

    # --- High-level atomic helpers for NGFW modules ---

    def ensure_chain(
        self,
        logical_table: str,
        chain: str,
        chain_type: Optional[str] = None,
        hook: Optional[str] = None,
        priority: Optional[str] = None,
        policy: Optional[str] = None,
    ) -> None:
        tname = nft_table_name(logical_table)
        if chain_type and hook and priority is not None:
            pol = (policy or "accept").lower()
            script = f"add table {NFT_FAMILY} {tname}\nadd chain {NFT_FAMILY} {tname} {chain} {{ type {chain_type} hook {hook} priority {priority}; policy {pol}; }}\n"
        else:
            script = f"add table {NFT_FAMILY} {tname}\nadd chain {NFT_FAMILY} {tname} {chain}\n"
        self.apply_nft_script(script)

    def flush_chain(self, logical_table: str, chain: str) -> None:
        tname = nft_table_name(logical_table)
        self.apply_nft_script(f"flush chain {NFT_FAMILY} {tname} {chain}\n")

    def replace_chain_rules_atomic(
        self,
        logical_table: str,
        chain: str,
        rule_exprs: list[str],
    ) -> None:
        """Atomically declare, flush, and repopulate a custom chain in a single `nft -f -` transaction."""
        tname = nft_table_name(logical_table)
        lines = [
            f"add table {NFT_FAMILY} {tname}",
            f"add chain {NFT_FAMILY} {tname} {chain}",
            f"flush chain {NFT_FAMILY} {tname} {chain}",
        ]
        for expr in rule_exprs:
            lines.append(f"add rule {NFT_FAMILY} {tname} {chain} {expr}")
        self.apply_nft_script("\n".join(lines) + "\n")

    def remove_chain_safe(self, logical_table: str, chain: str) -> None:
        tname = nft_table_name(logical_table)
        try:
            self.apply_nft_script(f"flush chain {NFT_FAMILY} {tname} {chain}\ndelete chain {NFT_FAMILY} {tname} {chain}\n")
        except NftablesError:
            pass

    def delete_rules_by_comment_prefix(
        self,
        logical_table: str,
        prefix: str,
        chains: Optional[tuple[str, ...]] = None,
    ) -> int:
        """Delete all rules matching comment prefix atomically by handle."""
        tname = nft_table_name(logical_table)
        try:
            data = self.list_table(logical_table)
        except NftablesError:
            return 0
        deletes: list[str] = []
        for ch in data["chains"]:
            if chains and ch["name"] not in chains:
                continue
            for r in ch["rules"]:
                if (r.get("comment") or "").startswith(prefix) and r.get("handle"):
                    deletes.append(f"delete rule {NFT_FAMILY} {tname} {ch['name']} handle {r['handle']}")
        if deletes:
            self.exec_rule_batch(deletes)
        return len(deletes)

    # --- Native O(1) nftables Sets ---

    def _get_set_spec(self, set_name: str) -> Optional[dict[str, Any]]:
        return next((s for s in BASE_FILTER_SETS if s["name"] == set_name), None)

    def ensure_filter_set(self, set_name: str) -> None:
        spec = self._get_set_spec(set_name)
        if not spec:
            raise NftablesError(f"Set nftables não permitido: {set_name}")
        tname = TABLE_MAP["filter"]
        lines = [f"add table {NFT_FAMILY} {tname}", f"table {NFT_FAMILY} {tname} {{", _render_set_def(spec), "}"]
        self.apply_nft_script("\n".join(lines) + "\n")

    def sync_set_atomic(self, logical_table: str, set_name: str, elements: list[str]) -> int:
        """Atomically flush and replace elements of an O(1) nftables set."""
        tname = nft_table_name(logical_table)
        self.ensure_base_tables()
        clean_elems: list[str] = []
        seen: set[str] = set()
        for raw in elements:
            s = str(raw).strip()
            if not s or s in seen:
                continue
            try:
                net = ipaddress.ip_network(s, strict=False)
                max_p = 32 if net.version == 4 else 128
                norm = str(net.network_address) if net.prefixlen == max_p else str(net)
            except ValueError:
                continue
            if norm not in seen:
                seen.add(norm)
                clean_elems.append(norm)

        lines = [f"flush set {NFT_FAMILY} {tname} {set_name}"]
        chunk_size = 500
        for i in range(0, len(clean_elems), chunk_size):
            chunk = ", ".join(clean_elems[i : i + chunk_size])
            lines.append(f"add element {NFT_FAMILY} {tname} {set_name} {{ {chunk} }}")
        self.apply_nft_script("\n".join(lines) + "\n", timeout=30)
        return len(clean_elems)

    def add_set_element(
        self,
        set_name: str,
        element: str,
        timeout: Optional[str] = None,
        logical_table: str = "filter",
    ) -> None:
        if logical_table == "filter" and set_name not in ALLOWED_MANAGED_SETS:
            raise NftablesError(f"Set nftables inválido: '{set_name}'")
        tname = nft_table_name(logical_table)
        self.ensure_base_tables()
        net = ipaddress.ip_network(element.strip(), strict=False)
        max_p = 32 if net.version == 4 else 128
        norm = str(net.network_address) if net.prefixlen == max_p else str(net)

        spec = self._get_set_spec(set_name)
        supports_timeout = bool(spec and "timeout" in (spec.get("flags") or ()))
        if timeout and not _DURATION_RE.match(timeout.strip()):
            raise NftablesError(f"Timeout inválido: '{timeout}' (use ex: 30m, 4h, 24h, 7d).")

        elem_expr = f"{norm} timeout {timeout.strip()}" if (timeout and supports_timeout) else norm
        # Atomic delete+add safely refreshes TTLs across nftables 1.0.x without `destroy element`
        try:
            self.apply_nft_script(
                f"delete element {NFT_FAMILY} {tname} {set_name} {{ {norm} }}\n"
                f"add element {NFT_FAMILY} {tname} {set_name} {{ {elem_expr} }}\n"
            )
        except NftablesError:
            self.apply_nft_script(f"add element {NFT_FAMILY} {tname} {set_name} {{ {elem_expr} }}\n")

    def delete_set_element(self, set_name: str, element: str, logical_table: str = "filter") -> None:
        if logical_table == "filter" and set_name not in ALLOWED_MANAGED_SETS:
            raise NftablesError(f"Set nftables inválido: '{set_name}'")
        tname = nft_table_name(logical_table)
        net = ipaddress.ip_network(element.strip(), strict=False)
        max_p = 32 if net.version == 4 else 128
        norm = str(net.network_address) if net.prefixlen == max_p else str(net)
        try:
            self.apply_nft_script(f"delete element {NFT_FAMILY} {tname} {set_name} {{ {norm} }}\n")
        except NftablesError:
            pass

    def list_sets(self, logical_table: str = "filter") -> list[dict[str, Any]]:
        return self.list_table(logical_table).get("sets", [])

    # --- Audit logging ---

    def log_audit(
        self,
        actor: str,
        action: str,
        details: str,
        status: str = "ok",
        table: Optional[str] = None,
    ) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "table": table,
            "details": details,
            "status": status,
        }
        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            with self.settings.audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def get_audit_log(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.settings.audit_file.exists():
            return []
        try:
            lines = self.settings.audit_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        entries: list[dict[str, Any]] = []
        for raw in reversed(lines[-limit:]):
            try:
                entries.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return entries

    # --- Safe Mode / Atomic Auto-Rollback (60s) ---

    def get_rollback_status(self) -> dict[str, Any]:
        with self._rollback_lock:
            if not self._pending_rollback:
                return {"pending": False}
            remaining = max(0, int(self._pending_rollback["expires_at"] - time.time()))
            return {
                "pending": True,
                "reason": self._pending_rollback["reason"],
                "actor": self._pending_rollback["actor"],
                "remaining_seconds": remaining,
                "expires_at": self._pending_rollback["expires_at"],
            }

    def _arm_rollback(self, snapshot: str, reason: str, actor: str) -> None:
        timeout = self.settings.rollback_timeout_seconds
        with self._rollback_lock:
            if self._rollback_timer is not None:
                self._rollback_timer.cancel()
            expires_at = time.time() + timeout
            self._pending_rollback = {
                "snapshot": snapshot,
                "reason": reason,
                "actor": actor,
                "expires_at": expires_at,
            }
            timer = threading.Timer(timeout, self._auto_revert_callback)
            timer.daemon = True
            timer.start()
            self._rollback_timer = timer

    def _auto_revert_callback(self) -> None:
        with self._rollback_lock:
            pending = self._pending_rollback
            self._pending_rollback = None
            self._rollback_timer = None
        if not pending:
            return
        try:
            with self._lock:
                self._apply_restore_raw(pending["snapshot"])
            self.log_audit(
                actor="system",
                action="auto_rollback",
                details=f"Alteração '{pending['reason']}' revertida atomicamente (nftables) após timeout.",
                status="reverted",
            )
        except NftablesError as exc:
            self.log_audit(
                actor="system",
                action="auto_rollback",
                details=f"Falha no rollback automático nftables: {exc}",
                status="error",
            )

    def confirm_rollback(self, actor: str) -> dict[str, Any]:
        with self._rollback_lock:
            pending = self._pending_rollback
            if self._rollback_timer is not None:
                self._rollback_timer.cancel()
                self._rollback_timer = None
            self._pending_rollback = None
        if pending:
            self.log_audit(
                actor=actor,
                action="confirm_changes",
                details=f"Alteração '{pending['reason']}' confirmada manualmente.",
            )
        return {"confirmed": bool(pending)}

    def revert_rollback(self, actor: str) -> dict[str, Any]:
        with self._rollback_lock:
            pending = self._pending_rollback
            if self._rollback_timer is not None:
                self._rollback_timer.cancel()
                self._rollback_timer = None
            self._pending_rollback = None
        if not pending:
            raise NftablesError("Não há alteração pendente de rollback.")
        with self._lock:
            self._apply_restore_raw(pending["snapshot"])
        self.log_audit(
            actor=actor,
            action="manual_rollback",
            details=f"Alteração '{pending['reason']}' revertida atomicamente (nftables).",
            status="reverted",
        )
        return {"reverted": True, "reason": pending["reason"]}

    def _capture_if_safe(self, safe_mode: bool) -> Optional[str]:
        if not safe_mode:
            return None
        return self.export_rules()

    def _finalize_safe(self, snapshot: Optional[str], reason: str, actor: str) -> None:
        if snapshot is not None:
            self._arm_rollback(snapshot, reason, actor)

    # --- Inspection & Overview ---

    def _get_rule_specs(self, table: str) -> dict[str, list[str]]:
        parsed = self.list_table(table)
        return {c["name"]: [r["spec"] for r in c["rules"]] for c in parsed["chains"]}

    def list_table(self, table: str) -> dict[str, Any]:
        if table not in VALID_TABLES:
            raise NftablesError(f"Tabela inválida: {table}")
        with self._lock:
            raw = self._list_table_json(table)
        return parse_nft_json_table(table, raw)

    def get_overview(self) -> dict[str, Any]:
        tables_summary: dict[str, Any] = {}
        total_rules = 0
        sets_summary: list[dict[str, Any]] = []
        available = True
        last_error: Optional[str] = None
        for tbl in VALID_TABLES:
            try:
                parsed = self.list_table(tbl)
            except NftablesError as exc:
                available = False
                last_error = str(exc)
                tables_summary[tbl] = {"rule_count": 0, "chains": []}
                continue
            rule_count = sum(len(c["rules"]) for c in parsed["chains"])
            total_rules += rule_count
            if tbl == "filter":
                sets_summary = [
                    {"name": s["name"], "type": s["type"], "flags": s["flags"], "count": s["count"]}
                    for s in parsed.get("sets", [])
                ]
            tables_summary[tbl] = {
                "rule_count": rule_count,
                "chains": [
                    {
                        "name": c["name"],
                        "builtin": c["builtin"],
                        "policy": c["policy"],
                        "packets": c["packets"],
                        "bytes": c["bytes"],
                        "rule_count": len(c["rules"]),
                    }
                    for c in parsed["chains"]
                ],
            }

        ver = self.get_version()
        return {
            "backend": "nftables",
            "available": available,
            "error": last_error,
            "nftables_version": ver,
            "iptables_version": ver,  # alias retained for backward UI compatibility
            "total_rules": total_rules,
            "dirty": self._dirty,
            "rules_file_exists": self.settings.rules_file.exists(),
            "rollback": self.get_rollback_status(),
            "tables": tables_summary,
            "sets": sets_summary,
        }

    # --- Rule CRUD ---

    def add_rule(self, rule: RuleCreate, actor: str) -> dict[str, Any]:
        tname = nft_table_name(rule.table)
        expr = build_nft_rule_expr(rule)
        with self._lock:
            self.ensure_base_tables()
            snapshot = self._capture_if_safe(rule.safe_mode)
            if rule.position is not None:
                if rule.position <= 1:
                    stmt = f"insert rule {NFT_FAMILY} {tname} {rule.chain} {expr}"
                else:
                    stmt = f"insert rule {NFT_FAMILY} {tname} {rule.chain} index {rule.position - 1} {expr}"
            else:
                stmt = f"add rule {NFT_FAMILY} {tname} {rule.chain} {expr}"
            self.apply_nft_script(stmt + "\n")
            self._dirty = True
            self._finalize_safe(snapshot, f"Adicionar regra em {rule.table}/{rule.chain}", actor)
            self.log_audit(actor, "add_rule", f"nft {stmt}", table=rule.table)
            return {"command": f"nft {stmt}", "rollback": self.get_rollback_status()}

    def delete_rule(
        self, table: str, chain: str, rule_num: int, actor: str, safe_mode: bool = False
    ) -> dict[str, Any]:
        tname = nft_table_name(table)
        with self._lock:
            parsed = self.list_table(table)
            ch = next((c for c in parsed["chains"] if c["name"] == chain), None)
            if not ch or not (1 <= rule_num <= len(ch["rules"])):
                raise NftablesError(f"Regra #{rule_num} não encontrada em {table}/{chain}.")
            handle = ch["rules"][rule_num - 1]["handle"]
            snapshot = self._capture_if_safe(safe_mode)
            self.apply_nft_script(f"delete rule {NFT_FAMILY} {tname} {chain} handle {handle}\n")
            self._dirty = True
            self._finalize_safe(snapshot, f"Remover regra #{rule_num} de {table}/{chain}", actor)
            self.log_audit(actor, "delete_rule", f"{table}/{chain} #{rule_num} (handle {handle})", table=table)
            return {"deleted": True, "rollback": self.get_rollback_status()}

    def move_rule(self, req: RuleMoveRequest, actor: str) -> dict[str, Any]:
        if req.from_num == req.to_num:
            return {"moved": False}
        tname = nft_table_name(req.table)
        with self._lock:
            # Read textual chain listing so exact nftables expressions are preserved atomically
            out = self._exec_nft(["-a", "list", "chain", NFT_FAMILY, tname, req.chain])
            rule_lines: list[tuple[int, str]] = []
            for raw in out.splitlines():
                ln = raw.strip()
                if "# handle " not in ln:
                    continue
                body, h_str = ln.rsplit("# handle ", 1)
                if h_str.strip().isdigit():
                    rule_lines.append((int(h_str.strip()), body.strip()))
            if not (1 <= req.from_num <= len(rule_lines)) or not (1 <= req.to_num <= len(rule_lines)):
                raise NftablesError("Posição de regra fora dos limites da chain.")
            moved = rule_lines.pop(req.from_num - 1)
            rule_lines.insert(req.to_num - 1, moved)

            script = [f"flush chain {NFT_FAMILY} {tname} {req.chain}"]
            for _, body in rule_lines:
                script.append(f"add rule {NFT_FAMILY} {tname} {req.chain} {body}")
            self.apply_nft_script("\n".join(script) + "\n")
            self._dirty = True
            self.log_audit(
                actor,
                "move_rule",
                f"{req.table}/{req.chain}: #{req.from_num} -> #{req.to_num}",
                table=req.table,
            )
            return {"moved": True}

    def zero_counters(self, table: str, chain: Optional[str], actor: str) -> None:
        if self.engine_client is not None:
            try:
                self.engine_client.call("reset_nft_counters", {"table": table, "chain": chain}, actor=actor)
                return
            except Exception as exc:
                raise NftablesError(str(exc)) from exc
        tname = nft_table_name(table)
        with self._lock:
            if chain:
                self._exec_nft(["reset", "counters", "chain", NFT_FAMILY, tname, chain])
            else:
                self._exec_nft(["reset", "counters", "table", NFT_FAMILY, tname])
        self.log_audit(actor, "zero_counters", f"{table}/{chain or 'ALL'}", table=table)

    # --- Chains & Policies ---

    def _ensure_anti_lockout_rules(self) -> list[str]:
        """Guarantee loopback, established traffic, and web UI port are accepted in fw_filter/INPUT."""
        tname = TABLE_MAP["filter"]
        parsed = self.list_table("filter")
        inp = next((c for c in parsed["chains"] if c["name"] == "INPUT"), {"rules": []})
        existing_specs = [r["spec"] for r in inp["rules"]]
        added: list[str] = []
        port_str = str(self.settings.port)
        cmds: list[str] = []

        checks = [
            (f"dpt:{port_str}", f'insert rule {NFT_FAMILY} {tname} INPUT tcp dport {port_str} counter accept comment "anti-lockout-web-ui"', f"Permitir painel web (TCP/{port_str})"),
            ("established", f'insert rule {NFT_FAMILY} {tname} INPUT ct state established,related counter accept comment "anti-lockout-established"', "Permitir conexões ESTABLISHED,RELATED"),
            ("lo->", f'insert rule {NFT_FAMILY} {tname} INPUT iifname "lo" counter accept comment "anti-lockout-loopback"', "Permitir interface loopback (lo)"),
        ]
        for marker, stmt, desc in checks:
            if not any(marker in s.lower() and "accept" in s.lower() for s in existing_specs):
                cmds.append(stmt)
                added.append(desc)
        if cmds:
            self.exec_rule_batch(cmds)
        return added

    def set_policy(self, req: PolicyUpdate, actor: str) -> dict[str, Any]:
        if req.chain not in BASE_CHAIN_DEFS.get(req.table, {}):
            raise NftablesError(
                f"Política padrão só existe em chains nativas ({', '.join(BUILTIN_CHAINS[req.table])})."
            )
        tname = nft_table_name(req.table)
        ctype, chook, cprio = BASE_CHAIN_DEFS[req.table][req.chain]
        with self._lock:
            self.ensure_base_tables()
            snapshot = self._capture_if_safe(req.safe_mode)
            injected: list[str] = []
            if req.table == "filter" and req.chain == "INPUT" and req.policy == "DROP" and req.ensure_anti_lockout:
                injected = self._ensure_anti_lockout_rules()
            self.apply_nft_script(
                f"add chain {NFT_FAMILY} {tname} {req.chain} {{ type {ctype} hook {chook} priority {cprio}; policy {req.policy.lower()}; }}\n"
            )
            self._dirty = True
            self._finalize_safe(snapshot, f"Alterar política {req.table}/{req.chain} para {req.policy}", actor)
            self.log_audit(actor, "set_policy", f"{req.table}/{req.chain} -> {req.policy}", table=req.table)
            return {
                "table": req.table,
                "chain": req.chain,
                "policy": req.policy,
                "anti_lockout_added": injected,
                "rollback": self.get_rollback_status(),
            }

    def create_chain(self, table: str, name: str, actor: str) -> None:
        tname = nft_table_name(table)
        with self._lock:
            self.ensure_base_tables()
            self.apply_nft_script(f"add chain {NFT_FAMILY} {tname} {name}\n")
            self._dirty = True
        self.log_audit(actor, "create_chain", f"{table}/{name}", table=table)

    def delete_chain(self, table: str, name: str, actor: str) -> None:
        if name in BUILTIN_CHAINS.get(table, ()):
            raise NftablesError("Não é possível remover uma chain nativa.")
        tname = nft_table_name(table)
        with self._lock:
            self.apply_nft_script(f"flush chain {NFT_FAMILY} {tname} {name}\ndelete chain {NFT_FAMILY} {tname} {name}\n")
            self._dirty = True
        self.log_audit(actor, "delete_chain", f"{table}/{name}", table=table)

    def flush(self, req: FlushRequest, actor: str) -> dict[str, Any]:
        tables = list(VALID_TABLES) if req.table == "all" else [req.table]
        with self._lock:
            self.ensure_base_tables()
            snapshot = self._capture_if_safe(req.safe_mode)
            script: list[str] = []
            for tbl in tables:
                tname = TABLE_MAP[tbl]
                script.append(f"flush table {NFT_FAMILY} {tname}")
                if req.reset_policies_to_accept:
                    for cname, (ctype, chook, cprio) in BASE_CHAIN_DEFS[tbl].items():
                        script.append(f"add chain {NFT_FAMILY} {tname} {cname} {{ type {ctype} hook {chook} priority {cprio}; policy accept; }}")
                if tbl == "filter":
                    script.append(f"table {NFT_FAMILY} {tname} {{")
                    for sdef in BASE_FILTER_SETS:
                        script.append(_render_set_def(sdef))
                    script.append("}")
            self.apply_nft_script("\n".join(script) + "\n")
            self._dirty = True
            self._finalize_safe(snapshot, f"Limpar regras ({req.table})", actor)
            self.log_audit(actor, "flush", f"table={req.table} reset_policies={req.reset_policies_to_accept}")
            return {"flushed": tables, "rollback": self.get_rollback_status()}

    # --- NAT Wizards ---

    def add_port_forward(self, req: PortForwardCreate, actor: str) -> dict[str, Any]:
        comment = req.comment or f"pf-{req.protocol}-{req.external_port}-to-{req.internal_ip}"
        dnat_parts: list[str] = []
        if req.in_interface:
            dnat_parts.append(f"iifname {_nft_quote(req.in_interface)}")
        if req.source:
            fam = _ip_family_keyword(req.source)
            op = "!= " if req.source.startswith("!") else ""
            dnat_parts.append(f"{fam} saddr {op}{req.source.lstrip('!')}")
        dnat_parts.append(f"{req.protocol} dport {req.external_port}")
        dnat_parts.append("counter")
        dnat_parts.append(_format_nft_nat_target("dnat", f"{req.internal_ip}:{req.internal_port}"))
        dnat_parts.append(f"comment {_nft_quote(comment)}")

        cmds = [f"add rule {NFT_FAMILY} {TABLE_MAP['nat']} PREROUTING {' '.join(dnat_parts)}"]
        if req.add_forward_rule:
            fam = _ip_family_keyword(req.internal_ip)
            fwd = (
                f"{fam} daddr {req.internal_ip} {req.protocol} dport {req.internal_port} "
                f"ct state new,established,related counter accept comment {_nft_quote(comment)}"
            )
            cmds.append(f"add rule {NFT_FAMILY} {TABLE_MAP['filter']} FORWARD {fwd}")

        with self._lock:
            self.ensure_base_tables()
            self.exec_rule_batch(cmds)
            self._dirty = True

        executed = [f"nft {c}" for c in cmds]
        self.log_audit(actor, "port_forward", "; ".join(executed), table="nat")
        return {"commands": executed}

    def add_masquerade(self, req: MasqueradeCreate, actor: str) -> dict[str, Any]:
        comment = req.comment or f"nat-masq-{req.wan_interface}"
        masq_parts: list[str] = []
        if req.lan_cidr:
            fam = _ip_family_keyword(req.lan_cidr)
            masq_parts.append(f"{fam} saddr {req.lan_cidr}")
        masq_parts.append(f"oifname {_nft_quote(req.wan_interface)} counter masquerade comment {_nft_quote(comment)}")

        cmds = [f"add rule {NFT_FAMILY} {TABLE_MAP['nat']} POSTROUTING {' '.join(masq_parts)}"]
        ip_forward_enabled = self.network.get_ip_forward()
        with self._lock:
            self.ensure_base_tables()
            if req.enable_ip_forward and not ip_forward_enabled:
                try:
                    ip_forward_enabled = self.network.set_ip_forward(True)
                except Exception:
                    pass
            if req.add_forward_rules:
                out_p: list[str] = []
                if req.lan_interface:
                    out_p.append(f"iifname {_nft_quote(req.lan_interface)}")
                if req.lan_cidr:
                    fam = _ip_family_keyword(req.lan_cidr)
                    out_p.append(f"{fam} saddr {req.lan_cidr}")
                out_p.append(f"oifname {_nft_quote(req.wan_interface)} counter accept comment {_nft_quote(comment + '-out')}")
                ret_p = [f"iifname {_nft_quote(req.wan_interface)}"]
                if req.lan_interface:
                    ret_p.append(f"oifname {_nft_quote(req.lan_interface)}")
                ret_p.append(f"ct state established,related counter accept comment {_nft_quote(comment + '-return')}")
                cmds.append(f"add rule {NFT_FAMILY} {TABLE_MAP['filter']} FORWARD {' '.join(out_p)}")
                cmds.append(f"add rule {NFT_FAMILY} {TABLE_MAP['filter']} FORWARD {' '.join(ret_p)}")

            self.exec_rule_batch(cmds)
            self._dirty = True

        executed = [f"nft {c}" for c in cmds]
        self.log_audit(actor, "masquerade", "; ".join(executed), table="nat")
        return {"commands": executed, "ip_forward": ip_forward_enabled}

    # --- Atomic Security Presets ---

    def list_presets(self) -> list[dict[str, Any]]:
        port = self.settings.port
        return [
            {
                "id": "secure_host",
                "name": "Hardening Base (Default DROP)",
                "category": "Proteção Essencial",
                "description": (
                    f"Define INPUT=DROP preservando loopback, ESTABLISHED/RELATED, ICMPv4/ICMPv6 essencial, "
                    f"painel web (TCP/{port}), SSH opcional (TCP/22) e descarte de pacotes INVALID em uma única transação atômica nftables."
                ),
                "requires_interfaces": False,
                "risk": "medium",
            },
            {
                "id": "anti_syn_flood",
                "name": "Proteção Anti-SYN Flood (Set Dinâmico)",
                "category": "Mitigação DDoS",
                "description": (
                    "Aplica rate-limit por IP de origem (25/seg, burst 50) usando set dinâmico nativo do nftables em INPUT e FORWARD."
                ),
                "requires_interfaces": False,
                "risk": "low",
            },
            {
                "id": "anti_port_scan",
                "name": "Proteção Anti-Port Scan",
                "category": "Detecção e Bloqueio",
                "description": (
                    "Bloqueia varreduras TCP inválidas (NULL, XMAS, SYN+FIN, SYN+RST) e pacotes NEW sem flag SYN na família inet."
                ),
                "requires_interfaces": False,
                "risk": "low",
            },
            {
                "id": "nat_router",
                "name": "Roteador / Firewall de Borda (WAN ↔ LAN)",
                "category": "Gateway / Borda",
                "description": (
                    "Configura masquerade na WAN, ativa IP Forwarding, libera saída LAN→WAN e retorno stateful, definindo FORWARD=DROP atomicamente."
                ),
                "requires_interfaces": True,
                "risk": "medium",
            },
            {
                "id": "open_reset",
                "name": "Reset Aberto (Todas políticas ACCEPT)",
                "category": "Manutenção",
                "description": (
                    "Limpa atomicamente as tabelas inet fw_filter, fw_nat e fw_mangle restaurando políticas ACCEPT e recriando os sets O(1)."
                ),
                "requires_interfaces": False,
                "risk": "high",
            },
        ]

    def apply_preset(self, req: PresetApplyRequest, actor: str) -> dict[str, Any]:
        tf = TABLE_MAP["filter"]
        tn = TABLE_MAP["nat"]
        with self._lock:
            self.ensure_base_tables()
            snapshot = self._capture_if_safe(req.safe_mode)
            script: list[str] = []

            if req.preset_id == "open_reset":
                script.append(f"add table {NFT_FAMILY} {tf}\ndelete table {NFT_FAMILY} {tf}")
                script.append(f"add table {NFT_FAMILY} {tn}\ndelete table {NFT_FAMILY} {tn}")
                script.append(f"add table {NFT_FAMILY} {TABLE_MAP['mangle']}\ndelete table {NFT_FAMILY} {TABLE_MAP['mangle']}")
                script.append(render_base_tables_nft())

            elif req.preset_id == "secure_host":
                script.extend([
                    f"flush chain {NFT_FAMILY} {tf} INPUT",
                    f"add chain {NFT_FAMILY} {tf} INPUT {{ type filter hook input priority filter; policy drop; }}",
                    f'add rule {NFT_FAMILY} {tf} INPUT iifname "lo" counter accept comment "preset-loopback"',
                    f'add rule {NFT_FAMILY} {tf} INPUT ct state established,related counter accept comment "preset-established"',
                    f'add rule {NFT_FAMILY} {tf} INPUT ct state invalid counter drop comment "preset-drop-invalid"',
                    f'add rule {NFT_FAMILY} {tf} INPUT tcp dport {self.settings.port} counter accept comment "anti-lockout-web-ui"',
                    f'add rule {NFT_FAMILY} {tf} INPUT meta l4proto ipv6-icmp counter accept comment "preset-icmpv6"',
                    f'add rule {NFT_FAMILY} {tf} INPUT icmp type echo-request limit rate 5/second burst 10 packets counter accept comment "preset-icmp-limit"',
                ])
                if req.allow_ssh:
                    script.append(f'add rule {NFT_FAMILY} {tf} INPUT tcp dport 22 ct state new counter accept comment "preset-allow-ssh"')

            elif req.preset_id == "anti_syn_flood":
                script.extend([
                    f"add chain {NFT_FAMILY} {tf} SYN_FLOOD",
                    f"flush chain {NFT_FAMILY} {tf} SYN_FLOOD",
                    f'add rule {NFT_FAMILY} {tf} SYN_FLOOD add @fw_syn_in {{ ip saddr limit rate over 25/second burst 50 packets }} counter drop comment "syn-flood-drop"',
                    f'add rule {NFT_FAMILY} {tf} SYN_FLOOD counter return comment "syn-flood-allow"',
                    f'insert rule {NFT_FAMILY} {tf} INPUT tcp flags & (fin|syn|rst|ack) == syn counter jump SYN_FLOOD comment "jump-syn-flood"',
                    f'insert rule {NFT_FAMILY} {tf} FORWARD tcp flags & (fin|syn|rst|ack) == syn counter jump SYN_FLOOD comment "jump-syn-flood"',
                ])

            elif req.preset_id == "anti_port_scan":
                script.extend([
                    f"add chain {NFT_FAMILY} {tf} PORT_SCAN",
                    f"flush chain {NFT_FAMILY} {tf} PORT_SCAN",
                    f'add rule {NFT_FAMILY} {tf} PORT_SCAN tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop comment "drop-null-scan"',
                    f'add rule {NFT_FAMILY} {tf} PORT_SCAN tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|psh|urg) counter drop comment "drop-xmas-scan"',
                    f'add rule {NFT_FAMILY} {tf} PORT_SCAN tcp flags & (syn|fin) == (syn|fin) counter drop comment "drop-syn-fin"',
                    f'add rule {NFT_FAMILY} {tf} PORT_SCAN tcp flags & (syn|rst) == (syn|rst) counter drop comment "drop-syn-rst"',
                    f'add rule {NFT_FAMILY} {tf} PORT_SCAN tcp flags & (fin|syn|rst|ack) != syn ct state new counter drop comment "drop-new-not-syn"',
                    f'insert rule {NFT_FAMILY} {tf} INPUT meta l4proto tcp counter jump PORT_SCAN comment "jump-port-scan"',
                    f'insert rule {NFT_FAMILY} {tf} FORWARD meta l4proto tcp counter jump PORT_SCAN comment "jump-port-scan"',
                ])

            elif req.preset_id == "nat_router":
                if not req.wan_interface:
                    raise NftablesError("Informe a interface WAN para o preset Roteador NAT.")
                try:
                    self.network.set_ip_forward(True)
                except Exception:
                    pass
                masq = f"oifname {_nft_quote(req.wan_interface)} counter masquerade comment \"preset-nat-masq\""
                if req.lan_cidr:
                    fam = _ip_family_keyword(req.lan_cidr)
                    masq = f"{fam} saddr {req.lan_cidr} {masq}"
                lan_out = f"oifname {_nft_quote(req.wan_interface)} counter accept comment \"preset-lan-to-wan\""
                if req.lan_cidr:
                    fam = _ip_family_keyword(req.lan_cidr)
                    lan_out = f"{fam} saddr {req.lan_cidr} {lan_out}"
                if req.lan_interface:
                    lan_out = f"iifname {_nft_quote(req.lan_interface)} {lan_out}"
                script.extend([
                    f"add rule {NFT_FAMILY} {tn} POSTROUTING {masq}",
                    f'add rule {NFT_FAMILY} {tf} FORWARD ct state established,related counter accept comment "preset-fwd-established"',
                    f'add rule {NFT_FAMILY} {tf} FORWARD ct state invalid counter drop comment "preset-fwd-drop-invalid"',
                    f"add rule {NFT_FAMILY} {tf} FORWARD {lan_out}",
                    f"add chain {NFT_FAMILY} {tf} FORWARD {{ type filter hook forward priority filter; policy drop; }}",
                ])

            self.apply_nft_script("\n".join(script) + "\n")
            self._dirty = True
            self._finalize_safe(snapshot, f"Aplicar preset '{req.preset_id}'", actor)
            self.log_audit(actor, "apply_preset", f"{req.preset_id} (transação atômica nftables)")
            return {
                "preset_id": req.preset_id,
                "applied": script,
                "rollback": self.get_rollback_status(),
            }

    # --- Persistence, Snapshots, Atomic Export/Restore ---

    def export_rules(self) -> str:
        """Export only FW-managed inet tables wrapped with atomic replace preamble."""
        lines = [
            "#!/usr/sbin/nft -f",
            "# FW v8.0 — Ruleset atômico nftables (família inet unificada IPv4/IPv6)",
        ]
        for logical in VALID_TABLES:
            tname = TABLE_MAP[logical]
            lines.append(f"add table {NFT_FAMILY} {tname}")
            lines.append(f"delete table {NFT_FAMILY} {tname}")
        lines.append("")

        for logical in VALID_TABLES:
            tname = TABLE_MAP[logical]
            try:
                if self.engine_client is not None:
                    res = self.engine_client.call("list_nft_table_text", {"table": logical}, timeout=12.0)
                    out = str((res or {}).get("text") or "")
                else:
                    out = self._exec_nft(["list", "table", NFT_FAMILY, tname])
                if out.strip():
                    lines.append(out.strip())
                    lines.append("")
            except Exception:
                continue
        return "\n".join(lines).rstrip() + "\n"

    def save_persistent(self, actor: str) -> dict[str, Any]:
        with self._lock:
            self.ensure_base_tables()
            content = self.export_rules()
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.settings.rules_file.write_text(content, encoding="utf-8")
            self._dirty = False
        self.log_audit(actor, "save_persistent", f"Salvo em {self.settings.rules_file}")
        return {
            "path": str(self.settings.rules_file),
            "bytes": len(content.encode("utf-8")),
        }

    def _apply_restore_raw(self, content: str, dry_run: bool = False) -> None:
        self.apply_nft_script(content, dry_run=dry_run, timeout=30)

    def restore_raw(self, content: str, dry_run: bool, safe_mode: bool, actor: str) -> dict[str, Any]:
        with self._lock:
            # Always validate atomically with `nft -c -f -` before touching live kernel state
            self._apply_restore_raw(content, dry_run=True)
            if dry_run:
                return {"valid": True, "applied": False}
            snapshot = self._capture_if_safe(safe_mode)
            self._apply_restore_raw(content, dry_run=False)
            self._dirty = True
            self._finalize_safe(snapshot, "Restaurar configuração raw (nft -f)", actor)
        self.log_audit(actor, "restore_raw", f"Restaurado atomicamente ({len(content)} bytes)")
        return {"valid": True, "applied": True, "rollback": self.get_rollback_status()}

    def list_snapshots(self) -> list[dict[str, Any]]:
        self.settings.snapshots_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for path in sorted(
            self.settings.snapshots_dir.glob("*.nft"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ):
            stat = path.stat()
            items.append(
                {
                    "name": path.stem,
                    "size": stat.st_size,
                    "updated_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                }
            )
        return items

    def create_snapshot(self, name: str, actor: str) -> dict[str, Any]:
        with self._lock:
            content = self.export_rules()
            self.settings.snapshots_dir.mkdir(parents=True, exist_ok=True)
            target = self.settings.snapshots_dir / f"{name}.nft"
            target.write_text(content, encoding="utf-8")
        self.log_audit(actor, "create_snapshot", f"Snapshot nftables '{name}' criado")
        return {"name": name, "size": len(content.encode("utf-8"))}

    def restore_snapshot(self, name: str, safe_mode: bool, actor: str) -> dict[str, Any]:
        target = self.settings.snapshots_dir / f"{name}.nft"
        if not target.exists():
            raise NftablesError(f"Snapshot '{name}' não encontrado.")
        content = target.read_text(encoding="utf-8")
        result = self.restore_raw(content, dry_run=False, safe_mode=safe_mode, actor=actor)
        self.log_audit(actor, "restore_snapshot", f"Snapshot nftables '{name}' restaurado")
        return result

    def delete_snapshot(self, name: str, actor: str) -> None:
        target = self.settings.snapshots_dir / f"{name}.nft"
        if not target.exists():
            raise NftablesError(f"Snapshot '{name}' não encontrado.")
        target.unlink()
        self.log_audit(actor, "delete_snapshot", f"Snapshot nftables '{name}' removido")
