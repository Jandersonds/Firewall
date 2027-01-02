"""Typed client-side translator mapping known manager operations to strict fw-engine JSON-RPC calls.

No generic shell or arbitrary argument forwarding is ever permitted. Unknown commands return exit 126.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any, Optional


def _cp(args: list[str], rc: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=args, returncode=rc, stdout=stdout, stderr=stderr)


def run_via_engine(
    engine_client: Any,
    args: list[str],
    stdin_text: Optional[str] = None,
    timeout: int = 15,
    actor: str = "system",
) -> subprocess.CompletedProcess[str]:
    """Translate strictly allowlisted manager invocations to typed fw-engine RPC calls."""
    if not args:
        return _cp(args, 126, stderr="Comando vazio bloqueado pelo RPC.")

    exe = args[0].rsplit("/", 1)[-1]
    try:
        # systemctl
        if exe == "systemctl" and len(args) >= 3:
            op, unit = args[1], args[2]
            if op == "is-active":
                res = engine_client.call("service_status", {"unit": unit}, actor=actor, timeout=min(timeout, 8))
                st = str(res.get("state") or "inactive")
                return _cp(args, 0 if st == "active" else 3, stdout=st + "\n")
            if op == "restart":
                res = engine_client.call("restart_service", {"unit": unit}, actor=actor, timeout=max(timeout, 25))
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))
            if op in ("enable", "disable"):
                res = engine_client.call("service_enable_disable", {"unit": unit, "enabled": op == "enable"}, actor=actor, timeout=max(timeout, 15))
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))
            if op in ("start", "stop", "reload") and unit == "suricata":
                res = engine_client.call("suricata_action", {"op": "reload_rules" if op == "reload" else op}, actor=actor, timeout=max(timeout, 25))
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))
            if op in ("start", "stop") and unit == "squid":
                res = engine_client.call("squid_action", {"op": op}, actor=actor, timeout=max(timeout, 25))
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))

        # dnsmasq
        if exe == "dnsmasq" and "--test" in args:
            dropin = None
            for a in args:
                if a.startswith("--conf-file="):
                    dropin = a.split("=", 1)[1].rsplit("/", 1)[-1]
            res = engine_client.call("dnsmasq_test", {"dropin_filename": dropin}, actor=actor, timeout=timeout)
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))

        # squid
        if exe == "squid":
            if "-v" in args:
                res = engine_client.call("squid_action", {"op": "version"}, actor=actor, timeout=timeout)
            elif "parse" in args:
                res = engine_client.call("squid_action", {"op": "parse"}, actor=actor, timeout=timeout)
            elif "reconfigure" in args:
                res = engine_client.call("squid_action", {"op": "reconfigure"}, actor=actor, timeout=timeout)
            else:
                return _cp(args, 126, stderr="Operação squid não permitida via RPC.")
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))

        # htpasswd
        if exe == "htpasswd" and len(args) >= 4:
            username, password = args[-2], args[-1]
            res = engine_client.call("htpasswd_hash", {"username": username, "password": password}, actor=actor, timeout=timeout)
            return _cp(args, 0, stdout=str(res.get("line") or "") + "\n")

        # suricata / suricata-update
        if exe == "suricata":
            if "-V" in args:
                res = engine_client.call("suricata_action", {"op": "version"}, actor=actor, timeout=timeout)
            elif "-T" in args:
                res = engine_client.call("suricata_action", {"op": "test_config"}, actor=actor, timeout=max(timeout, 35))
            else:
                return _cp(args, 126, stderr="Operação suricata não permitida via RPC.")
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))
        if exe == "suricata-update":
            res = engine_client.call("suricata_action", {"op": "update_rules"}, actor=actor, timeout=180)
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))

        # ethtool
        if exe == "ethtool" and len(args) >= 3:
            if args[1] == "-k":
                res = engine_client.call("ethtool_inspect", {"interface": args[2], "op": "show_offloads"}, actor=actor, timeout=timeout)
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))
            if args[1] == "-K":
                res = engine_client.call("ethtool_inspect", {"interface": args[2], "op": "disable_gro_lro"}, actor=actor, timeout=timeout)
                return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))

        # cscli
        if exe == "cscli" and len(args) >= 2:
            if args[1] == "version":
                res = engine_client.call("cscli_action", {"op": "version"}, actor=actor, timeout=timeout)
            elif args[1] == "decisions" and len(args) >= 3 and args[2] == "list":
                res = engine_client.call("cscli_action", {"op": "decisions_list"}, actor=actor, timeout=timeout)
            elif args[1] == "collections" and len(args) >= 3 and args[2] == "list":
                res = engine_client.call("cscli_action", {"op": "collections_list"}, actor=actor, timeout=timeout)
            elif args[1] == "decisions" and len(args) >= 5 and args[2] == "add" and "--ip" in args:
                ip = args[args.index("--ip") + 1]
                dur = args[args.index("--duration") + 1] if "--duration" in args else None
                reason = args[args.index("--reason") + 1] if "--reason" in args else None
                res = engine_client.call("cscli_action", {"op": "ban", "ip": ip, "duration": dur, "reason": reason}, actor=actor, timeout=timeout)
            elif args[1] == "decisions" and len(args) >= 5 and args[2] == "delete" and "--ip" in args:
                ip = args[args.index("--ip") + 1]
                res = engine_client.call("cscli_action", {"op": "unban", "ip": ip}, actor=actor, timeout=timeout)
            elif args[1] == "hub":
                res = engine_client.call("cscli_action", {"op": "hub_update"}, actor=actor, timeout=120)
            else:
                return _cp(args, 126, stderr="Operação cscli não permitida via RPC.")
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("stdout") or ""), stderr=str(res.get("stderr") or ""))

        # ip neigh / ping / wg / tc
        if exe == "ip" and "neigh" in args:
            res = engine_client.call("list_arp_neigh", {}, actor=actor, timeout=timeout)
            return _cp(args, 0, stdout=json.dumps(res.get("entries") or []))
        if exe == "ping":
            iface = args[args.index("-I") + 1] if "-I" in args else None
            count = int(args[args.index("-c") + 1]) if "-c" in args else 1
            target = args[-1]
            res = engine_client.call("run_diagnostic_ping", {"target": target, "count": count, "interface": iface}, actor=actor, timeout=max(timeout, 15))
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("output") or ""))
        if exe == "wg" and len(args) >= 3 and args[1] == "show":
            res = engine_client.call("wg_status", {"interface": args[2]}, actor=actor, timeout=timeout)
            return _cp(args, 0 if res.get("ok") else 1, stdout=str(res.get("dump") or ""))
        if exe == "tc" and len(args) >= 2:
            res = engine_client.call("apply_qos_tc", {"commands": [args[1:]]}, actor=actor, timeout=timeout)
            errs = res.get("errors") or []
            return _cp(args, 0 if res.get("executed", 0) > 0 and not errs else 1, stderr="; ".join(errs))

        return _cp(args, 126, stderr=f"Comando '{exe}' não permitido pelo bridge RPC do fw-web.")
    except Exception as exc:
        return _cp(args, 1, stderr=str(exc))
