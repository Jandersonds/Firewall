"""Safe iptables engine with parsing, NAT, presets, persistence, audit, and auto-rollback."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .models import (
    BUILTIN_CHAINS,
    FlushRequest,
    MasqueradeCreate,
    PolicyUpdate,
    PortForwardCreate,
    PresetApplyRequest,
    RuleCreate,
    RuleMoveRequest,
    VALID_TABLES,
)
from .network_manager import NetworkManager

CHAIN_HEADER_RE = re.compile(
    r"^Chain\s+(\S+)\s+\((?:policy\s+(\S+)\s+(\d+)\s+packets,\s+(\d+)\s+bytes|(\d+)\s+references)\)$"
)
COMMENT_SPEC_RE = re.compile(r'--comment\s+(?:"([^"]+)"|(\S+))')
PROTO_NUM_MAP = {
    "0": "all",
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "47": "gre",
    "50": "esp",
    "51": "ah",
}


class IptablesError(RuntimeError):
    """Raised when an iptables command fails."""


class IptablesManager:
    def __init__(self, settings: Settings, network: NetworkManager):
        self.settings = settings
        self.network = network
        self._lock = threading.RLock()
        self._rollback_lock = threading.Lock()
        self._pending_rollback: Optional[dict[str, Any]] = None
        self._rollback_timer: Optional[threading.Timer] = None
        self._dirty: bool = False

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
        timeout: int = 10,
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
            raise IptablesError(f"Comando não encontrado: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise IptablesError(f"Tempo limite excedido: {' '.join(args)}") from exc

    def _exec_iptables(self, table: str, args: list[str]) -> str:
        cmd = [self.settings.iptables_bin, "-w", "5", "-t", table, *args]
        res = self._run(cmd)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Erro desconhecido no iptables").strip()
            raise IptablesError(err)
        return res.stdout

    def get_version(self) -> str:
        res = self._run([self.settings.iptables_bin, "--version"])
        if res.returncode == 0:
            return res.stdout.strip()
        return "desconhecida"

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

    # --- Safe Mode / Auto-Rollback ---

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
                details=f"Alteração '{pending['reason']}' revertida automaticamente após timeout sem confirmação.",
                status="reverted",
            )
        except IptablesError as exc:
            self.log_audit(
                actor="system",
                action="auto_rollback",
                details=f"Falha no rollback automático: {exc}",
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
            raise IptablesError("Não há alteração pendente de rollback.")
        with self._lock:
            self._apply_restore_raw(pending["snapshot"])
        self.log_audit(
            actor=actor,
            action="manual_rollback",
            details=f"Alteração '{pending['reason']}' revertida manualmente.",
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

    # --- Inspection & Parsing ---

    def _get_rule_specs(self, table: str) -> dict[str, list[str]]:
        out = self._exec_iptables(table, ["-S"])
        specs: dict[str, list[str]] = {}
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("-A "):
                continue
            parts = line.split(None, 2)
            if len(parts) >= 2:
                chain = parts[1]
                specs.setdefault(chain, []).append(line)
        return specs

    def list_table(self, table: str) -> dict[str, Any]:
        if table not in VALID_TABLES:
            raise IptablesError(f"Tabela inválida: {table}")

        with self._lock:
            verbose_out = self._exec_iptables(table, ["-L", "-n", "-v", "--line-numbers", "-x"])
            specs_by_chain = self._get_rule_specs(table)

        chains: list[dict[str, Any]] = []
        current_chain: Optional[dict[str, Any]] = None
        has_opt_column = True

        for raw_line in verbose_out.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            header_match = CHAIN_HEADER_RE.match(line)
            if header_match:
                name = header_match.group(1)
                policy = header_match.group(2)
                pkts = int(header_match.group(3)) if header_match.group(3) else 0
                bytes_cnt = int(header_match.group(4)) if header_match.group(4) else 0
                refs = int(header_match.group(5)) if header_match.group(5) else None
                current_chain = {
                    "name": name,
                    "builtin": name in BUILTIN_CHAINS.get(table, ()),
                    "policy": policy,
                    "packets": pkts,
                    "bytes": bytes_cnt,
                    "references": refs,
                    "rules": [],
                }
                chains.append(current_chain)
                continue

            if line.startswith("num"):
                cols = line.split()
                has_opt_column = "opt" in cols
                continue

            if current_chain is None:
                continue

            # Parse rule row dynamically depending on whether iptables printed the "opt" column
            min_cols = 10 if has_opt_column else 9
            parts = line.split(None, min_cols)
            if len(parts) < min_cols or not parts[0].isdigit():
                continue

            num = int(parts[0])
            pkts = int(parts[1]) if parts[1].isdigit() else 0
            bytes_cnt = int(parts[2]) if parts[2].isdigit() else 0
            target = parts[3]
            prot = PROTO_NUM_MAP.get(parts[4], parts[4])
            if has_opt_column:
                in_if = parts[6]
                out_if = parts[7]
                src = parts[8]
                dst = parts[9]
                extra = parts[10] if len(parts) > 10 else ""
            else:
                in_if = parts[5]
                out_if = parts[6]
                src = parts[7]
                dst = parts[8]
                extra = parts[9] if len(parts) > 9 else ""

            chain_specs = specs_by_chain.get(current_chain["name"], [])
            spec = chain_specs[num - 1] if 0 <= num - 1 < len(chain_specs) else ""
            comment = ""
            cm = COMMENT_SPEC_RE.search(spec)
            if cm:
                comment = cm.group(1) or cm.group(2) or ""
                extra = re.sub(r"/\*.*?\*/", "", extra).strip()

            current_chain["rules"].append(
                {
                    "num": num,
                    "packets": pkts,
                    "bytes": bytes_cnt,
                    "target": target,
                    "protocol": prot,
                    "in_interface": in_if,
                    "out_interface": out_if,
                    "source": src,
                    "destination": dst,
                    "extra": extra.strip(),
                    "comment": comment,
                    "spec": spec,
                }
            )

        return {"table": table, "chains": chains}

    def get_overview(self) -> dict[str, Any]:
        tables_summary: dict[str, Any] = {}
        total_rules = 0
        for tbl in VALID_TABLES:
            parsed = self.list_table(tbl)
            rule_count = sum(len(c["rules"]) for c in parsed["chains"])
            total_rules += rule_count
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

        return {
            "iptables_version": self.get_version(),
            "total_rules": total_rules,
            "dirty": self._dirty,
            "rules_file_exists": self.settings.rules_file.exists(),
            "rollback": self.get_rollback_status(),
            "tables": tables_summary,
        }

    # --- Rule building & CRUD ---

    def build_rule_args(self, rule: RuleCreate) -> list[str]:
        if rule.position is not None:
            args = ["-I", rule.chain, str(rule.position)]
        else:
            args = ["-A", rule.chain]

        if rule.in_interface:
            if rule.in_interface.startswith("!"):
                args.extend(["!", "-i", rule.in_interface[1:]])
            else:
                args.extend(["-i", rule.in_interface])

        if rule.out_interface:
            if rule.out_interface.startswith("!"):
                args.extend(["!", "-o", rule.out_interface[1:]])
            else:
                args.extend(["-o", rule.out_interface])

        if rule.source:
            if rule.source.startswith("!"):
                args.extend(["!", "-s", rule.source[1:]])
            else:
                args.extend(["-s", rule.source])

        if rule.destination:
            if rule.destination.startswith("!"):
                args.extend(["!", "-d", rule.destination[1:]])
            else:
                args.extend(["-d", rule.destination])

        if rule.protocol != "all":
            args.extend(["-p", rule.protocol])

        if rule.sport:
            if "," in rule.sport:
                args.extend(["-m", "multiport", "--sports", rule.sport])
            else:
                args.extend(["--sport", rule.sport])

        if rule.dport:
            if "," in rule.dport:
                args.extend(["-m", "multiport", "--dports", rule.dport])
            else:
                args.extend(["--dport", rule.dport])

        if rule.states:
            args.extend(["-m", "conntrack", "--ctstate", ",".join(rule.states)])

        if rule.limit:
            args.extend(["-m", "limit", "--limit", rule.limit])
            if rule.limit_burst:
                args.extend(["--limit-burst", str(rule.limit_burst)])

        if rule.comment:
            args.extend(["-m", "comment", "--comment", rule.comment])

        args.extend(["-j", rule.target])

        if rule.target == "DNAT" and rule.to_destination:
            args.extend(["--to-destination", rule.to_destination])
        elif rule.target == "SNAT" and rule.to_source:
            args.extend(["--to-source", rule.to_source])
        elif rule.target == "REJECT" and rule.reject_with:
            args.extend(["--reject-with", rule.reject_with])
        elif rule.target == "LOG" and rule.log_prefix:
            args.extend(["--log-prefix", f"{rule.log_prefix} "])

        return args

    def add_rule(self, rule: RuleCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            snapshot = self._capture_if_safe(rule.safe_mode)
            args = self.build_rule_args(rule)
            self._exec_iptables(rule.table, args)
            self._dirty = True
            cmd_str = f"iptables -t {rule.table} " + " ".join(shlex.quote(a) for a in args)
            self._finalize_safe(snapshot, f"Adicionar regra em {rule.table}/{rule.chain}", actor)
            self.log_audit(actor, "add_rule", cmd_str, table=rule.table)
            return {"command": cmd_str, "rollback": self.get_rollback_status()}

    def delete_rule(
        self, table: str, chain: str, rule_num: int, actor: str, safe_mode: bool = False
    ) -> dict[str, Any]:
        if table not in VALID_TABLES:
            raise IptablesError(f"Tabela inválida: {table}")
        with self._lock:
            snapshot = self._capture_if_safe(safe_mode)
            self._exec_iptables(table, ["-D", chain, str(rule_num)])
            self._dirty = True
            self._finalize_safe(snapshot, f"Remover regra #{rule_num} de {table}/{chain}", actor)
            self.log_audit(actor, "delete_rule", f"{table}/{chain} #{rule_num}", table=table)
            return {"deleted": True, "rollback": self.get_rollback_status()}

    def move_rule(self, req: RuleMoveRequest, actor: str) -> dict[str, Any]:
        if req.from_num == req.to_num:
            return {"moved": False}
        with self._lock:
            specs = self._get_rule_specs(req.table).get(req.chain, [])
            if not (1 <= req.from_num <= len(specs)) or not (1 <= req.to_num <= len(specs)):
                raise IptablesError("Posição de regra fora dos limites da chain.")
            target_spec = specs[req.from_num - 1]
            tokens = shlex.split(target_spec)
            # tokens starts with ['-A', chain, ...rest]
            if len(tokens) < 3 or tokens[0] != "-A":
                raise IptablesError("Não foi possível interpretar a especificação da regra.")
            rule_body = tokens[2:]

            self._exec_iptables(req.table, ["-D", req.chain, str(req.from_num)])
            try:
                self._exec_iptables(req.table, ["-I", req.chain, str(req.to_num), *rule_body])
            except IptablesError:
                # Restore at original position if insert failed
                self._exec_iptables(req.table, ["-I", req.chain, str(req.from_num), *rule_body])
                raise

            self._dirty = True
            self.log_audit(
                actor,
                "move_rule",
                f"{req.table}/{req.chain}: #{req.from_num} -> #{req.to_num}",
                table=req.table,
            )
            return {"moved": True}

    def zero_counters(self, table: str, chain: Optional[str], actor: str) -> None:
        if table not in VALID_TABLES:
            raise IptablesError(f"Tabela inválida: {table}")
        args = ["-Z", chain] if chain else ["-Z"]
        with self._lock:
            self._exec_iptables(table, args)
        self.log_audit(actor, "zero_counters", f"{table}/{chain or 'ALL'}", table=table)

    # --- Chains & Policies ---

    def _ensure_anti_lockout_rules(self) -> list[str]:
        """Guarantee loopback, established traffic, and web UI port are accepted in filter/INPUT."""
        existing = self._get_rule_specs("filter").get("INPUT", [])
        added: list[str] = []
        port_str = str(self.settings.port)

        checks = [
            (
                f"--dport {port_str}",
                [
                    "-I",
                    "INPUT",
                    "1",
                    "-p",
                    "tcp",
                    "--dport",
                    port_str,
                    "-m",
                    "comment",
                    "--comment",
                    "anti-lockout-web-ui",
                    "-j",
                    "ACCEPT",
                ],
                f"Permitir painel web (TCP/{port_str})",
            ),
            (
                "ESTABLISHED",
                [
                    "-I",
                    "INPUT",
                    "1",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-m",
                    "comment",
                    "--comment",
                    "anti-lockout-established",
                    "-j",
                    "ACCEPT",
                ],
                "Permitir conexões ESTABLISHED,RELATED",
            ),
            (
                "-i lo",
                [
                    "-I",
                    "INPUT",
                    "1",
                    "-i",
                    "lo",
                    "-m",
                    "comment",
                    "--comment",
                    "anti-lockout-loopback",
                    "-j",
                    "ACCEPT",
                ],
                "Permitir interface loopback (lo)",
            ),
        ]
        for marker, cmd_args, desc in checks:
            if not any(marker in spec and "-j ACCEPT" in spec for spec in existing):
                self._exec_iptables("filter", cmd_args)
                added.append(desc)
        return added

    def set_policy(self, req: PolicyUpdate, actor: str) -> dict[str, Any]:
        if req.chain not in BUILTIN_CHAINS.get(req.table, ()):
            raise IptablesError(
                f"Política padrão só existe em chains nativas ({', '.join(BUILTIN_CHAINS[req.table])})."
            )
        with self._lock:
            snapshot = self._capture_if_safe(req.safe_mode)
            injected: list[str] = []
            if req.table == "filter" and req.chain == "INPUT" and req.policy == "DROP" and req.ensure_anti_lockout:
                injected = self._ensure_anti_lockout_rules()
            self._exec_iptables(req.table, ["-P", req.chain, req.policy])
            self._dirty = True
            self._finalize_safe(
                snapshot, f"Alterar política {req.table}/{req.chain} para {req.policy}", actor
            )
            self.log_audit(
                actor,
                "set_policy",
                f"{req.table}/{req.chain} -> {req.policy}",
                table=req.table,
            )
            return {
                "table": req.table,
                "chain": req.chain,
                "policy": req.policy,
                "anti_lockout_added": injected,
                "rollback": self.get_rollback_status(),
            }

    def create_chain(self, table: str, name: str, actor: str) -> None:
        if table not in VALID_TABLES:
            raise IptablesError(f"Tabela inválida: {table}")
        with self._lock:
            self._exec_iptables(table, ["-N", name])
            self._dirty = True
        self.log_audit(actor, "create_chain", f"{table}/{name}", table=table)

    def delete_chain(self, table: str, name: str, actor: str) -> None:
        if table not in VALID_TABLES:
            raise IptablesError(f"Tabela inválida: {table}")
        if name in BUILTIN_CHAINS.get(table, ()):
            raise IptablesError("Não é possível remover uma chain nativa.")
        with self._lock:
            self._exec_iptables(table, ["-F", name])
            self._exec_iptables(table, ["-X", name])
            self._dirty = True
        self.log_audit(actor, "delete_chain", f"{table}/{name}", table=table)

    def flush(self, req: FlushRequest, actor: str) -> dict[str, Any]:
        tables = list(VALID_TABLES) if req.table == "all" else [req.table]
        with self._lock:
            snapshot = self._capture_if_safe(req.safe_mode)
            for tbl in tables:
                if req.reset_policies_to_accept:
                    for ch in BUILTIN_CHAINS[tbl]:
                        if tbl == "filter" or ch in ("PREROUTING", "POSTROUTING", "INPUT", "OUTPUT", "FORWARD"):
                            try:
                                self._exec_iptables(tbl, ["-P", ch, "ACCEPT"])
                            except IptablesError:
                                pass
                self._exec_iptables(tbl, ["-F"])
                self._exec_iptables(tbl, ["-X"])
                self._exec_iptables(tbl, ["-Z"])
            self._dirty = True
            self._finalize_safe(snapshot, f"Limpar regras ({req.table})", actor)
            self.log_audit(actor, "flush", f"table={req.table} reset_policies={req.reset_policies_to_accept}")
            return {"flushed": tables, "rollback": self.get_rollback_status()}

    # --- NAT Wizards ---

    def add_port_forward(self, req: PortForwardCreate, actor: str) -> dict[str, Any]:
        comment = req.comment or f"pf-{req.protocol}-{req.external_port}-to-{req.internal_ip}"
        dnat_args = ["-A", "PREROUTING"]
        if req.in_interface:
            dnat_args.extend(["-i", req.in_interface])
        if req.source:
            if req.source.startswith("!"):
                dnat_args.extend(["!", "-s", req.source[1:]])
            else:
                dnat_args.extend(["-s", req.source])
        dnat_args.extend(
            [
                "-p",
                req.protocol,
                "--dport",
                str(req.external_port),
                "-m",
                "comment",
                "--comment",
                comment,
                "-j",
                "DNAT",
                "--to-destination",
                f"{req.internal_ip}:{req.internal_port}",
            ]
        )

        executed: list[str] = []
        with self._lock:
            self._exec_iptables("nat", dnat_args)
            executed.append("iptables -t nat " + " ".join(shlex.quote(a) for a in dnat_args))

            if req.add_forward_rule:
                fwd_args = [
                    "-A",
                    "FORWARD",
                    "-p",
                    req.protocol,
                    "-d",
                    req.internal_ip,
                    "--dport",
                    str(req.internal_port),
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "NEW,ESTABLISHED,RELATED",
                    "-m",
                    "comment",
                    "--comment",
                    comment,
                    "-j",
                    "ACCEPT",
                ]
                self._exec_iptables("filter", fwd_args)
                executed.append("iptables -t filter " + " ".join(shlex.quote(a) for a in fwd_args))

            self._dirty = True

        self.log_audit(actor, "port_forward", "; ".join(executed), table="nat")
        return {"commands": executed}

    def add_masquerade(self, req: MasqueradeCreate, actor: str) -> dict[str, Any]:
        comment = req.comment or f"nat-masq-{req.wan_interface}"
        masq_args = ["-A", "POSTROUTING"]
        if req.lan_cidr:
            masq_args.extend(["-s", req.lan_cidr])
        masq_args.extend(
            [
                "-o",
                req.wan_interface,
                "-m",
                "comment",
                "--comment",
                comment,
                "-j",
                "MASQUERADE",
            ]
        )

        executed: list[str] = []
        ip_forward_enabled = self.network.get_ip_forward()
        with self._lock:
            if req.enable_ip_forward and not ip_forward_enabled:
                try:
                    ip_forward_enabled = self.network.set_ip_forward(True)
                except Exception:
                    pass

            self._exec_iptables("nat", masq_args)
            executed.append("iptables -t nat " + " ".join(shlex.quote(a) for a in masq_args))

            if req.add_forward_rules:
                out_fwd = ["-A", "FORWARD"]
                if req.lan_interface:
                    out_fwd.extend(["-i", req.lan_interface])
                if req.lan_cidr:
                    out_fwd.extend(["-s", req.lan_cidr])
                out_fwd.extend(
                    [
                        "-o",
                        req.wan_interface,
                        "-m",
                        "comment",
                        "--comment",
                        f"{comment}-out",
                        "-j",
                        "ACCEPT",
                    ]
                )
                ret_fwd = ["-A", "FORWARD", "-i", req.wan_interface]
                if req.lan_interface:
                    ret_fwd.extend(["-o", req.lan_interface])
                ret_fwd.extend(
                    [
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "ESTABLISHED,RELATED",
                        "-m",
                        "comment",
                        "--comment",
                        f"{comment}-return",
                        "-j",
                        "ACCEPT",
                    ]
                )
                self._exec_iptables("filter", out_fwd)
                self._exec_iptables("filter", ret_fwd)
                executed.append("iptables -t filter " + " ".join(shlex.quote(a) for a in out_fwd))
                executed.append("iptables -t filter " + " ".join(shlex.quote(a) for a in ret_fwd))

            self._dirty = True

        self.log_audit(actor, "masquerade", "; ".join(executed), table="nat")
        return {"commands": executed, "ip_forward": ip_forward_enabled}

    # --- Security Presets ---

    def list_presets(self) -> list[dict[str, Any]]:
        port = self.settings.port
        return [
            {
                "id": "secure_host",
                "name": "Hardening Base (Default DROP)",
                "category": "Proteção Essencial",
                "description": (
                    f"Define INPUT=DROP preservando loopback, conexões ESTABLISHED/RELATED, "
                    f"painel web (TCP/{port}), SSH opcional (TCP/22) e ping ICMP com rate-limit. "
                    "Descarta pacotes INVALID."
                ),
                "requires_interfaces": False,
                "risk": "medium",
            },
            {
                "id": "anti_syn_flood",
                "name": "Proteção Anti-SYN Flood",
                "category": "Mitigação DDoS",
                "description": (
                    "Cria chain dedicada SYN_FLOOD com rate-limit (25/seg, burst 50) para novos "
                    "pacotes TCP SYN em INPUT e FORWARD, descartando excessos."
                ),
                "requires_interfaces": False,
                "risk": "low",
            },
            {
                "id": "anti_port_scan",
                "name": "Proteção Anti-Port Scan",
                "category": "Detecção e Bloqueio",
                "description": (
                    "Bloqueia varreduras TCP inválidas (NULL scan, XMAS scan, SYN+FIN, SYN+RST) "
                    "e pacotes NEW sem flag SYN."
                ),
                "requires_interfaces": False,
                "risk": "low",
            },
            {
                "id": "nat_router",
                "name": "Roteador / Firewall de Borda (WAN ↔ LAN)",
                "category": "Gateway / Borda",
                "description": (
                    "Configura MASQUERADE na interface WAN, ativa IP Forwarding, libera saída "
                    "da LAN para WAN e retorno stateful (ESTABLISHED,RELATED), definindo FORWARD=DROP."
                ),
                "requires_interfaces": True,
                "risk": "medium",
            },
            {
                "id": "open_reset",
                "name": "Reset Aberto (Todas políticas ACCEPT)",
                "category": "Manutenção",
                "description": (
                    "Limpa regras das tabelas filter, nat e mangle e restaura todas as políticas "
                    "padrão para ACCEPT. Útil para recomeçar um laboratório."
                ),
                "requires_interfaces": False,
                "risk": "high",
            },
        ]

    def apply_preset(self, req: PresetApplyRequest, actor: str) -> dict[str, Any]:
        with self._lock:
            snapshot = self._capture_if_safe(req.safe_mode)
            applied: list[str] = []

            if req.preset_id == "open_reset":
                for tbl in VALID_TABLES:
                    for ch in BUILTIN_CHAINS[tbl]:
                        try:
                            self._exec_iptables(tbl, ["-P", ch, "ACCEPT"])
                        except IptablesError:
                            pass
                    self._exec_iptables(tbl, ["-F"])
                    self._exec_iptables(tbl, ["-X"])
                applied.append("Todas as tabelas limpas e políticas definidas para ACCEPT.")

            elif req.preset_id == "secure_host":
                self._exec_iptables("filter", ["-P", "INPUT", "ACCEPT"])
                self._exec_iptables("filter", ["-F", "INPUT"])
                cmds = [
                    ["-A", "INPUT", "-i", "lo", "-m", "comment", "--comment", "preset-loopback", "-j", "ACCEPT"],
                    [
                        "-A",
                        "INPUT",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "ESTABLISHED,RELATED",
                        "-m",
                        "comment",
                        "--comment",
                        "preset-established",
                        "-j",
                        "ACCEPT",
                    ],
                    [
                        "-A",
                        "INPUT",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "INVALID",
                        "-m",
                        "comment",
                        "--comment",
                        "preset-drop-invalid",
                        "-j",
                        "DROP",
                    ],
                    [
                        "-A",
                        "INPUT",
                        "-p",
                        "tcp",
                        "--dport",
                        str(self.settings.port),
                        "-m",
                        "comment",
                        "--comment",
                        "anti-lockout-web-ui",
                        "-j",
                        "ACCEPT",
                    ],
                    [
                        "-A",
                        "INPUT",
                        "-p",
                        "icmp",
                        "--icmp-type",
                        "echo-request",
                        "-m",
                        "limit",
                        "--limit",
                        "5/sec",
                        "--limit-burst",
                        "10",
                        "-m",
                        "comment",
                        "--comment",
                        "preset-icmp-limit",
                        "-j",
                        "ACCEPT",
                    ],
                ]
                if req.allow_ssh:
                    cmds.append(
                        [
                            "-A",
                            "INPUT",
                            "-p",
                            "tcp",
                            "--dport",
                            "22",
                            "-m",
                            "conntrack",
                            "--ctstate",
                            "NEW",
                            "-m",
                            "comment",
                            "--comment",
                            "preset-allow-ssh",
                            "-j",
                            "ACCEPT",
                        ]
                    )
                for args in cmds:
                    self._exec_iptables("filter", args)
                    applied.append("iptables -t filter " + " ".join(args))
                self._exec_iptables("filter", ["-P", "INPUT", "DROP"])
                applied.append("iptables -t filter -P INPUT DROP")

            elif req.preset_id == "anti_syn_flood":
                try:
                    self._exec_iptables("filter", ["-N", "SYN_FLOOD"])
                except IptablesError:
                    self._exec_iptables("filter", ["-F", "SYN_FLOOD"])
                cmds = [
                    [
                        "-A",
                        "SYN_FLOOD",
                        "-m",
                        "limit",
                        "--limit",
                        "25/sec",
                        "--limit-burst",
                        "50",
                        "-m",
                        "comment",
                        "--comment",
                        "syn-flood-allow",
                        "-j",
                        "RETURN",
                    ],
                    [
                        "-A",
                        "SYN_FLOOD",
                        "-m",
                        "comment",
                        "--comment",
                        "syn-flood-drop",
                        "-j",
                        "DROP",
                    ],
                ]
                for args in cmds:
                    self._exec_iptables("filter", args)
                    applied.append("iptables -t filter " + " ".join(args))

                for target_chain in ("INPUT", "FORWARD"):
                    existing = self._get_rule_specs("filter").get(target_chain, [])
                    if not any("-j SYN_FLOOD" in s for s in existing):
                        jump = [
                            "-I",
                            target_chain,
                            "1",
                            "-p",
                            "tcp",
                            "--syn",
                            "-m",
                            "comment",
                            "--comment",
                            "jump-syn-flood",
                            "-j",
                            "SYN_FLOOD",
                        ]
                        self._exec_iptables("filter", jump)
                        applied.append("iptables -t filter " + " ".join(jump))

            elif req.preset_id == "anti_port_scan":
                try:
                    self._exec_iptables("filter", ["-N", "PORT_SCAN"])
                except IptablesError:
                    self._exec_iptables("filter", ["-F", "PORT_SCAN"])
                scan_rules = [
                    [
                        "-A",
                        "PORT_SCAN",
                        "-p",
                        "tcp",
                        "--tcp-flags",
                        "ALL",
                        "NONE",
                        "-m",
                        "comment",
                        "--comment",
                        "drop-null-scan",
                        "-j",
                        "DROP",
                    ],
                    [
                        "-A",
                        "PORT_SCAN",
                        "-p",
                        "tcp",
                        "--tcp-flags",
                        "ALL",
                        "FIN,PSH,URG",
                        "-m",
                        "comment",
                        "--comment",
                        "drop-xmas-scan",
                        "-j",
                        "DROP",
                    ],
                    [
                        "-A",
                        "PORT_SCAN",
                        "-p",
                        "tcp",
                        "--tcp-flags",
                        "SYN,FIN",
                        "SYN,FIN",
                        "-m",
                        "comment",
                        "--comment",
                        "drop-syn-fin",
                        "-j",
                        "DROP",
                    ],
                    [
                        "-A",
                        "PORT_SCAN",
                        "-p",
                        "tcp",
                        "--tcp-flags",
                        "SYN,RST",
                        "SYN,RST",
                        "-m",
                        "comment",
                        "--comment",
                        "drop-syn-rst",
                        "-j",
                        "DROP",
                    ],
                    [
                        "-A",
                        "PORT_SCAN",
                        "-p",
                        "tcp",
                        "!",
                        "--syn",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "NEW",
                        "-m",
                        "comment",
                        "--comment",
                        "drop-new-not-syn",
                        "-j",
                        "DROP",
                    ],
                ]
                for args in scan_rules:
                    self._exec_iptables("filter", args)
                    applied.append("iptables -t filter " + " ".join(args))

                for target_chain in ("INPUT", "FORWARD"):
                    existing = self._get_rule_specs("filter").get(target_chain, [])
                    if not any("-j PORT_SCAN" in s for s in existing):
                        jump = [
                            "-I",
                            target_chain,
                            "1",
                            "-p",
                            "tcp",
                            "-m",
                            "comment",
                            "--comment",
                            "jump-port-scan",
                            "-j",
                            "PORT_SCAN",
                        ]
                        self._exec_iptables("filter", jump)
                        applied.append("iptables -t filter " + " ".join(jump))

            elif req.preset_id == "nat_router":
                if not req.wan_interface:
                    raise IptablesError("Informe a interface WAN para o preset Roteador NAT.")
                try:
                    self.network.set_ip_forward(True)
                except Exception:
                    pass

                masq_args = ["-A", "POSTROUTING"]
                if req.lan_cidr:
                    masq_args.extend(["-s", req.lan_cidr])
                masq_args.extend(
                    [
                        "-o",
                        req.wan_interface,
                        "-m",
                        "comment",
                        "--comment",
                        "preset-nat-masq",
                        "-j",
                        "MASQUERADE",
                    ]
                )
                self._exec_iptables("nat", masq_args)
                applied.append("iptables -t nat " + " ".join(masq_args))

                fwd_cmds = [
                    [
                        "-A",
                        "FORWARD",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "ESTABLISHED,RELATED",
                        "-m",
                        "comment",
                        "--comment",
                        "preset-fwd-established",
                        "-j",
                        "ACCEPT",
                    ],
                    [
                        "-A",
                        "FORWARD",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "INVALID",
                        "-m",
                        "comment",
                        "--comment",
                        "preset-fwd-drop-invalid",
                        "-j",
                        "DROP",
                    ],
                ]
                lan_out = ["-A", "FORWARD"]
                if req.lan_interface:
                    lan_out.extend(["-i", req.lan_interface])
                if req.lan_cidr:
                    lan_out.extend(["-s", req.lan_cidr])
                lan_out.extend(
                    [
                        "-o",
                        req.wan_interface,
                        "-m",
                        "comment",
                        "--comment",
                        "preset-lan-to-wan",
                        "-j",
                        "ACCEPT",
                    ]
                )
                fwd_cmds.append(lan_out)

                for args in fwd_cmds:
                    self._exec_iptables("filter", args)
                    applied.append("iptables -t filter " + " ".join(args))
                self._exec_iptables("filter", ["-P", "FORWARD", "DROP"])
                applied.append("iptables -t filter -P FORWARD DROP")

            self._dirty = True
            self._finalize_safe(snapshot, f"Aplicar preset '{req.preset_id}'", actor)
            self.log_audit(actor, "apply_preset", f"{req.preset_id} ({len(applied)} operações)")
            return {
                "preset_id": req.preset_id,
                "applied": applied,
                "rollback": self.get_rollback_status(),
            }

    # --- Persistence, Snapshots, Export/Restore ---

    def export_rules(self) -> str:
        res = self._run([self.settings.iptables_save_bin])
        if res.returncode != 0:
            raise IptablesError((res.stderr or "Falha ao executar iptables-save").strip())
        return res.stdout

    def save_persistent(self, actor: str) -> dict[str, Any]:
        with self._lock:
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
        cmd = [self.settings.iptables_restore_bin, "-w", "5"]
        if dry_run:
            cmd.append("--test")
        res = self._run(cmd, stdin_text=content)
        if res.returncode != 0:
            raise IptablesError((res.stderr or "Falha ao validar/restaurar regras.").strip())

    def restore_raw(self, content: str, dry_run: bool, safe_mode: bool, actor: str) -> dict[str, Any]:
        with self._lock:
            # Always dry-run first so broken configs fail cleanly before touching live rules
            self._apply_restore_raw(content, dry_run=True)
            if dry_run:
                return {"valid": True, "applied": False}
            snapshot = self._capture_if_safe(safe_mode)
            self._apply_restore_raw(content, dry_run=False)
            self._dirty = True
            self._finalize_safe(snapshot, "Restaurar configuração raw (iptables-restore)", actor)
        self.log_audit(actor, "restore_raw", f"Restaurado ({len(content)} bytes)")
        return {"valid": True, "applied": True, "rollback": self.get_rollback_status()}

    def list_snapshots(self) -> list[dict[str, Any]]:
        self.settings.snapshots_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for path in sorted(
            self.settings.snapshots_dir.glob("*.v4"),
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
            target = self.settings.snapshots_dir / f"{name}.v4"
            target.write_text(content, encoding="utf-8")
        self.log_audit(actor, "create_snapshot", f"Snapshot '{name}' criado")
        return {"name": name, "size": len(content.encode("utf-8"))}

    def restore_snapshot(self, name: str, safe_mode: bool, actor: str) -> dict[str, Any]:
        target = self.settings.snapshots_dir / f"{name}.v4"
        if not target.exists():
            raise IptablesError(f"Snapshot '{name}' não encontrado.")
        content = target.read_text(encoding="utf-8")
        result = self.restore_raw(content, dry_run=False, safe_mode=safe_mode, actor=actor)
        self.log_audit(actor, "restore_snapshot", f"Snapshot '{name}' restaurado")
        return result

    def delete_snapshot(self, name: str, actor: str) -> None:
        target = self.settings.snapshots_dir / f"{name}.v4"
        if not target.exists():
            raise IptablesError(f"Snapshot '{name}' não encontrado.")
        target.unlink()
        self.log_audit(actor, "delete_snapshot", f"Snapshot '{name}' removido")
