"""Full appliance configuration backup & restore (all JSON configs + iptables rules.v4)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .iptables_manager import IptablesError, IptablesManager

BACKUP_SCHEMA = "fw-backup/v3"
ALLOWED_CONFIG_FILES = (
    "interfaces.json",
    "vlans.json",
    "dhcp.json",
    "proxy.json",
    "access_control.json",
    "ips.json",
    "qos.json",
    "vpn.json",
    "alerts.json",
)


class BackupError(RuntimeError):
    """Raised when a full backup export or restore fails."""


def _redact_secrets(filename: str, data: dict[str, Any]) -> dict[str, Any]:
    copy = json.loads(json.dumps(data))
    if filename == "alerts.json":
        copy["telegram_bot_token"] = None
        copy["smtp_password"] = None
    elif filename == "vpn.json":
        copy["server_private_key"] = ""
        for p in copy.get("peers", []):
            if isinstance(p, dict):
                p["private_key"] = ""
                p["preshared_key"] = ""
    return copy


class BackupManager:
    def __init__(self, settings: Settings, firewall: IptablesManager):
        self.settings = settings
        self.firewall = firewall

    def export_full(self, include_secrets: bool = False, actor: str = "admin") -> dict[str, Any]:
        configs: dict[str, Any] = {}
        for filename in ALLOWED_CONFIG_FILES:
            path = self.settings.data_dir / filename
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    configs[filename] = data if include_secrets else _redact_secrets(filename, data)
            except (OSError, json.JSONDecodeError):
                continue

        rules_v4 = ""
        try:
            rules_v4 = self.firewall.export_rules()
        except IptablesError:
            if self.settings.rules_file.exists():
                rules_v4 = self.settings.rules_file.read_text(encoding="utf-8", errors="ignore")

        bundle = {
            "schema": BACKUP_SCHEMA,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "include_secrets": bool(include_secrets),
            "configs": configs,
            "rules_v4": rules_v4,
        }
        self.firewall.log_audit(
            actor,
            "full_backup_export",
            f"Exportação completa ({len(configs)} módulos, segredos={'sim' if include_secrets else 'não'})",
        )
        return bundle

    def import_full(
        self,
        bundle: dict[str, Any],
        apply_firewall: bool = False,
        safe_mode: bool = True,
        actor: str = "admin",
    ) -> dict[str, Any]:
        if not isinstance(bundle, dict):
            raise BackupError("Arquivo de backup inválido.")
        schema = str(bundle.get("schema", ""))
        if not schema.startswith("fw-backup/"):
            raise BackupError("Formato não reconhecido (campo 'schema' inválido).")

        configs = bundle.get("configs")
        if not isinstance(configs, dict):
            raise BackupError("Seção 'configs' ausente ou inválida no backup.")

        # Always save a pre-restore snapshot when rules exist
        pre_snapshot = None
        try:
            snap_name = f"pre-restore-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
            self.firewall.create_snapshot(snap_name, actor=actor)
            pre_snapshot = snap_name
        except IptablesError:
            pass

        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        restored_files: list[str] = []
        skipped_files: list[str] = []

        for filename, data in configs.items():
            if filename not in ALLOWED_CONFIG_FILES or not isinstance(data, dict):
                skipped_files.append(str(filename))
                continue
            target = self.settings.data_dir / filename
            # Preserve local secrets when restoring a redacted backup
            if filename == "alerts.json" and target.exists():
                try:
                    existing = json.loads(target.read_text(encoding="utf-8"))
                    if not data.get("telegram_bot_token") and existing.get("telegram_bot_token"):
                        data["telegram_bot_token"] = existing["telegram_bot_token"]
                    if not data.get("smtp_password") and existing.get("smtp_password"):
                        data["smtp_password"] = existing["smtp_password"]
                except Exception:
                    pass

            tmp = target.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if filename in ("vpn.json", "alerts.json"):
                os.chmod(tmp, 0o600)
            tmp.replace(target)
            restored_files.append(filename)

        fw_applied = False
        rollback = None
        rules_v4 = bundle.get("rules_v4")
        if apply_firewall and isinstance(rules_v4, str) and rules_v4.strip():
            res = self.firewall.restore_raw(content=rules_v4, dry_run=False, safe_mode=safe_mode, actor=actor)
            fw_applied = True
            rollback = res.get("rollback")

        self.firewall.log_audit(
            actor,
            "full_backup_import",
            f"Restaurados {len(restored_files)} módulos (regras aplicadas={'sim' if fw_applied else 'não'})",
        )
        return {
            "restored_files": restored_files,
            "skipped_files": skipped_files,
            "pre_snapshot": pre_snapshot,
            "firewall_applied": fw_applied,
            "rollback": rollback,
        }
