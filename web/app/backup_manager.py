"""Full appliance configuration backup & restore (all JSON configs + atomic nftables rules.nft)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .nftables_manager import NftablesError, NftablesManager

BACKUP_SCHEMA = "fw-backup/v8"
BACKUP_HISTORY_RE = __import__("re").compile(r"^[A-Za-z0-9._\-]{1,72}\.json$")
MAX_ROLLING_BACKUPS = 20

ALLOWED_CONFIG_FILES = (
    "interfaces.json",
    "vlans.json",
    "dhcp.json",
    "proxy.json",
    "access_control.json",
    "ips.json",
    "ids_engines.json",
    "ngfw_l7.json",
    "crowdsec.json",
    "zeek_siem.json",
    "qos.json",
    "vpn.json",
    "alerts.json",
    "objects.json",
)


class BackupError(RuntimeError):
    """Raised when a full backup export or restore fails."""


def _redact_secrets(filename: str, data: Any) -> Any:
    copy = json.loads(json.dumps(data))
    if not isinstance(copy, dict):
        return copy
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
    def __init__(self, settings: Settings, firewall: NftablesManager):
        self.settings = settings
        self.firewall = firewall
        self.backups_dir = settings.data_dir / "backups"

    def export_full(self, include_secrets: bool = False, actor: str = "admin") -> dict[str, Any]:
        configs: dict[str, Any] = {}
        for filename in ALLOWED_CONFIG_FILES:
            path = self.settings.data_dir / filename
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, (dict, list)):
                    configs[filename] = data if include_secrets else _redact_secrets(filename, data)
            except (OSError, json.JSONDecodeError):
                continue

        rules_nft = ""
        try:
            rules_nft = self.firewall.export_rules()
        except NftablesError:
            if self.settings.rules_file.exists():
                rules_nft = self.settings.rules_file.read_text(encoding="utf-8", errors="ignore")

        bundle = {
            "schema": BACKUP_SCHEMA,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "include_secrets": bool(include_secrets),
            "configs": configs,
            "rules_nft": rules_nft,
            "rules_v4": rules_nft,  # backward compat field
        }
        self.firewall.log_audit(
            actor,
            "full_backup_export",
            f"Exportação completa ({len(configs)} módulos, nftables, segredos={'sim' if include_secrets else 'não'})",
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
        except NftablesError:
            pass

        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        restored_files: list[str] = []
        skipped_files: list[str] = []

        for filename, data in configs.items():
            if filename not in ALLOWED_CONFIG_FILES or not isinstance(data, (dict, list)):
                skipped_files.append(str(filename))
                continue
            target = self.settings.data_dir / filename
            # Preserve local secrets when restoring a redacted backup
            if filename == "alerts.json" and isinstance(data, dict) and target.exists():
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
        rules_nft = bundle.get("rules_nft") or bundle.get("rules_v4")
        if apply_firewall and isinstance(rules_nft, str) and rules_nft.strip():
            res = self.firewall.restore_raw(content=rules_nft, dry_run=False, safe_mode=safe_mode, actor=actor)
            fw_applied = True
            rollback = res.get("rollback")

        self.firewall.log_audit(
            actor,
            "full_backup_import",
            f"Restaurados {len(restored_files)} módulos (regras nftables aplicadas={'sim' if fw_applied else 'não'})",
        )
        return {
            "restored_files": restored_files,
            "skipped_files": skipped_files,
            "pre_snapshot": pre_snapshot,
            "firewall_applied": fw_applied,
            "rollback": rollback,
        }

    # --- Rolling Backup History ---

    def _safe_backup_path(self, filename: str):
        if not BACKUP_HISTORY_RE.match(filename or ""):
            raise BackupError("Nome de arquivo de backup inválido.")
        return self.backups_dir / filename

    def list_history(self) -> list[dict[str, Any]]:
        if not self.backups_dir.exists():
            return []
        entries: list[dict[str, Any]] = []
        for path in sorted(self.backups_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                st = path.stat()
                data = json.loads(path.read_text(encoding="utf-8"))
                entries.append({
                    "filename": path.name,
                    "size_bytes": st.st_size,
                    "created_at": data.get("exported_at") or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                    "modules_count": len(data.get("configs", {})),
                    "schema": data.get("schema", "unknown"),
                })
            except Exception:
                continue
        return entries

    def create_revision(self, label: str = "auto", actor: str = "admin") -> dict[str, Any]:
        import re as _re
        safe_label = _re.sub(r"[^A-Za-z0-9_\-]", "-", (label or "manual").strip())[:24] or "manual"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"fw-{stamp}-{safe_label}.json"
        bundle = self.export_full(include_secrets=False, actor=actor)
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        dest = self.backups_dir / filename
        dest.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(dest, 0o600)

        # Keep rolling retention limit
        all_files = sorted(self.backups_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in all_files[MAX_ROLLING_BACKUPS:]:
            try:
                old.unlink()
            except OSError:
                pass
        return {"filename": filename, "history": self.list_history()}

    def get_revision_bundle(self, filename: str) -> dict[str, Any]:
        path = self._safe_backup_path(filename)
        if not path.exists():
            raise BackupError(f"Revisão '{filename}' não encontrada.")
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BackupError(f"Falha ao ler revisão: {exc}") from exc

    def delete_revision(self, filename: str, actor: str = "admin") -> dict[str, Any]:
        path = self._safe_backup_path(filename)
        if not path.exists():
            raise BackupError(f"Revisão '{filename}' não encontrada.")
        path.unlink()
        self.firewall.log_audit(actor, "backup_revision_delete", f"Revisão {filename} excluída")
        return {"deleted": filename, "history": self.list_history()}
