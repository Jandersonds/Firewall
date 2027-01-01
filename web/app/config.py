"""Runtime configuration for Janderson Firewall Web."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    admin_user: str
    admin_password: str
    using_default_password: bool
    data_dir: Path
    rules_file: Path
    snapshots_dir: Path
    audit_file: Path
    secret_key: str
    session_ttl_seconds: int
    rollback_timeout_seconds: int
    iptables_bin: str
    iptables_save_bin: str
    iptables_restore_bin: str
    ip_bin: str
    conntrack_bin: str


def _load_or_create_secret(data_dir: Path) -> str:
    env_secret = os.getenv("FIREWALL_SECRET", "").strip()
    if env_secret:
        return env_secret

    secret_file = data_dir / ".secret"
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        if secret_file.exists():
            stored = secret_file.read_text(encoding="utf-8").strip()
            if stored:
                return stored
        generated = secrets.token_hex(32)
        secret_file.write_text(generated, encoding="utf-8")
        os.chmod(secret_file, 0o600)
        return generated
    except OSError:
        return secrets.token_hex(32)


def load_settings() -> Settings:
    data_dir = Path(os.getenv("FIREWALL_DATA_DIR", "/etc/janderson-firewall"))
    admin_user = os.getenv("FIREWALL_USER", "admin")
    raw_password = os.getenv("FIREWALL_PASSWORD")
    if raw_password is None or raw_password == "":
        admin_password = "firewall123"
        using_default_password = True
    else:
        admin_password = raw_password
        using_default_password = False

    return Settings(
        host=os.getenv("FIREWALL_HOST", "0.0.0.0"),
        port=int(os.getenv("FIREWALL_PORT", "8080")),
        admin_user=admin_user,
        admin_password=admin_password,
        using_default_password=using_default_password,
        data_dir=data_dir,
        rules_file=data_dir / "rules.v4",
        snapshots_dir=data_dir / "snapshots",
        audit_file=data_dir / "audit.jsonl",
        secret_key=_load_or_create_secret(data_dir),
        session_ttl_seconds=int(os.getenv("FIREWALL_SESSION_TTL", "43200")),
        rollback_timeout_seconds=int(os.getenv("FIREWALL_ROLLBACK_TIMEOUT", "60")),
        iptables_bin=os.getenv("IPTABLES_BIN", "iptables"),
        iptables_save_bin=os.getenv("IPTABLES_SAVE_BIN", "iptables-save"),
        iptables_restore_bin=os.getenv("IPTABLES_RESTORE_BIN", "iptables-restore"),
        ip_bin=os.getenv("IP_BIN", "ip"),
        conntrack_bin=os.getenv("CONNTRACK_BIN", "conntrack"),
    )
