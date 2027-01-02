"""Runtime configuration for FW (NGFW Web Firewall — nftables)."""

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
    nft_bin: str
    ip_bin: str
    conntrack_bin: str
    admin_auth_file: Path = None  # type: ignore[assignment]
    tls_enabled: bool = False
    tls_cert_file: Path = None  # type: ignore[assignment]
    tls_key_file: Path = None  # type: ignore[assignment]
    login_max_attempts: int = 5
    login_lockout_seconds: int = 300
    engine_socket_path: Path = Path("/run/fw/engine.sock")
    engine_mode: str = "auto"  # auto | rpc | direct
    metrics_token: str = ""
    metrics_allowed_cidrs: tuple[str, ...] = (
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )

    def __post_init__(self) -> None:
        if self.admin_auth_file is None:
            object.__setattr__(self, "admin_auth_file", self.data_dir / "admin_auth.json")
        if self.tls_cert_file is None:
            object.__setattr__(self, "tls_cert_file", self.data_dir / "panel-tls.crt")
        if self.tls_key_file is None:
            object.__setattr__(self, "tls_key_file", self.data_dir / "panel-tls.key")

    def resolve_engine_mode(self) -> str:
        mode = (self.engine_mode or "auto").strip().lower()
        if mode in ("rpc", "direct"):
            return mode
        if self.engine_socket_path.exists() or os.geteuid() != 0:
            return "rpc"
        return "direct"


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
        os.chmod(secret_file, 0o640)
        return generated
    except OSError:
        return secrets.token_hex(32)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _parse_cidrs(raw: str) -> tuple[str, ...]:
    items = tuple(x.strip() for x in (raw or "").split(",") if x.strip())
    if items:
        return items
    return ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def load_settings() -> Settings:
    data_dir = Path(os.getenv("FIREWALL_DATA_DIR", "/etc/fw"))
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
        rules_file=data_dir / "rules.nft",
        snapshots_dir=data_dir / "snapshots",
        audit_file=data_dir / "audit.jsonl",
        secret_key=_load_or_create_secret(data_dir),
        session_ttl_seconds=int(os.getenv("FIREWALL_SESSION_TTL", "43200")),
        rollback_timeout_seconds=int(os.getenv("FIREWALL_ROLLBACK_TIMEOUT", "60")),
        nft_bin=os.getenv("NFT_BIN", "nft"),
        ip_bin=os.getenv("IP_BIN", "ip"),
        conntrack_bin=os.getenv("CONNTRACK_BIN", "conntrack"),
        admin_auth_file=data_dir / "admin_auth.json",
        tls_enabled=_env_bool("FIREWALL_TLS", False),
        tls_cert_file=Path(os.getenv("FIREWALL_TLS_CERT", str(data_dir / "panel-tls.crt"))),
        tls_key_file=Path(os.getenv("FIREWALL_TLS_KEY", str(data_dir / "panel-tls.key"))),
        login_max_attempts=max(3, int(os.getenv("FIREWALL_LOGIN_MAX_ATTEMPTS", "5"))),
        login_lockout_seconds=max(30, int(os.getenv("FIREWALL_LOGIN_LOCKOUT_SECONDS", "300"))),
        engine_socket_path=Path(os.getenv("FW_ENGINE_SOCKET", "/run/fw/engine.sock")),
        engine_mode=os.getenv("FW_ENGINE_MODE", "auto"),
        metrics_token=os.getenv("FIREWALL_METRICS_TOKEN", "").strip(),
        metrics_allowed_cidrs=_parse_cidrs(os.getenv("FIREWALL_METRICS_ALLOWED_CIDRS", "")),
    )
