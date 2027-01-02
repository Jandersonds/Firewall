"""Hardened HMAC-signed authentication, PBKDF2 password override, and login rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, status

from .config import Settings

SESSION_COOKIE_NAME = "fw_session"
PBKDF2_ITERATIONS = 200_000


class AuthError(RuntimeError):
    """Raised when credential management operations fail."""


class LoginThrottle:
    """Thread-safe per-IP brute-force lockout tracker."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300, lockout_seconds: int = 300):
        self.max_attempts = max(2, int(max_attempts))
        self.window_seconds = max(30, int(window_seconds))
        self.lockout_seconds = max(30, int(lockout_seconds))
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _prune_unlocked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired_locks = [ip for ip, until in self._locked_until.items() if until <= now]
        for ip in expired_locks:
            self._locked_until.pop(ip, None)
        stale_ips: list[str] = []
        for ip, stamps in self._failures.items():
            kept = [t for t in stamps if t >= cutoff]
            if kept:
                self._failures[ip] = kept
            else:
                stale_ips.append(ip)
        for ip in stale_ips:
            self._failures.pop(ip, None)

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            self._prune_unlocked(now)
            until = self._locked_until.get(key)
            if until and until > now:
                return False, max(1, int(until - now) + 1)
            return True, 0

    def record_failure(self, key: str) -> tuple[bool, int]:
        """Record a failed login. Returns (newly_locked, lockout_seconds)."""
        now = time.monotonic()
        with self._lock:
            self._prune_unlocked(now)
            stamps = self._failures.setdefault(key, [])
            stamps.append(now)
            if len(stamps) >= self.max_attempts:
                self._locked_until[key] = now + self.lockout_seconds
                self._failures.pop(key, None)
                return True, self.lockout_seconds
            return False, 0

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._prune_unlocked(now)
            return {
                "locked_clients": [
                    {"client": ip, "retry_after_seconds": max(1, int(until - now) + 1)}
                    for ip, until in self._locked_until.items()
                ],
                "tracked_failures": len(self._failures),
            }


def hash_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return digest.hex(), salt.hex()


def _load_admin_override(settings: Settings) -> Optional[dict[str, Any]]:
    path = settings.admin_auth_file
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("password_hash") and data.get("salt"):
            return data
    except (OSError, json.JSONDecodeError):
        return None
    return None


def get_password_version(settings: Settings) -> int:
    override = _load_admin_override(settings)
    if override is None:
        return 0
    try:
        return int(override.get("pw_version", 1))
    except (TypeError, ValueError):
        return 1


def is_using_default_password(settings: Settings) -> bool:
    override = _load_admin_override(settings)
    if override is not None:
        return bool(override.get("using_default_password", False))
    return bool(settings.using_default_password)


def get_effective_admin_user(settings: Settings) -> str:
    override = _load_admin_override(settings)
    if override and isinstance(override.get("username"), str) and override["username"].strip():
        return override["username"].strip()
    return settings.admin_user


def _sign(payload_b64: str, secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def create_token(username: str, settings: Settings) -> str:
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + settings.session_ttl_seconds,
        "pv": get_password_version(settings),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    signature = _sign(payload_b64, settings.secret_key)
    return f"{payload_b64}.{signature}"


def verify_token(token: str, settings: Settings) -> Optional[str]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, signature = token.split(".", 1)
    except ValueError:
        return None

    expected = _sign(payload_b64, settings.secret_key)
    if not hmac.compare_digest(signature, expected):
        return None

    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None

    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    sub = payload.get("sub")
    if not isinstance(exp, int) or not isinstance(sub, str):
        return None
    if exp < int(time.time()):
        return None
    current_pv = get_password_version(settings)
    token_pv = payload.get("pv", 0)
    if token_pv != current_pv:
        return None
    return sub


def verify_credentials(username: str, password: str, settings: Settings) -> bool:
    override = _load_admin_override(settings)
    if override is not None:
        expected_user = str(override.get("username") or settings.admin_user)
        user_ok = hmac.compare_digest(username, expected_user)
        computed_hash, _ = hash_password(password, str(override["salt"]))
        pass_ok = hmac.compare_digest(computed_hash, str(override["password_hash"]))
        return user_ok and pass_ok

    user_ok = hmac.compare_digest(username, settings.admin_user)
    pass_ok = hmac.compare_digest(password, settings.admin_password)
    return user_ok and pass_ok


def change_admin_password(
    current_password: str,
    new_password: str,
    settings: Settings,
    new_username: Optional[str] = None,
) -> dict[str, Any]:
    """Validate current admin password and persist salted PBKDF2 hash atomically."""
    current_user = get_effective_admin_user(settings)
    if not verify_credentials(current_user, current_password, settings):
        raise AuthError("Senha atual incorreta.")
    if len(new_password) < 8:
        raise AuthError("A nova senha deve ter pelo menos 8 caracteres.")
    target_user = (new_username or current_user).strip()
    if len(target_user) < 2 or len(target_user) > 64:
        raise AuthError("Nome de usuário inválido.")

    pw_hash, salt_hex = hash_password(new_password)
    next_version = get_password_version(settings) + 1
    record = {
        "username": target_user,
        "password_hash": pw_hash,
        "salt": salt_hex,
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "pw_version": next_version,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        settings.admin_auth_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = settings.admin_auth_file.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp_path, 0o640)
        _apply_fw_ui_group(tmp_path)
        tmp_path.replace(settings.admin_auth_file)
    except OSError as exc:
        raise AuthError(f"Falha ao salvar nova senha: {exc}") from exc

    return {
        "username": target_user,
        "pw_version": next_version,
        "updated_at": record["updated_at"],
    }


def _apply_fw_ui_group(path: Any) -> None:
    """When running as root, assign group fw-ui so unprivileged fw-web can read 0640 files."""
    if os.geteuid() != 0:
        return
    try:
        import grp

        gid = grp.getgrnam("fw-ui").gr_gid
        os.chown(path, 0, gid)
    except (KeyError, OSError):
        pass


def bootstrap_admin_auth_from_env(settings: Settings, env_file: Optional[Any] = None) -> bool:
    """Migrate plaintext FIREWALL_PASSWORD from fw.env into salted PBKDF2 admin_auth.json (0640) and strip it from fw.env."""
    from pathlib import Path

    env_path = Path(env_file) if env_file is not None else (settings.data_dir / "fw.env")
    env_password: Optional[str] = None
    env_user = settings.admin_user
    env_lines: list[str] = []

    if env_path.exists():
        try:
            env_lines = env_path.read_text(encoding="utf-8").splitlines()
            for ln in env_lines:
                stripped = ln.strip()
                if stripped.startswith("FIREWALL_PASSWORD="):
                    env_password = stripped.split("=", 1)[1].strip()
                elif stripped.startswith("FIREWALL_USER="):
                    val = stripped.split("=", 1)[1].strip()
                    if val:
                        env_user = val
        except OSError:
            pass

    created = False
    if not settings.admin_auth_file.exists():
        pw = env_password if env_password else settings.admin_password
        pw_hash, salt_hex = hash_password(pw)
        record = {
            "username": env_user,
            "password_hash": pw_hash,
            "salt": salt_hex,
            "algorithm": "pbkdf2_hmac_sha256",
            "iterations": PBKDF2_ITERATIONS,
            "pw_version": 1,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "using_default_password": pw == "firewall123",
        }
        settings.admin_auth_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = settings.admin_auth_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o640)
        _apply_fw_ui_group(tmp)
        tmp.replace(settings.admin_auth_file)
        created = True
    else:
        try:
            os.chmod(settings.admin_auth_file, 0o640)
            _apply_fw_ui_group(settings.admin_auth_file)
        except OSError:
            pass

    # Strip plaintext FIREWALL_PASSWORD from fw.env once PBKDF2 hash is persisted
    if env_path.exists() and any(ln.strip().startswith("FIREWALL_PASSWORD=") for ln in env_lines):
        cleaned = [ln for ln in env_lines if not ln.strip().startswith("FIREWALL_PASSWORD=")]
        tmp_env = env_path.with_suffix(".env.tmp")
        tmp_env.write_text("\n".join(cleaned).rstrip() + "\n", encoding="utf-8")
        os.chmod(tmp_env, 0o640)
        _apply_fw_ui_group(tmp_env)
        tmp_env.replace(env_path)
    return created


def extract_token_from_request(request: Request) -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token
    return None


def make_auth_dependency(settings: Settings):
    def require_user(request: Request) -> str:
        token = extract_token_from_request(request)
        user = verify_token(token or "", settings)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Autenticação necessária.",
            )
        return user

    return Depends(require_user)
