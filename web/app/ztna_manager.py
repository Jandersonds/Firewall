"""ZTNA (LDAP / Active Directory + Device Posture) and Selective SSL Bump (Internal CA / GPO) manager."""

from __future__ import annotations

import grp
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .nftables_manager import NftablesManager

ZTNA_CONFIG_FILENAME = "ztna.json"
DEFAULT_CA_DIR = Path("/etc/fw/ca")
DEFAULT_ZTNA_SECRET_DIR = Path("/etc/fw/ztna")
DEFAULT_SSL_DB_DIR = Path("/var/spool/squid/ssl_db")

LDAP_URI_RE = re.compile(r"^ldaps?://[a-zA-Z0-9._-]+(:\d{1,5})?$")
LDAP_ATTR_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9-]{0,48}$")
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
USER_RE = re.compile(r"^[a-zA-Z0-9._@-]{2,64}$")
SAFE_CN_RE = re.compile(r"^[a-zA-Z0-9 .,_()/-]{2,64}$")

DEFAULT_SPLICE_BYPASS_DOMAINS: list[str] = [
    ".gov.br",
    ".bcb.gov.br",
    ".itau.com.br",
    ".bradesco.com.br",
    ".bb.com.br",
    ".santander.com.br",
    ".caixa.gov.br",
    ".nubank.com.br",
    ".inter.co",
    ".windowsupdate.com",
    ".update.microsoft.com",
    ".login.microsoftonline.com",
    ".office365.com",
    ".apple.com",
    ".icloud.com",
    ".mzstatic.com",
]


class ZtnaError(RuntimeError):
    """Raised when ZTNA / LDAP / Internal CA configuration or validation fails."""


def _clean_squid_arg(value: str) -> str:
    """Strip quotes, CR/LF and control characters to prevent squid.conf directive injection."""
    return re.sub(r'["\r\n\x00-\x1f\x7f]', "", (value or "").strip())


def _safe_acl_id(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", (raw or "").strip()) or "item"


def _find_squid_helper(candidates: tuple[str, ...], fallback: str) -> str:
    for path in candidates:
        if Path(path).exists():
            return path
    return fallback


def find_basic_ldap_auth() -> str:
    return _find_squid_helper(
        (
            "/usr/lib/squid/basic_ldap_auth",
            "/usr/lib/squid3/basic_ldap_auth",
            "/usr/lib64/squid/basic_ldap_auth",
        ),
        "/usr/lib/squid/basic_ldap_auth",
    )


def find_ext_ldap_group_acl() -> str:
    return _find_squid_helper(
        (
            "/usr/lib/squid/ext_ldap_group_acl",
            "/usr/lib/squid3/ext_ldap_group_acl",
            "/usr/lib64/squid/ext_ldap_group_acl",
        ),
        "/usr/lib/squid/ext_ldap_group_acl",
    )


def find_ssl_certgen() -> str:
    return _find_squid_helper(
        (
            "/usr/lib/squid/security_file_certgen",
            "/usr/lib/squid3/security_file_certgen",
            "/usr/lib64/squid/security_file_certgen",
            "/usr/lib/squid/ssl_crtd",
        ),
        "/usr/lib/squid/security_file_certgen",
    )


def parse_ldap_server_host_port(server_uri: str) -> tuple[str, str, int]:
    """Return (scheme, host, port) from a validated ldap:// or ldaps:// URI."""
    cleaned = (server_uri or "").strip()
    if not LDAP_URI_RE.match(cleaned):
        raise ValueError(f"URI LDAP inválida (use ldap:// ou ldaps://): {server_uri!r}")
    scheme, rest = cleaned.split("://", 1)
    if ":" in rest:
        host, port_str = rest.rsplit(":", 1)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"Porta LDAP inválida: {port}")
    else:
        host = rest
        port = 636 if scheme.lower() == "ldaps" else 389
    return scheme.lower(), host, port


def _chown_proxy(path: Path, mode: int) -> None:
    try:
        proxy_gid = grp.getgrnam("proxy").gr_gid
        os.chown(path, 0, proxy_gid)
    except (KeyError, OSError):
        pass
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _ca_paths(ca_dir: Path = DEFAULT_CA_DIR) -> dict[str, Path]:
    return {
        "dir": ca_dir,
        "crt": ca_dir / "fw-ca.crt",
        "der": ca_dir / "fw-ca.der",
        "key": ca_dir / "fw-ca.key",
        "pem": ca_dir / "fw-ca.pem",
    }


def _secret_path(secret_dir: Path = DEFAULT_ZTNA_SECRET_DIR) -> Path:
    return secret_dir / "ldap_bind.secret"


def build_gpo_instructions(panel_base_url: str = "http://<IP_DO_FIREWALL>:8080") -> dict[str, Any]:
    base = panel_base_url.rstrip("/")
    crt_url = f"{base}/api/ssl-bump/ca.crt"
    der_url = f"{base}/api/ssl-bump/ca.cer"
    return {
        "pem_download_url": crt_url,
        "der_download_url": der_url,
        "gpo_path": "Configuração do Computador → Políticas → Configurações do Windows → Configurações de Segurança → Políticas de Chave Pública → Autoridades de Certificação Raiz Confiáveis",
        "powershell_install": f'Invoke-WebRequest -Uri "{der_url}" -OutFile "$env:TEMP\\fw-ca.cer"; certutil -addstore -f Root "$env:TEMP\\fw-ca.cer"',
        "linux_install": f"curl -fsSL {crt_url} -o /usr/local/share/ca-certificates/fw-ca.crt && update-ca-certificates",
        "firefox_note": "No Firefox/GPO, ative 'Certificates → ImportEnterpriseRoots = true' para confiar automaticamente na CA do Windows.",
    }


# --- Pure Squid rendering helpers ---


def render_ldap_auth_lines(
    ldap_cfg: dict[str, Any],
    *,
    auth_realm: str = "FW Proxy ZTNA - LDAP/Active Directory",
    secret_file: Path = DEFAULT_ZTNA_SECRET_DIR / "ldap_bind.secret",
    has_secret: bool = False,
) -> tuple[list[str], list[dict[str, str]]]:
    """Render Squid basic_ldap_auth + ext_ldap_group_acl directives.

    Returns (squid_lines, mapped_acls) where mapped_acls holds
    [{"acl_name": ..., "fw_group": ..., "ldap_group_dn": ...}].
    """
    server_uri = _clean_squid_arg(str(ldap_cfg.get("server_uri") or ""))
    base_dn = _clean_squid_arg(str(ldap_cfg.get("base_dn") or ""))
    bind_dn = _clean_squid_arg(str(ldap_cfg.get("bind_dn") or ""))
    user_attr = _clean_squid_arg(str(ldap_cfg.get("user_attr") or "sAMAccountName"))
    user_filter = _clean_squid_arg(
        str(ldap_cfg.get("user_filter") or f"(&(objectClass=person)({user_attr}=%s))")
    )
    group_attr = _clean_squid_arg(str(ldap_cfg.get("group_attr") or "memberOf"))
    starttls = bool(ldap_cfg.get("starttls", False))
    verify_tls = bool(ldap_cfg.get("verify_tls", True))

    scheme, host, port = parse_ldap_server_host_port(server_uri)
    if not base_dn or base_dn.startswith("-"):
        raise ZtnaError("Base DN LDAP inválido ou vazio.")
    if not LDAP_ATTR_RE.match(user_attr):
        user_attr = "sAMAccountName"
    if not LDAP_ATTR_RE.match(group_attr):
        group_attr = "memberOf"
    if "%s" not in user_filter:
        user_filter = f"(&(objectClass=person)({user_attr}=%s))"

    basic_bin = find_basic_ldap_auth()
    grp_bin = find_ext_ldap_group_acl()
    realm_clean = _clean_squid_arg(auth_realm) or "FW Proxy ZTNA"

    conn_flags: list[str] = ["-v", "3", "-b", f'"{base_dn}"', "-f", f'"{user_filter}"']
    if bind_dn and not bind_dn.startswith("-"):
        conn_flags.extend(["-D", f'"{bind_dn}"'])
        if has_secret:
            conn_flags.extend(["-W", str(secret_file)])
    if scheme == "ldaps":
        conn_flags.extend(["-H", f"ldaps://{host}:{port}"])
    else:
        conn_flags.extend(["-h", host, "-p", str(port)])
        if starttls:
            conn_flags.append("-Z")
    if not verify_tls:
        conn_flags.append("-R")

    lines: list[str] = [
        "",
        "# Autenticacao ZTNA via LDAP / Active Directory (credencial via -W, nunca em texto plano)",
        f"auth_param basic program {basic_bin} {' '.join(conn_flags)}",
        "auth_param basic children 5 startup=1 idle=1",
        f"auth_param basic realm {realm_clean}",
        "auth_param basic credentialsttl 1 hour",
        "acl authenticated proxy_auth REQUIRED",
    ]

    mapped_acls: list[dict[str, str]] = []
    mappings = [
        m for m in (ldap_cfg.get("group_mappings") or [])
        if (m.get("ldap_group_dn") or "").strip() and (m.get("fw_group") or "").strip()
    ]
    if mappings:
        grp_flags: list[str] = [
            "-v",
            "3",
            "-b",
            f'"{base_dn}"',
            "-f",
            f'"(&(objectClass=person)({user_attr}=%u)({group_attr}=%g))"',
        ]
        if bind_dn and not bind_dn.startswith("-"):
            grp_flags.extend(["-D", f'"{bind_dn}"'])
            if has_secret:
                grp_flags.extend(["-W", str(secret_file)])
        if scheme == "ldaps":
            grp_flags.extend(["-H", f"ldaps://{host}:{port}"])
        else:
            grp_flags.extend(["-h", host, "-p", str(port)])
            if starttls:
                grp_flags.append("-Z")
        if not verify_tls:
            grp_flags.append("-R")
        lines.append(
            f"external_acl_type fw_ldap_group ttl=300 negative_ttl=60 %LOGIN {grp_bin} {' '.join(grp_flags)}"
        )
        for idx, m in enumerate(mappings, start=1):
            dn = _clean_squid_arg(str(m["ldap_group_dn"]))
            fw_group = _clean_squid_arg(str(m["fw_group"])).lower()
            acl_name = f"ldap_grp_{idx}_{_safe_acl_id(fw_group)}"
            lines.append(f'acl {acl_name} external fw_ldap_group "{dn}"')
            mapped_acls.append(
                {
                    "acl_name": acl_name,
                    "fw_group": fw_group,
                    "ldap_group_dn": dn,
                }
            )

    return lines, mapped_acls


def render_selective_ssl_bump_directives(
    ssl_cfg: dict[str, Any],
    *,
    ca_pem_path: Path = DEFAULT_CA_DIR / "fw-ca.pem",
    ssl_db_dir: Path = DEFAULT_SSL_DB_DIR,
    bypass_list_path: Optional[Path] = None,
    bump_list_path: Optional[Path] = None,
) -> tuple[list[str], list[str], list[str]]:
    """Return (global_lines, acl_lines, ssl_bump_rules) for selective Squid SSL Bump."""
    size_mb = max(4, min(128, int(ssl_cfg.get("ssl_db_mb", 16))))
    certgen = find_ssl_certgen()
    global_lines = [
        f"sslcrtd_program {certgen} -s {ssl_db_dir} -M {size_mb}MB",
        "sslcrtd_children 3 startup=1 idle=1",
    ]
    acl_lines: list[str] = [
        "acl step2 at_step SslBump2",
        "acl step3 at_step SslBump3",
    ]
    if bypass_list_path is not None:
        acl_lines.append(f'acl sni_ssl_bypass ssl::server_name "{bypass_list_path}"')
    if bump_list_path is not None:
        acl_lines.append(f'acl sni_ssl_bump_targets ssl::server_name "{bump_list_path}"')

    rules: list[str] = []
    if bypass_list_path is not None:
        rules.append("ssl_bump splice sni_ssl_bypass")
    if bump_list_path is not None:
        rules.append("ssl_bump bump sni_ssl_bump_targets")

    # Cert error policy (applies to bumped connections only)
    if bool(ssl_cfg.get("sslproxy_cert_error_deny", True)):
        rules.append("sslproxy_cert_error deny all")
    else:
        rules.append("sslproxy_cert_error allow all")

    _ = ca_pem_path  # referenced by https_port in proxy_manager
    return global_lines, acl_lines, rules


# --- Direct Privileged Operations (executed ONLY inside fw-engine as root) ---


def write_ldap_secret_direct(password: str, secret_dir: Path = DEFAULT_ZTNA_SECRET_DIR) -> dict[str, Any]:
    """Store LDAP bind password root:proxy 0640 inside 0750 dir (unreadable by fw-ui)."""
    sp = _secret_path(secret_dir)
    if not password:
        if sp.exists():
            sp.unlink()
        return {"ok": True, "has_secret": False, "path": str(sp)}
    secret_dir.mkdir(parents=True, exist_ok=True)
    _chown_proxy(secret_dir, 0o750)
    tmp = sp.with_suffix(".tmp")
    tmp.write_text(password + "\n", encoding="utf-8")
    _chown_proxy(tmp, 0o640)
    tmp.replace(sp)
    _chown_proxy(sp, 0o640)
    return {"ok": True, "has_secret": True, "path": str(sp)}


def generate_internal_ca_direct(
    *,
    common_name: str = "FW Internal Inspection CA",
    organization: str = "FW Appliance",
    days: int = 3650,
    force: bool = False,
    ca_dir: Path = DEFAULT_CA_DIR,
) -> dict[str, Any]:
    """Generate a 4096-bit Root CA for selective SSL Bump + Windows GPO DER export."""
    cn = _clean_squid_arg(common_name) or "FW Internal Inspection CA"
    org = _clean_squid_arg(organization) or "FW Appliance"
    if not SAFE_CN_RE.match(cn):
        raise ValueError("Common Name (CN) da CA contém caracteres inválidos.")
    if not SAFE_CN_RE.match(org):
        raise ValueError("Organização (O) da CA contém caracteres inválidos.")
    days = max(30, min(7300, int(days)))
    if not shutil.which("openssl"):
        raise ValueError("Utilitário 'openssl' não encontrado (instale o pacote 'openssl').")

    paths = _ca_paths(ca_dir)
    ca_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ca_dir, 0o755)

    if paths["crt"].exists() and paths["key"].exists() and not force:
        info = get_ca_info_direct(ca_dir=ca_dir)
        info["generated"] = False
        return info

    ext_cfg = ca_dir / ".ca_ext.cnf"
    ext_cfg.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "[dn]\n"
        f"O = {org}\n"
        f"CN = {cn}\n"
        "[v3_ca]\n"
        "basicConstraints = critical,CA:TRUE,pathlen:0\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n",
        encoding="utf-8",
    )
    try:
        res = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:4096",
                "-sha256",
                "-nodes",
                "-days",
                str(days),
                "-config",
                str(ext_cfg),
                "-extensions",
                "v3_ca",
                "-keyout",
                str(paths["key"]),
                "-out",
                str(paths["crt"]),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise ValueError(f"Falha ao gerar CA interna: {(res.stderr or res.stdout).strip()[:300]}")

        # Export DER (.cer) for Windows GPO import
        subprocess.run(
            ["openssl", "x509", "-in", str(paths["crt"]), "-outform", "DER", "-out", str(paths["der"])],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        # Build combined PEM (cert + key) readable only by root:proxy 0640
        combined = paths["crt"].read_text(encoding="utf-8") + "\n" + paths["key"].read_text(encoding="utf-8")
        paths["pem"].write_text(combined, encoding="utf-8")

        os.chmod(paths["crt"], 0o644)
        if paths["der"].exists():
            os.chmod(paths["der"], 0o644)
        _chown_proxy(paths["key"], 0o640)
        _chown_proxy(paths["pem"], 0o640)
    finally:
        try:
            ext_cfg.unlink()
        except OSError:
            pass

    info = get_ca_info_direct(ca_dir=ca_dir)
    info["generated"] = True
    return info


def get_ca_info_direct(
    *,
    ca_dir: Path = DEFAULT_CA_DIR,
    secret_dir: Path = DEFAULT_ZTNA_SECRET_DIR,
    ssl_db_dir: Path = DEFAULT_SSL_DB_DIR,
) -> dict[str, Any]:
    """Return safe public metadata about the internal CA and installed ZTNA/SSL helpers."""
    paths = _ca_paths(ca_dir)
    exists = paths["crt"].exists() and paths["pem"].exists()
    subject = ""
    issuer = ""
    serial = ""
    not_before = ""
    not_after = ""
    sha256_fp = ""
    if paths["crt"].exists() and shutil.which("openssl"):
        res = subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                str(paths["crt"]),
                "-noout",
                "-subject",
                "-issuer",
                "-serial",
                "-dates",
                "-fingerprint",
                "-sha256",
            ],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if res.returncode == 0:
            for ln in res.stdout.splitlines():
                if ln.startswith("subject="):
                    subject = ln.split("=", 1)[1].strip()
                elif ln.startswith("issuer="):
                    issuer = ln.split("=", 1)[1].strip()
                elif ln.startswith("serial="):
                    serial = ln.split("=", 1)[1].strip()
                elif ln.startswith("notBefore="):
                    not_before = ln.split("=", 1)[1].strip()
                elif ln.startswith("notAfter="):
                    not_after = ln.split("=", 1)[1].strip()
                elif "Fingerprint=" in ln:
                    sha256_fp = ln.split("=", 1)[1].strip()

    basic_bin = find_basic_ldap_auth()
    grp_bin = find_ext_ldap_group_acl()
    certgen_bin = find_ssl_certgen()
    return {
        "exists": exists,
        "der_exists": paths["der"].exists(),
        "subject": subject,
        "issuer": issuer,
        "serial": serial,
        "not_before": not_before,
        "not_after": not_after,
        "sha256_fingerprint": sha256_fp,
        "crt_path": str(paths["crt"]),
        "der_path": str(paths["der"]),
        "has_ldap_secret": _secret_path(secret_dir).exists(),
        "ldap_utils_installed": bool(shutil.which("ldapsearch")),
        "basic_ldap_auth_available": Path(basic_bin).exists(),
        "ext_ldap_group_acl_available": Path(grp_bin).exists(),
        "certgen_available": Path(certgen_bin).exists(),
        "ssl_db_initialized": (ssl_db_dir / "size").exists() or (ssl_db_dir / "index.txt").exists(),
    }


def init_ssl_db_direct(size_mb: int = 16, ssl_db_dir: Path = DEFAULT_SSL_DB_DIR) -> dict[str, Any]:
    """Initialize Squid dynamic TLS certificate cache directory (/var/spool/squid/ssl_db)."""
    certgen = find_ssl_certgen()
    if not Path(certgen).exists():
        return {"ok": False, "error": "Utilitário security_file_certgen ausente (instale squid-openssl)."}
    size_mb = max(4, min(128, int(size_mb)))
    if (ssl_db_dir / "size").exists() or (ssl_db_dir / "index.txt").exists():
        return {"ok": True, "existing": True, "path": str(ssl_db_dir)}
    ssl_db_dir.parent.mkdir(parents=True, exist_ok=True)
    if ssl_db_dir.exists():
        shutil.rmtree(ssl_db_dir, ignore_errors=True)
    res = subprocess.run(
        [certgen, "-c", "-s", str(ssl_db_dir), "-M", f"{size_mb}MB"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if res.returncode != 0:
        return {"ok": False, "error": (res.stderr or res.stdout).strip()[:300]}
    try:
        uid = __import__("pwd").getpwnam("proxy").pw_uid
        gid = grp.getgrnam("proxy").gr_gid
        for root, dirs, files in os.walk(ssl_db_dir):
            os.chown(root, uid, gid)
            for d in dirs:
                os.chown(os.path.join(root, d), uid, gid)
            for f in files:
                os.chown(os.path.join(root, f), uid, gid)
    except (KeyError, OSError):
        pass
    return {"ok": True, "existing": False, "path": str(ssl_db_dir)}


def test_ldap_connection_direct(
    *,
    server_uri: str,
    base_dn: str,
    bind_dn: str = "",
    user_filter: str = "(&(objectClass=person)(sAMAccountName=%s))",
    starttls: bool = False,
    verify_tls: bool = True,
    test_username: str = "",
    secret_dir: Path = DEFAULT_ZTNA_SECRET_DIR,
) -> dict[str, Any]:
    """Run a non-destructive ldapsearch connectivity and bind test (secret passed via -y)."""
    ldapsearch = shutil.which("ldapsearch")
    if not ldapsearch:
        return {
            "ok": False,
            "bind_ok": False,
            "entries_found": 0,
            "sample_dn": "",
            "message": "Pacote 'ldap-utils' não instalado. Instale via Pacotes & Módulos ou 'apt-get install -y ldap-utils'.",
            "output_tail": "",
        }
    scheme, host, port = parse_ldap_server_host_port(server_uri)
    uri = f"{scheme}://{host}:{port}"
    cleaned_base = _clean_squid_arg(base_dn)
    if not cleaned_base or cleaned_base.startswith("-"):
        return {"ok": False, "bind_ok": False, "entries_found": 0, "sample_dn": "", "message": "Base DN inválido.", "output_tail": ""}

    cmd = [ldapsearch, "-x", "-LLL", "-o", "nettimeout=5", "-l", "6", "-H", uri]
    if starttls and scheme == "ldap":
        cmd.append("-ZZ")

    sp = _secret_path(secret_dir)
    cleaned_bind = _clean_squid_arg(bind_dn)
    if cleaned_bind and not cleaned_bind.startswith("-"):
        cmd.extend(["-D", cleaned_bind])
        if sp.exists():
            cmd.extend(["-y", str(sp)])
        else:
            return {
                "ok": False,
                "bind_ok": False,
                "entries_found": 0,
                "sample_dn": "",
                "message": "Senha de bind não cadastrada. Salve a senha LDAP antes de testar.",
                "output_tail": "",
            }

    flt = "(objectClass=*)"
    scope = "base"
    if test_username:
        u = _clean_squid_arg(test_username)
        if not USER_RE.match(u):
            return {"ok": False, "bind_ok": False, "entries_found": 0, "sample_dn": "", "message": "Usuário de teste inválido.", "output_tail": ""}
        uf = _clean_squid_arg(user_filter)
        if "%s" in uf:
            flt = uf.replace("%s", u)
        else:
            flt = f"(sAMAccountName={u})"
        scope = "sub"

    cmd.extend(["-b", cleaned_base, "-s", scope, "-z", "5", flt, "dn"])
    env = dict(os.environ)
    if not verify_tls:
        env["LDAPTLS_REQCERT"] = "never"

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env, check=False)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "bind_ok": False,
            "entries_found": 0,
            "sample_dn": "",
            "message": f"Timeout ao conectar em {uri}.",
            "output_tail": "",
        }

    dns = [ln.split(":", 1)[1].strip() for ln in res.stdout.splitlines() if ln.lower().startswith("dn:")]
    tail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()[-600:]
    ok = res.returncode == 0
    return {
        "ok": ok,
        "bind_ok": ok,
        "entries_found": len(dns),
        "sample_dn": dns[0] if dns else "",
        "message": (
            f"Conexão LDAP/AD OK ({len(dns)} objeto(s) encontrado(s))."
            if ok
            else f"Falha na consulta LDAP/AD (exit {res.returncode})."
        ),
        "output_tail": tail,
    }


class ZtnaManager:
    """Manages ZTNA (LDAP/AD + device posture bindings) and Selective SSL Bump (CA/GPO)."""

    def __init__(
        self,
        settings: Settings,
        firewall: NftablesManager,
        proxy_manager: Optional[Any] = None,
        ca_dir: Path = DEFAULT_CA_DIR,
        secret_dir: Path = DEFAULT_ZTNA_SECRET_DIR,
        ssl_db_dir: Path = DEFAULT_SSL_DB_DIR,
    ):
        self.settings = settings
        self.firewall = firewall
        self.proxy = proxy_manager
        self.ca_dir = ca_dir
        self.secret_dir = secret_dir
        self.ssl_db_dir = ssl_db_dir
        self.config_file = settings.data_dir / ZTNA_CONFIG_FILENAME
        self._lock = threading.RLock()

    @property
    def _engine(self) -> Optional[Any]:
        return getattr(self.firewall, "engine_client", None)

    def _default_config(self) -> dict[str, Any]:
        return {
            "ldap": {
                "enabled": False,
                "server_uri": "",
                "base_dn": "",
                "bind_dn": "",
                "user_attr": "sAMAccountName",
                "user_filter": "(&(objectClass=person)(sAMAccountName=%s))",
                "group_attr": "memberOf",
                "starttls": False,
                "verify_tls": True,
                "require_group_membership": False,
                "group_mappings": [],
                "device_bindings": [],
            },
            "ssl_bump": {
                "enabled": False,
                "ca_cn": "FW Internal Inspection CA",
                "ca_org": "FW Appliance",
                "ca_days": 3650,
                "bump_categories": [],
                "bump_domains": [],
                "splice_bypass_domains": list(DEFAULT_SPLICE_BYPASS_DOMAINS),
                "sslproxy_cert_error_deny": True,
                "ssl_db_mb": 16,
            },
        }

    def load_config(self) -> dict[str, Any]:
        with self._lock:
            defaults = self._default_config()
            if self.config_file.exists():
                try:
                    raw = json.loads(self.config_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        for section in ("ldap", "ssl_bump"):
                            merged = dict(defaults[section])
                            if isinstance(raw.get(section), dict):
                                merged.update(raw[section])
                            defaults[section] = merged
                except (OSError, json.JSONDecodeError):
                    pass
            return defaults

    def save_config(self, cfg: dict[str, Any]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    def get_ca_and_system_info(self) -> dict[str, Any]:
        if self._engine is not None:
            try:
                return dict(self._engine.call("ssl_ca_info", {}, timeout=6.0))
            except Exception:
                pass
        return get_ca_info_direct(
            ca_dir=self.ca_dir,
            secret_dir=self.secret_dir,
            ssl_db_dir=self.ssl_db_dir,
        )

    def get_status(self, panel_base_url: str = "http://<IP_DO_FIREWALL>:8080") -> dict[str, Any]:
        cfg = self.load_config()
        sys_info = self.get_ca_and_system_info()
        return {
            "ldap": {
                **cfg["ldap"],
                "has_bind_password": bool(sys_info.get("has_ldap_secret", False)),
            },
            "ssl_bump": {
                **cfg["ssl_bump"],
                "ca_ready": bool(sys_info.get("exists", False)),
            },
            "ca": {
                "exists": bool(sys_info.get("exists", False)),
                "der_exists": bool(sys_info.get("der_exists", False)),
                "subject": sys_info.get("subject", ""),
                "issuer": sys_info.get("issuer", ""),
                "serial": sys_info.get("serial", ""),
                "not_before": sys_info.get("not_before", ""),
                "not_after": sys_info.get("not_after", ""),
                "sha256_fingerprint": sys_info.get("sha256_fingerprint", ""),
            },
            "system": {
                "ldap_utils_installed": bool(sys_info.get("ldap_utils_installed", False)),
                "basic_ldap_auth_available": bool(sys_info.get("basic_ldap_auth_available", False)),
                "ext_ldap_group_acl_available": bool(sys_info.get("ext_ldap_group_acl_available", False)),
                "certgen_available": bool(sys_info.get("certgen_available", False)),
                "ssl_db_initialized": bool(sys_info.get("ssl_db_initialized", False)),
            },
            "gpo": build_gpo_instructions(panel_base_url),
        }

    def update_ldap(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            ldap = cfg["ldap"]
            bind_password = payload.pop("bind_password", None)
            clear_bind_password = bool(payload.pop("clear_bind_password", False))

            if payload.get("server_uri"):
                parse_ldap_server_host_port(str(payload["server_uri"]))
            elif payload.get("enabled"):
                raise ZtnaError("Informe a URI do servidor LDAP/AD antes de ativar.")
            if payload.get("enabled") and not str(payload.get("base_dn") or "").strip():
                raise ZtnaError("Informe o Base DN (ex.: DC=corp,DC=local) antes de ativar.")

            if clear_bind_password:
                self._store_ldap_secret("")
            elif bind_password:
                self._store_ldap_secret(str(bind_password))

            # Clean mappings & device bindings
            mappings = []
            for m in payload.get("group_mappings") or []:
                dn = _clean_squid_arg(str(m.get("ldap_group_dn") or ""))
                fwg = _clean_squid_arg(str(m.get("fw_group") or "")).lower()
                if dn and fwg:
                    mappings.append({"ldap_group_dn": dn, "fw_group": fwg})

            bindings = []
            for b in payload.get("device_bindings") or []:
                u = str(b.get("username") or "").strip().lower()
                mac = str(b.get("mac") or "").strip().lower().replace("-", ":")
                if not u or not MAC_RE.match(mac):
                    continue
                bindings.append(
                    {
                        "username": u,
                        "mac": mac,
                        "hostname": _clean_squid_arg(str(b.get("hostname") or ""))[:64],
                        "group": _clean_squid_arg(str(b.get("group") or "padrao")).lower()[:32],
                        "enabled": bool(b.get("enabled", True)),
                        "note": _clean_squid_arg(str(b.get("note") or ""))[:80],
                    }
                )

            ldap.update(
                {
                    "enabled": bool(payload.get("enabled", False)),
                    "server_uri": str(payload.get("server_uri") or "").strip(),
                    "base_dn": _clean_squid_arg(str(payload.get("base_dn") or "")),
                    "bind_dn": _clean_squid_arg(str(payload.get("bind_dn") or "")),
                    "user_attr": _clean_squid_arg(str(payload.get("user_attr") or "sAMAccountName")),
                    "user_filter": _clean_squid_arg(
                        str(payload.get("user_filter") or "(&(objectClass=person)(sAMAccountName=%s))")
                    ),
                    "group_attr": _clean_squid_arg(str(payload.get("group_attr") or "memberOf")),
                    "starttls": bool(payload.get("starttls", False)),
                    "verify_tls": bool(payload.get("verify_tls", True)),
                    "require_group_membership": bool(payload.get("require_group_membership", False)),
                    "group_mappings": mappings,
                    "device_bindings": bindings,
                }
            )
            cfg["ldap"] = ldap
            self.save_config(cfg)

            self.firewall.log_audit(
                actor,
                "ztna_ldap_update",
                f"enabled={ldap['enabled']} uri={ldap['server_uri'] or '-'} mappings={len(mappings)} bindings={len(bindings)}",
            )
        reloaded = self._reload_proxy_if_active()
        return {"saved": True, "proxy_reloaded": reloaded, "status": self.get_status()}

    def _store_ldap_secret(self, password: str) -> dict[str, Any]:
        if self._engine is not None:
            return dict(self._engine.call("write_ztna_ldap_secret", {"password": password}, timeout=8.0))
        return write_ldap_secret_direct(password, secret_dir=self.secret_dir)

    def test_ldap(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        cfg = self.load_config()["ldap"]
        server_uri = str(payload.get("server_uri") or cfg.get("server_uri") or "").strip()
        base_dn = str(payload.get("base_dn") or cfg.get("base_dn") or "").strip()
        bind_dn = str(payload.get("bind_dn") if payload.get("bind_dn") is not None else cfg.get("bind_dn") or "").strip()
        user_filter = str(payload.get("user_filter") or cfg.get("user_filter") or "(&(objectClass=person)(sAMAccountName=%s))")
        starttls = bool(payload.get("starttls") if payload.get("starttls") is not None else cfg.get("starttls", False))
        verify_tls = bool(payload.get("verify_tls") if payload.get("verify_tls") is not None else cfg.get("verify_tls", True))
        test_username = str(payload.get("test_username") or "").strip()

        parse_ldap_server_host_port(server_uri)
        if not base_dn:
            raise ZtnaError("Base DN obrigatório para teste LDAP.")

        if self._engine is not None:
            res = dict(
                self._engine.call(
                    "ztna_ldap_test",
                    {
                        "server_uri": server_uri,
                        "base_dn": base_dn,
                        "bind_dn": bind_dn,
                        "user_filter": user_filter,
                        "starttls": starttls,
                        "verify_tls": verify_tls,
                        "test_username": test_username,
                    },
                    timeout=14.0,
                )
            )
        else:
            res = test_ldap_connection_direct(
                server_uri=server_uri,
                base_dn=base_dn,
                bind_dn=bind_dn,
                user_filter=user_filter,
                starttls=starttls,
                verify_tls=verify_tls,
                test_username=test_username,
                secret_dir=self.secret_dir,
            )
        self.firewall.log_audit(actor, "ztna_ldap_test", f"uri={server_uri} ok={res.get('ok')}")
        return res

    def update_ssl_bump(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            sb = cfg["ssl_bump"]
            enabled = bool(payload.get("enabled", False))
            if enabled:
                sys_info = self.get_ca_and_system_info()
                if not sys_info.get("exists"):
                    raise ZtnaError("Gere a CA interna antes de ativar o SSL Bump seletivo.")
                if not sys_info.get("ssl_db_initialized"):
                    self.init_ssl_db(int(payload.get("ssl_db_mb", sb.get("ssl_db_mb", 16))))

            sb.update(
                {
                    "enabled": enabled,
                    "ca_cn": _clean_squid_arg(str(payload.get("ca_cn") or sb["ca_cn"])),
                    "ca_org": _clean_squid_arg(str(payload.get("ca_org") or sb["ca_org"])),
                    "ca_days": max(30, min(7300, int(payload.get("ca_days", sb["ca_days"])))),
                    "bump_categories": list(dict.fromkeys(payload.get("bump_categories") or [])),
                    "bump_domains": list(dict.fromkeys(payload.get("bump_domains") or [])),
                    "splice_bypass_domains": list(
                        dict.fromkeys(payload.get("splice_bypass_domains") or [])
                    ),
                    "sslproxy_cert_error_deny": bool(payload.get("sslproxy_cert_error_deny", True)),
                    "ssl_db_mb": max(4, min(128, int(payload.get("ssl_db_mb", sb["ssl_db_mb"])))),
                }
            )
            cfg["ssl_bump"] = sb
            self.save_config(cfg)
            self.firewall.log_audit(
                actor,
                "ssl_bump_update",
                f"enabled={sb['enabled']} bump_cats={len(sb['bump_categories'])} bypass={len(sb['splice_bypass_domains'])}",
            )
        reloaded = self._reload_proxy_if_active()
        return {"saved": True, "proxy_reloaded": reloaded, "status": self.get_status()}

    def generate_ca(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        cfg = self.load_config()
        sb = cfg["ssl_bump"]
        cn = str(payload.get("common_name") or sb.get("ca_cn") or "FW Internal Inspection CA")
        org = str(payload.get("organization") or sb.get("ca_org") or "FW Appliance")
        days = int(payload.get("days") or sb.get("ca_days") or 3650)
        force = bool(payload.get("force", False))

        if self._engine is not None:
            info = dict(
                self._engine.call(
                    "ssl_ca_generate",
                    {"common_name": cn, "organization": org, "days": days, "force": force},
                    timeout=35.0,
                )
            )
        else:
            info = generate_internal_ca_direct(
                common_name=cn,
                organization=org,
                days=days,
                force=force,
                ca_dir=self.ca_dir,
            )
        self.init_ssl_db(int(sb.get("ssl_db_mb", 16)))
        self.firewall.log_audit(actor, "ssl_ca_generate", f"cn={cn} force={force} fp={info.get('sha256_fingerprint', '')[:24]}")
        return {"ca": info, "status": self.get_status()}

    def init_ssl_db(self, size_mb: int = 16) -> dict[str, Any]:
        if self._engine is not None:
            return dict(self._engine.call("init_ssl_db", {"size_mb": int(size_mb)}, timeout=20.0))
        return init_ssl_db_direct(size_mb=int(size_mb), ssl_db_dir=self.ssl_db_dir)

    def read_public_ca_bytes(self, fmt: str = "pem") -> tuple[bytes, str, str]:
        """Return (bytes, media_type, filename) for public CA download (GPO). Never touches private key."""
        paths = _ca_paths(self.ca_dir)
        if fmt == "der":
            if not paths["der"].exists():
                raise ZtnaError("Certificado CA DER (.cer) ainda não foi gerado.")
            return paths["der"].read_bytes(), "application/pkix-cert", "fw-internal-ca.cer"
        if not paths["crt"].exists():
            raise ZtnaError("Certificado CA PEM (.crt) ainda não foi gerado.")
        return paths["crt"].read_bytes(), "application/x-pem-file", "fw-internal-ca.crt"

    def check_device_posture(self, username: str, client_mac: str) -> str:
        """Return 'verified', 'mismatch', or 'unrestricted' based on ZTNA device bindings."""
        u = (username or "").strip().lower()
        mac = (client_mac or "").strip().lower().replace("-", ":")
        if not u:
            return "unrestricted"
        bindings = [
            b for b in (self.load_config()["ldap"].get("device_bindings") or [])
            if b.get("enabled", True) and str(b.get("username") or "").lower() == u
        ]
        if not bindings:
            return "unrestricted"
        return "verified" if any(str(b.get("mac") or "").lower() == mac for b in bindings) else "mismatch"

    def _reload_proxy_if_active(self) -> bool:
        if self.proxy is None:
            return False
        try:
            pcfg = self.proxy.load_config()
            if not pcfg.get("enabled"):
                return False
            self.proxy.sync_transparent_identities()
            return True
        except Exception:
            return False
