"""Strict typed JSON-RPC protocol and immutable allowlists for fw-engine <-> fw-web."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_RPC_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap per NDJSON frame
DEFAULT_ENGINE_SOCKET = "/run/fw/engine.sock"

# Immutable allowlist of the exact 35 packages catalogued in packages_manager.py.
# Independently enforced inside fw-engine so a compromised fw-web can never pass
# arbitrary package names or apt-get flags.
ALLOWED_PACKAGES: frozenset[str] = frozenset({
    "nftables",
    "conntrack",
    "iproute2",
    "vlan",
    "iputils-ping",
    "traceroute",
    "tcpdump",
    "net-tools",
    "bind9-dnsutils",
    "curl",
    "openssl",
    "procps",
    "ca-certificates",
    "dnsmasq",
    "squid-openssl",
    "apache2-utils",
    "ldap-utils",
    "wireguard-tools",
    "qrencode",
    "suricata",
    "suricata-update",
    "ethtool",
    "crowdsec",
    "crowdsec-firewall-bouncer-nftables",
    "zeek-lts",
    "wazuh-agent",
    "python3",
    "python3-venv",
    "python3-pip",
    "git",
    "clang",
    "llvm",
    "bpftool",
    "libbpf-dev",
    "libndpi-bin",
})

ESSENTIAL_PACKAGES: frozenset[str] = frozenset({
    "nftables",
    "conntrack",
    "iproute2",
    "iputils-ping",
    "curl",
    "openssl",
    "procps",
    "ca-certificates",
    "python3",
    "python3-venv",
})

ALLOWED_SYSTEMD_BASE_UNITS: frozenset[str] = frozenset({
    "dnsmasq",
    "squid",
    "suricata",
    "crowdsec",
    "crowdsec-firewall-bouncer",
    "zeek",
    "wazuh-agent",
})
_WG_UNIT_RE = re.compile(r"^wg-quick@wg[0-9]{1,2}$")

ALLOWED_DNSMASQ_DROPINS: frozenset[str] = frozenset({
    "99-fw-dhcp.conf",
    "98-fw-dns-filter.conf",
    "98-fw-dnsbl.conf",
})

ALLOWED_SURICATA_FILES: frozenset[str] = frozenset({
    "fw-custom.rules",
    "suricata-fw.yaml",
})

ALLOWED_NFT_TABLES: frozenset[str] = frozenset({"filter", "nat", "mangle"})

ALLOWED_NFT_SETS: frozenset[str] = frozenset({
    "ips_whitelist",
    "ips_banlist",
    "ips_feeds",
    "ips_geoip",
    "crowdsec_ban_v4",
    "crowdsec_ban_v6",
    "quarantine_v4",
    "ndpi_blocked_v4",
    "ztna_authorized_v4",
    "net_objects_v4",
    "fw_syn_in",
    "fw_icmp_in",
    "fw_syn_fwd",
    "fw_icmp_fwd",
})

_IFACE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,15}$")
_CHAIN_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_DURATION_RE = re.compile(r"^\d{1,6}[smhd]$")
_WG_IFACE_RE = re.compile(r"^wg[0-9]{1,2}$")
_HOST_OR_IP_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
_ACTOR_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def is_allowed_systemd_unit(unit: str) -> bool:
    u = (unit or "").strip()
    return u in ALLOWED_SYSTEMD_BASE_UNITS or bool(_WG_UNIT_RE.match(u))


def _validate_target_host(value: str) -> str:
    s = (value or "").strip()
    if not s or not _HOST_OR_IP_RE.match(s) or s.startswith("-"):
        raise ValueError(f"Destino inválido: {value!r}")
    return s


def _validate_ip_or_cidr(value: str) -> str:
    net = ipaddress.ip_network((value or "").strip(), strict=False)
    max_p = 32 if net.version == 4 else 128
    return str(net.network_address) if net.prefixlen == max_p else str(net)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Envelope ---

class RpcRequest(StrictModel):
    id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    actor: str = Field(default="system", max_length=64)

    @field_validator("actor")
    @classmethod
    def _clean_actor(cls, v: str) -> str:
        s = (v or "system").strip()
        if not _ACTOR_RE.match(s):
            return "system"
        return s


class RpcErrorPayload(StrictModel):
    code: str
    message: str


class RpcResponse(StrictModel):
    id: str
    ok: bool
    result: Any = None
    error: Optional[RpcErrorPayload] = None


# --- Meta & System ---

class EmptyParams(StrictModel):
    pass


class SetIpForwardParams(StrictModel):
    enabled: bool


# --- nftables ---

class ApplyNftRulesetParams(StrictModel):
    script: str = Field(min_length=1, max_length=2_000_000)
    dry_run: bool = False
    timeout: int = Field(default=20, ge=2, le=60)


class NftTableParams(StrictModel):
    table: Literal["filter", "nat", "mangle"]


class NftChainParams(StrictModel):
    table: Literal["filter", "nat", "mangle"]
    chain: str

    @field_validator("chain")
    @classmethod
    def _chk_chain(cls, v: str) -> str:
        if not _CHAIN_RE.match(v):
            raise ValueError(f"Chain inválida: {v!r}")
        return v


class ResetNftCountersParams(StrictModel):
    table: Literal["filter", "nat", "mangle"]
    chain: Optional[str] = None

    @field_validator("chain")
    @classmethod
    def _chk_chain(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _CHAIN_RE.match(v):
            raise ValueError(f"Chain inválida: {v!r}")
        return v


class UpdateNftSetParams(StrictModel):
    table: Literal["filter", "nat", "mangle"] = "filter"
    set_name: str
    op: Literal["add", "delete", "sync"]
    element: Optional[str] = None
    elements: Optional[list[str]] = Field(default=None, max_length=100_000)
    timeout: Optional[str] = None

    @field_validator("set_name")
    @classmethod
    def _chk_set(cls, v: str) -> str:
        if v not in ALLOWED_NFT_SETS:
            raise ValueError(f"Set nftables não permitido: {v!r}")
        return v

    @field_validator("timeout")
    @classmethod
    def _chk_timeout(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _DURATION_RE.match(v.strip()):
            raise ValueError(f"Timeout inválido: {v!r}")
        return v.strip() if v else None

    @field_validator("element")
    @classmethod
    def _chk_elem(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_ip_or_cidr(v)


# --- Network / Routes / Zones / VLAN / QoS ---

class LimitParams(StrictModel):
    limit: int = Field(default=150, ge=1, le=2000)


class ManageRouteParams(StrictModel):
    op: Literal["replace", "delete"]
    destination: str
    gateway: Optional[str] = None
    device: Optional[str] = None
    metric: Optional[int] = Field(default=None, ge=0, le=65535)
    table: Optional[int] = Field(default=None, ge=1, le=252)

    @field_validator("destination")
    @classmethod
    def _chk_dst(cls, v: str) -> str:
        if v == "default":
            return v
        return _validate_ip_or_cidr(v)

    @field_validator("gateway")
    @classmethod
    def _chk_gw(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        return str(ipaddress.ip_address(v.strip()))

    @field_validator("device")
    @classmethod
    def _chk_dev(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v


class ApplyEcmpRouteParams(StrictModel):
    nexthops: list[dict[str, Any]] = Field(min_length=1, max_length=4)


class WriteZonesConfigParams(StrictModel):
    rendered_text: str = Field(max_length=65536)


class ApplyVlansConfigParams(StrictModel):
    rendered_text: str = Field(max_length=65536)
    load_8021q: bool = True
    ensure_ifaces: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    remove_ifaces: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("remove_ifaces")
    @classmethod
    def _chk_rm(cls, v: list[str]) -> list[str]:
        for name in v:
            if not _IFACE_RE.match(name):
                raise ValueError(f"Interface VLAN inválida: {name!r}")
        return v


class ApplyQosTcParams(StrictModel):
    commands: list[list[str]] = Field(default_factory=list, max_length=400)


# --- WireGuard ---

class ApplyWireguardParams(StrictModel):
    interface: str = "wg0"
    config_text: str = Field(max_length=262144)
    enabled: bool = True

    @field_validator("interface")
    @classmethod
    def _chk_wg(cls, v: str) -> str:
        if not _WG_IFACE_RE.match(v):
            raise ValueError(f"Interface WireGuard inválida: {v!r}")
        return v


class WgInterfaceParams(StrictModel):
    interface: str = "wg0"

    @field_validator("interface")
    @classmethod
    def _chk_wg(cls, v: str) -> str:
        if not _WG_IFACE_RE.match(v):
            raise ValueError(f"Interface WireGuard inválida: {v!r}")
        return v


# --- Systemd Services ---

class ServiceUnitParams(StrictModel):
    unit: str

    @field_validator("unit")
    @classmethod
    def _chk_unit(cls, v: str) -> str:
        if not is_allowed_systemd_unit(v):
            raise ValueError(f"Serviço fora da allowlist: {v!r}")
        return v.strip()


class ServiceEnableParams(ServiceUnitParams):
    enabled: bool


# --- DNS / Proxy / Suricata / CrowdSec / Zeek ---

class WriteDnsmasqDropinParams(StrictModel):
    filename: str
    content: str = Field(max_length=8_000_000)
    ensure_conf_dir: bool = False
    delete_if_empty: bool = False
    validate_syntax: bool = True
    restart_service: bool = False

    @field_validator("filename")
    @classmethod
    def _chk_fn(cls, v: str) -> str:
        if v not in ALLOWED_DNSMASQ_DROPINS:
            raise ValueError(f"Drop-in dnsmasq não permitido: {v!r}")
        return v


class DnsmasqTestParams(StrictModel):
    dropin_filename: Optional[str] = None

    @field_validator("dropin_filename")
    @classmethod
    def _chk_fn(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in ALLOWED_DNSMASQ_DROPINS:
            raise ValueError(f"Drop-in dnsmasq não permitido: {v!r}")
        return v


class WriteSquidConfigParams(StrictModel):
    content: str = Field(max_length=512_000)
    validate_syntax: bool = True
    ensure_ssl_db: bool = False
    ssl_cert_path: Optional[str] = None


class SquidActionParams(StrictModel):
    op: Literal["version", "parse", "reconfigure", "restart", "start", "stop", "enable", "disable"]


class HtpasswdHashParams(StrictModel):
    username: str
    password: str = Field(min_length=1, max_length=256)

    @field_validator("username")
    @classmethod
    def _chk_user(cls, v: str) -> str:
        if not _USER_RE.match(v):
            raise ValueError("Usuário proxy inválido.")
        return v


class EnsureSniCertParams(StrictModel):
    force: bool = False


class WriteSuricataRulesParams(StrictModel):
    filename: str = "fw-custom.rules"
    content: str = Field(max_length=2_000_000)

    @field_validator("filename")
    @classmethod
    def _chk_fn(cls, v: str) -> str:
        if v not in ALLOWED_SURICATA_FILES:
            raise ValueError(f"Arquivo Suricata não permitido: {v!r}")
        return v


class SuricataActionParams(StrictModel):
    op: Literal["version", "test_config", "reload_rules", "restart", "start", "stop", "enable", "disable", "update_rules"]
    interface: Optional[str] = None

    @field_validator("interface")
    @classmethod
    def _chk_if(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v


class EthtoolInspectParams(StrictModel):
    interface: str
    op: Literal["show_offloads", "disable_gro_lro"] = "show_offloads"

    @field_validator("interface")
    @classmethod
    def _chk_if(cls, v: str) -> str:
        if not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v


class WriteCrowdsecAcquisParams(StrictModel):
    content: str = Field(max_length=131_072)
    restart_service: bool = False


class CscliActionParams(StrictModel):
    op: Literal["version", "decisions_list", "collections_list", "ban", "unban", "hub_update"]
    ip: Optional[str] = None
    duration: Optional[str] = None
    reason: Optional[str] = Field(default=None, max_length=160)

    @field_validator("ip")
    @classmethod
    def _chk_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_ip_or_cidr(v)

    @field_validator("duration")
    @classmethod
    def _chk_dur(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _DURATION_RE.match(v.strip()):
            raise ValueError(f"Duração inválida: {v!r}")
        return v.strip() if v else None


class WriteZeekConfigParams(StrictModel):
    content: str = Field(max_length=131_072)
    node_cfg: Optional[str] = Field(default=None, max_length=32_768)
    restart_service: bool = False


# --- Diagnostics & Packet Capture ---

class DiagPingParams(StrictModel):
    target: str
    count: int = Field(default=4, ge=1, le=10)
    interface: Optional[str] = None

    @field_validator("target")
    @classmethod
    def _chk_tgt(cls, v: str) -> str:
        return _validate_target_host(v)

    @field_validator("interface")
    @classmethod
    def _chk_if(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v


class DiagTracerouteParams(StrictModel):
    target: str
    max_hops: int = Field(default=15, ge=1, le=30)

    @field_validator("target")
    @classmethod
    def _chk_tgt(cls, v: str) -> str:
        return _validate_target_host(v)


class DiagDnsParams(StrictModel):
    target: str

    @field_validator("target")
    @classmethod
    def _chk_tgt(cls, v: str) -> str:
        return _validate_target_host(v)


class PacketCaptureParams(StrictModel):
    interface: str
    protocol: Literal["all", "tcp", "udp", "icmp", "arp", "dns", "http", "https"] = "all"
    host: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    count: int = Field(default=40, ge=1, le=200)
    timeout_seconds: int = Field(default=8, ge=3, le=15)

    @field_validator("interface")
    @classmethod
    def _chk_if(cls, v: str) -> str:
        if not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v

    @field_validator("host")
    @classmethod
    def _chk_host(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        return str(ipaddress.ip_address(v.strip()))


# --- Packages (immutable 29-package allowlist enforced in fw-engine) ---

class PackagesStatusParams(StrictModel):
    refresh: bool = False


class PackageNameParams(StrictModel):
    package: str

    @field_validator("package")
    @classmethod
    def _chk_pkg(cls, v: str) -> str:
        name = (v or "").strip()
        if name not in ALLOWED_PACKAGES:
            raise ValueError(f"Pacote não permitido pela allowlist imutável do fw-engine: {name!r}")
        return name


# --- eBPF / XDP Fast-Path & Anti-DDoS (Phase 3) ---

class XdpApplyParams(StrictModel):
    enabled: bool = True
    mode: Literal["auto", "drv", "generic"] = "auto"
    dry_run: bool = False
    interfaces: list[str] = Field(default_factory=list, max_length=16)
    syn_guard_enabled: bool = False
    syn_pps_limit: int = Field(default=5000, ge=100, le=10_000_000)
    drop_malformed: bool = True

    @field_validator("interfaces")
    @classmethod
    def _chk_ifaces(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for ifc in v:
            s = (ifc or "").strip()
            if not _IFACE_RE.match(s):
                raise ValueError(f"Interface inválida: {ifc!r}")
            out.append(s)
        return out


class XdpDetachParams(StrictModel):
    interfaces: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("interfaces")
    @classmethod
    def _chk_ifaces(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for ifc in v:
            s = (ifc or "").strip()
            if not _IFACE_RE.match(s):
                raise ValueError(f"Interface inválida: {ifc!r}")
            out.append(s)
        return out


class XdpSyncMapsParams(StrictModel):
    whitelist_cidrs: list[str] = Field(default_factory=list, max_length=4096)
    blacklist_exact: list[str] = Field(default_factory=list, max_length=65536)
    blacklist_cidrs: list[str] = Field(default_factory=list, max_length=100000)
    source_tag: Literal["manual", "crowdsec", "suricata", "feed", "geoip", "ips", "soar"] = "ips"
    replace: bool = True

    @field_validator("whitelist_cidrs", "blacklist_exact", "blacklist_cidrs")
    @classmethod
    def _chk_v4_list(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            net = ipaddress.ip_network((raw or "").strip(), strict=False)
            if net.version != 4:
                continue
            out.append(str(net.network_address) if net.prefixlen == 32 else str(net))
        return out


class XdpUpdateEntryParams(StrictModel):
    op: Literal["add", "delete"]
    target: str
    list_type: Literal["whitelist", "blacklist"] = "blacklist"
    source_tag: Literal["manual", "crowdsec", "suricata", "feed", "geoip", "ips", "soar"] = "manual"

    @field_validator("target")
    @classmethod
    def _chk_target(cls, v: str) -> str:
        return _validate_ip_or_cidr(v)


# --- SOAR Local & nDPI Layer-7 DPI (Phase 4) ---

class SoarTargetIpParams(StrictModel):
    ip: str

    @field_validator("ip")
    @classmethod
    def _chk_ip(cls, v: str) -> str:
        return str(ipaddress.ip_address((v or "").strip()))


class SoarSimulateParams(StrictModel):
    playbook: Literal["dns_tunneling", "c2_beaconing", "exploit_ssh_xdp", "exfiltration_anomaly"] = "exploit_ssh_xdp"
    target_ip: str = "198.51.100.77"

    @field_validator("target_ip")
    @classmethod
    def _chk_tip(cls, v: str) -> str:
        return str(ipaddress.ip_address((v or "").strip()))


class NdpiScanParams(StrictModel):
    interface: str
    duration_sec: int = Field(default=5, ge=2, le=20)

    @field_validator("interface")
    @classmethod
    def _chk_if(cls, v: str) -> str:
        if not _IFACE_RE.match(v):
            raise ValueError(f"Interface inválida: {v!r}")
        return v


# --- ZTNA (LDAP/AD) & Selective SSL Bump (Pilar 6) ---

_LDAP_URI_RPC_RE = re.compile(r"^ldaps?://[a-zA-Z0-9._-]+(:\d{1,5})?$")
_CN_RPC_RE = re.compile(r"^[a-zA-Z0-9 .,_()/-]{2,64}$")


class WriteZtnaLdapSecretParams(StrictModel):
    password: str = Field(default="", max_length=256)


class ZtnaLdapTestParams(StrictModel):
    server_uri: str = Field(min_length=7, max_length=200)
    base_dn: str = Field(min_length=3, max_length=256)
    bind_dn: str = Field(default="", max_length=256)
    user_filter: str = Field(default="(&(objectClass=person)(sAMAccountName=%s))", max_length=200)
    starttls: bool = False
    verify_tls: bool = True
    test_username: str = Field(default="", max_length=64)

    @field_validator("server_uri")
    @classmethod
    def _chk_uri(cls, v: str) -> str:
        s = (v or "").strip()
        if not _LDAP_URI_RPC_RE.match(s):
            raise ValueError(f"URI LDAP inválida: {v!r}")
        return s

    @field_validator("base_dn", "bind_dn")
    @classmethod
    def _chk_dn(cls, v: str) -> str:
        s = (v or "").strip()
        if s and (s.startswith("-") or "\n" in s or "\r" in s or "\x00" in s):
            raise ValueError(f"DN LDAP inválido: {v!r}")
        return s

    @field_validator("test_username")
    @classmethod
    def _chk_tu(cls, v: str) -> str:
        s = (v or "").strip()
        if s and (not _ACTOR_RE.match(s) or s.startswith("-")):
            raise ValueError(f"Usuário LDAP inválido: {v!r}")
        return s


class SslCaGenerateParams(StrictModel):
    common_name: str = Field(default="FW Internal Inspection CA", min_length=2, max_length=64)
    organization: str = Field(default="FW Appliance", min_length=2, max_length=64)
    days: int = Field(default=3650, ge=30, le=7300)
    force: bool = False

    @field_validator("common_name", "organization")
    @classmethod
    def _chk_cn(cls, v: str) -> str:
        s = (v or "").strip()
        if not _CN_RPC_RE.match(s):
            raise ValueError(f"Campo X.509 inválido: {v!r}")
        return s


class InitSslDbParams(StrictModel):
    size_mb: int = Field(default=16, ge=4, le=128)


# --- Telemetry Ring-Buffer ---

class TelemetrySnapshotParams(StrictModel):
    window_seconds: int = Field(default=300, ge=10, le=1800)


class TelemetryHistoryParams(StrictModel):
    hours: int = Field(default=24, ge=1, le=168)


ACTION_SCHEMAS: dict[str, type[StrictModel]] = {
    "engine_ping": EmptyParams,
    "get_system_info": EmptyParams,
    "get_nft_version": EmptyParams,
    "set_ip_forward": SetIpForwardParams,
    "apply_nft_ruleset": ApplyNftRulesetParams,
    "list_nft_table_json": NftTableParams,
    "list_nft_table_text": NftTableParams,
    "list_nft_chain_json": NftChainParams,
    "update_nft_set": UpdateNftSetParams,
    "reset_nft_counters": ResetNftCountersParams,
    "list_interfaces": EmptyParams,
    "list_routes": EmptyParams,
    "manage_route": ManageRouteParams,
    "apply_ecmp_route": ApplyEcmpRouteParams,
    "list_conntrack": LimitParams,
    "list_arp_neigh": EmptyParams,
    "get_kernel_logs": LimitParams,
    "apply_zones_config": WriteZonesConfigParams,
    "apply_vlans_config": ApplyVlansConfigParams,
    "apply_qos_tc": ApplyQosTcParams,
    "wg_gen_keypair": EmptyParams,
    "apply_wireguard_config": ApplyWireguardParams,
    "wg_status": WgInterfaceParams,
    "service_status": ServiceUnitParams,
    "restart_service": ServiceUnitParams,
    "service_enable_disable": ServiceEnableParams,
    "write_dnsmasq_dropin": WriteDnsmasqDropinParams,
    "dnsmasq_test": DnsmasqTestParams,
    "write_squid_config": WriteSquidConfigParams,
    "squid_action": SquidActionParams,
    "htpasswd_hash": HtpasswdHashParams,
    "ensure_sni_cert": EnsureSniCertParams,
    "write_suricata_rules": WriteSuricataRulesParams,
    "suricata_action": SuricataActionParams,
    "ethtool_inspect": EthtoolInspectParams,
    "write_crowdsec_acquis": WriteCrowdsecAcquisParams,
    "cscli_action": CscliActionParams,
    "write_zeek_config": WriteZeekConfigParams,
    "run_diagnostic_ping": DiagPingParams,
    "run_diagnostic_traceroute": DiagTracerouteParams,
    "run_diagnostic_dns": DiagDnsParams,
    "run_packet_capture": PacketCaptureParams,
    "packages_status": PackagesStatusParams,
    "package_install": PackageNameParams,
    "package_remove": PackageNameParams,
    "package_job_status": EmptyParams,
    "xdp_status": EmptyParams,
    "xdp_build": EmptyParams,
    "xdp_apply": XdpApplyParams,
    "xdp_detach": XdpDetachParams,
    "xdp_sync_maps": XdpSyncMapsParams,
    "xdp_update_entry": XdpUpdateEntryParams,
    "xdp_read_stats": EmptyParams,
    "soar_status": EmptyParams,
    "soar_release_quarantine": SoarTargetIpParams,
    "soar_release_ban": SoarTargetIpParams,
    "soar_clear_incidents": EmptyParams,
    "soar_simulate": SoarSimulateParams,
    "ndpi_scan": NdpiScanParams,
    "write_ztna_ldap_secret": WriteZtnaLdapSecretParams,
    "ztna_ldap_test": ZtnaLdapTestParams,
    "ssl_ca_generate": SslCaGenerateParams,
    "ssl_ca_info": EmptyParams,
    "init_ssl_db": InitSslDbParams,
    "get_telemetry_snapshot": TelemetrySnapshotParams,
    "get_telemetry_history": TelemetryHistoryParams,
    "reset_traffic_history": EmptyParams,
    "get_watchdog_events": LimitParams,
}


def validate_rpc_request(raw: dict[str, Any]) -> tuple[RpcRequest, StrictModel]:
    """Validate envelope + strict typed action schema with extra='forbid'."""
    req = RpcRequest.model_validate(raw)
    schema = ACTION_SCHEMAS.get(req.action)
    if schema is None:
        raise ValueError(f"Ação RPC não permitida: {req.action!r}")
    params = schema.model_validate(req.params)
    return req, params
