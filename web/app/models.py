"""Pydantic schemas and strict validation for nftables (inet IPv4/IPv6) and network operations."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

VALID_TABLES = ("filter", "nat", "mangle")
BUILTIN_CHAINS: dict[str, tuple[str, ...]] = {
    "filter": ("INPUT", "FORWARD", "OUTPUT"),
    "nat": ("PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"),
    "mangle": ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"),
}
VALID_PROTOCOLS = ("all", "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "ah")
VALID_STATES = ("NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED")
VALID_REJECT_WITH = (
    "icmp-port-unreachable",
    "icmp-net-unreachable",
    "icmp-host-unreachable",
    "icmp-proto-unreachable",
    "icmp-admin-prohibited",
    "tcp-reset",
)

CHAIN_RE = re.compile(r"^[A-Za-z0-9_-]{1,28}$")
IFACE_RE = re.compile(r"^!?[A-Za-z0-9._+-]{1,15}$")
LIMIT_RE = re.compile(r"^\d{1,6}/(s|sec|second|m|min|minute|h|hour|d|day)$")
COMMENT_RE = re.compile(r"^[\w\s.,:/@()\-+#=]{1,128}$", re.UNICODE)
LOG_PREFIX_RE = re.compile(r"^[\w\s.\-:\[\]()/]{1,28}$")
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")


def validate_ip_or_cidr(value: Optional[str], allow_negation: bool = True) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    neg = False
    if cleaned.startswith("!"):
        if not allow_negation:
            raise ValueError("Negação '!' não é permitida neste campo.")
        neg = True
        cleaned = cleaned[1:].strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Endereço IP/CIDR inválido: '{value}'") from exc
    max_prefix = 32 if net.version == 4 else 128
    normalized = str(net.network_address) if net.prefixlen == max_prefix else str(net)
    return f"!{normalized}" if neg else normalized


def validate_port_spec(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip().replace(" ", "")
    if not cleaned:
        return None
    parts = cleaned.split(",")
    if len(parts) > 15:
        raise ValueError("Máximo de 15 portas/intervalos por regra.")
    for part in parts:
        if ":" in part:
            bounds = part.split(":")
            if len(bounds) != 2 or not all(b.isdigit() for b in bounds):
                raise ValueError(f"Intervalo de portas inválido: '{part}'")
            start, end = int(bounds[0]), int(bounds[1])
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start < end):
                raise ValueError(f"Intervalo de portas fora dos limites (1-65535): '{part}'")
        else:
            if not part.isdigit():
                raise ValueError(f"Porta inválida: '{part}'")
            port_num = int(part)
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Porta fora dos limites (1-65535): '{part}'")
    return ",".join(parts)


def validate_nat_endpoint(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    # Bracketed IPv6 with optional port: [2001:db8::1]:80
    if cleaned.startswith("[") and "]" in cleaned:
        ip_part, rest = cleaned[1:].split("]", 1)
        try:
            ipaddress.IPv6Address(ip_part)
        except ValueError as exc:
            raise ValueError(f"IPv6 inválido no endpoint NAT: '{ip_part}'") from exc
        if not rest:
            return f"[{ip_part}]"
        if rest.startswith(":"):
            port_part = rest[1:]
            if port_part.isdigit() and 1 <= int(port_part) <= 65535:
                return f"[{ip_part}]:{port_part}"
        raise ValueError(f"Porta NAT inválida: '{rest}'")

    if cleaned.count(":") == 1:
        ip_part, port_part = cleaned.rsplit(":", 1)
        try:
            ipaddress.IPv4Address(ip_part)
        except ValueError as exc:
            raise ValueError(f"IP inválido no destino/origem NAT: '{ip_part}'") from exc
        if "-" in port_part:
            p1, p2 = port_part.split("-", 1)
            if not (p1.isdigit() and p2.isdigit() and 1 <= int(p1) < int(p2) <= 65535):
                raise ValueError(f"Intervalo de portas NAT inválido: '{port_part}'")
        else:
            if not (port_part.isdigit() and 1 <= int(port_part) <= 65535):
                raise ValueError(f"Porta NAT inválida: '{port_part}'")
        return f"{ip_part}:{port_part}"

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Endereço IP NAT inválido: '{cleaned}'") from exc
    return str(ip_obj)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RuleCreate(BaseModel):
    table: Literal["filter", "nat", "mangle"] = "filter"
    chain: str = Field(..., min_length=1, max_length=28)
    position: Optional[int] = Field(default=None, ge=1, le=9999)
    in_interface: Optional[str] = None
    out_interface: Optional[str] = None
    source: Optional[str] = None
    destination: Optional[str] = None
    protocol: Literal["all", "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "ah"] = "all"
    sport: Optional[str] = None
    dport: Optional[str] = None
    states: list[Literal["NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"]] = Field(
        default_factory=list
    )
    limit: Optional[str] = None
    limit_burst: Optional[int] = Field(default=None, ge=1, le=10000)
    target: str = Field(..., min_length=1, max_length=28)
    to_destination: Optional[str] = None
    to_source: Optional[str] = None
    reject_with: Optional[str] = None
    log_prefix: Optional[str] = None
    comment: Optional[str] = None
    safe_mode: bool = False

    @field_validator("chain", "target")
    @classmethod
    def check_identifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not CHAIN_RE.match(cleaned):
            raise ValueError(f"Identificador inválido: '{value}'")
        return cleaned

    @field_validator("in_interface", "out_interface")
    @classmethod
    def check_interface(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not IFACE_RE.match(cleaned):
            raise ValueError(f"Interface de rede inválida: '{value}'")
        return cleaned

    @field_validator("source", "destination")
    @classmethod
    def check_ip(cls, value: Optional[str]) -> Optional[str]:
        return validate_ip_or_cidr(value, allow_negation=True)

    @field_validator("sport", "dport")
    @classmethod
    def check_ports(cls, value: Optional[str]) -> Optional[str]:
        return validate_port_spec(value)

    @field_validator("limit")
    @classmethod
    def check_limit(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not LIMIT_RE.match(cleaned):
            raise ValueError("Formato de rate-limit inválido (ex: 25/min, 10/sec).")
        return cleaned

    @field_validator("to_destination", "to_source")
    @classmethod
    def check_nat_ep(cls, value: Optional[str]) -> Optional[str]:
        return validate_nat_endpoint(value)

    @field_validator("reject_with")
    @classmethod
    def check_reject_with(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if cleaned not in VALID_REJECT_WITH:
            raise ValueError(f"Opção --reject-with inválida: '{cleaned}'")
        return cleaned

    @field_validator("log_prefix")
    @classmethod
    def check_log_prefix(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not LOG_PREFIX_RE.match(cleaned):
            raise ValueError("Prefixo de log inválido (máx. 28 caracteres alfanuméricos).")
        return cleaned

    @field_validator("comment")
    @classmethod
    def check_comment(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not COMMENT_RE.match(cleaned):
            raise ValueError("Comentário contém caracteres inválidos.")
        return cleaned

    @model_validator(mode="after")
    def validate_cross_fields(self) -> "RuleCreate":
        if (self.sport or self.dport) and self.protocol not in ("tcp", "udp"):
            raise ValueError("Portas só podem ser usadas com protocolo TCP ou UDP.")
        if self.target == "DNAT":
            if self.table != "nat":
                raise ValueError("Target DNAT exige tabela 'nat'.")
            if not self.to_destination:
                raise ValueError("Target DNAT exige 'to_destination' (ex: 10.0.10.20:80).")
        if self.target == "SNAT":
            if self.table != "nat":
                raise ValueError("Target SNAT exige tabela 'nat'.")
            if not self.to_source:
                raise ValueError("Target SNAT exige 'to_source' (ex: 203.0.113.10).")
        if self.target == "MASQUERADE" and self.table != "nat":
            raise ValueError("Target MASQUERADE exige tabela 'nat'.")
        if self.reject_with == "tcp-reset" and self.protocol != "tcp":
            raise ValueError("reject-with 'tcp-reset' exige protocolo TCP.")
        return self


class PolicyUpdate(BaseModel):
    table: Literal["filter", "nat", "mangle"] = "filter"
    chain: str = Field(..., min_length=1, max_length=28)
    policy: Literal["ACCEPT", "DROP"]
    ensure_anti_lockout: bool = True
    safe_mode: bool = True

    @field_validator("chain")
    @classmethod
    def check_chain(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not CHAIN_RE.match(cleaned):
            raise ValueError("Chain inválida.")
        return cleaned


class RuleMoveRequest(BaseModel):
    table: Literal["filter", "nat", "mangle"] = "filter"
    chain: str = Field(..., min_length=1, max_length=28)
    from_num: int = Field(..., ge=1)
    to_num: int = Field(..., ge=1)


class ChainCreate(BaseModel):
    table: Literal["filter", "nat", "mangle"] = "filter"
    name: str = Field(..., min_length=1, max_length=28)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not CHAIN_RE.match(cleaned):
            raise ValueError("Nome da chain deve ter 1-28 caracteres (letras, números, _ ou -).")
        if cleaned.upper() in ("INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"):
            raise ValueError("Não é possível criar uma chain com nome reservado.")
        return cleaned


class PortForwardCreate(BaseModel):
    in_interface: Optional[str] = None
    protocol: Literal["tcp", "udp"] = "tcp"
    external_port: int = Field(..., ge=1, le=65535)
    internal_ip: str
    internal_port: int = Field(..., ge=1, le=65535)
    source: Optional[str] = None
    add_forward_rule: bool = True
    comment: Optional[str] = None

    @field_validator("in_interface")
    @classmethod
    def check_iface(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned):
            raise ValueError("Interface inválida.")
        return cleaned

    @field_validator("internal_ip")
    @classmethod
    def check_internal_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"IP interno inválido: '{value}'") from exc

    @field_validator("source")
    @classmethod
    def check_source(cls, value: Optional[str]) -> Optional[str]:
        return validate_ip_or_cidr(value, allow_negation=True)

    @field_validator("comment")
    @classmethod
    def check_comment(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not COMMENT_RE.match(cleaned):
            raise ValueError("Comentário inválido.")
        return cleaned


class MasqueradeCreate(BaseModel):
    wan_interface: str = Field(..., min_length=1, max_length=15)
    lan_interface: Optional[str] = None
    lan_cidr: Optional[str] = None
    enable_ip_forward: bool = True
    add_forward_rules: bool = True
    comment: Optional[str] = None

    @field_validator("wan_interface", "lan_interface")
    @classmethod
    def check_iface(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return cleaned

    @field_validator("lan_cidr")
    @classmethod
    def check_cidr(cls, value: Optional[str]) -> Optional[str]:
        return validate_ip_or_cidr(value, allow_negation=False)

    @field_validator("comment")
    @classmethod
    def check_comment(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not COMMENT_RE.match(cleaned):
            raise ValueError("Comentário inválido.")
        return cleaned


class PresetApplyRequest(BaseModel):
    preset_id: Literal[
        "secure_host",
        "anti_syn_flood",
        "anti_port_scan",
        "nat_router",
        "open_reset",
    ]
    wan_interface: Optional[str] = None
    lan_interface: Optional[str] = None
    lan_cidr: Optional[str] = None
    allow_ssh: bool = True
    safe_mode: bool = True

    @field_validator("wan_interface", "lan_interface")
    @classmethod
    def check_iface(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return cleaned

    @field_validator("lan_cidr")
    @classmethod
    def check_cidr(cls, value: Optional[str]) -> Optional[str]:
        return validate_ip_or_cidr(value, allow_negation=False)


class SnapshotCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=48)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not SNAPSHOT_NAME_RE.match(cleaned):
            raise ValueError("Nome do snapshot deve conter apenas letras, números, '.', '_' ou '-'.")
        return cleaned


class RawRestoreRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=500000)
    dry_run: bool = False
    safe_mode: bool = True


class FlushRequest(BaseModel):
    table: Literal["filter", "nat", "mangle", "all"] = "filter"
    reset_policies_to_accept: bool = True
    safe_mode: bool = False


class IpForwardUpdate(BaseModel):
    enabled: bool


class StaticRouteCreate(BaseModel):
    destination: str
    gateway: Optional[str] = None
    device: Optional[str] = None

    @field_validator("destination")
    @classmethod
    def check_dest(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned == "default":
            return "default"
        validated = validate_ip_or_cidr(cleaned, allow_negation=False)
        if not validated:
            raise ValueError("Destino da rota obrigatório.")
        return validated

    @field_validator("gateway")
    @classmethod
    def check_gw(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"Gateway IPv4 inválido: '{value}'") from exc

    @field_validator("device")
    @classmethod
    def check_dev(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return cleaned

    @model_validator(mode="after")
    def require_gw_or_dev(self) -> "StaticRouteCreate":
        if not self.gateway and not self.device:
            raise ValueError("Informe ao menos um Gateway ou uma Interface de saída.")
        return self


ZONE_ROLES = ("WAN1", "WAN2", "LAN", "LAN_BACKUP")


class ZonePortConfig(BaseModel):
    role: Literal["WAN1", "WAN2", "LAN", "LAN_BACKUP"]
    interface: Optional[str] = None
    mode: Literal["dhcp", "static", "manual"] = "dhcp"
    address: Optional[str] = None
    gateway: Optional[str] = None
    metric: Optional[int] = Field(default=None, ge=1, le=9999)
    description: Optional[str] = None

    @field_validator("interface")
    @classmethod
    def check_iface(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return cleaned

    @field_validator("address")
    @classmethod
    def check_address(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        try:
            iface_ip = ipaddress.IPv4Interface(cleaned)
        except ValueError as exc:
            raise ValueError(f"Endereço IP/máscara inválido (ex: 10.10.20.1/24): '{value}'") from exc
        return str(iface_ip)

    @field_validator("gateway")
    @classmethod
    def check_gw(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"Gateway IPv4 inválido: '{value}'") from exc

    @field_validator("description")
    @classmethod
    def check_desc(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return value.strip()[:80]

    @model_validator(mode="after")
    def check_static_fields(self) -> "ZonePortConfig":
        if self.interface and self.mode == "static" and not self.address:
            raise ValueError(f"Porta {self.role} em modo estático exige um endereço IP/CIDR (ex: 10.10.20.1/24).")
        return self


class FailoverConfig(BaseModel):
    enabled: bool = False
    mode: Literal["failover", "load_balance"] = "failover"
    check_host: str = "1.1.1.1"
    interval_seconds: int = Field(default=15, ge=5, le=300)
    failback: bool = True
    wan1_weight: int = Field(default=1, ge=1, le=20)
    wan2_weight: int = Field(default=1, ge=1, le=20)

    @field_validator("check_host")
    @classmethod
    def check_target(cls, value: str) -> str:
        cleaned = value.strip()
        try:
            return str(ipaddress.IPv4Address(cleaned))
        except ValueError as exc:
            raise ValueError(f"IP de monitoramento inválido: '{value}'") from exc


class PbrRuleCreate(BaseModel):
    id: Optional[str] = None
    name: str = Field(..., min_length=1, max_length=48)
    source: str = Field(..., min_length=7, max_length=32)
    target_wan: Literal["WAN1", "WAN2"] = "WAN2"
    enabled: bool = True

    @field_validator("source")
    @classmethod
    def check_source(cls, value: str) -> str:
        validated = validate_ip_or_cidr(value, allow_negation=False)
        if not validated:
            raise ValueError("Origem PBR inválida.")
        return validated


class ZonesApplyRequest(BaseModel):
    ports: list[ZonePortConfig]
    allow_lan_to_backup: bool = True
    apply_network: bool = True
    apply_firewall_rules: bool = True
    failover: FailoverConfig = Field(default_factory=FailoverConfig)
    pbr_rules: list[PbrRuleCreate] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_unique_roles_and_interfaces(self) -> "ZonesApplyRequest":
        seen_roles: set[str] = set()
        seen_ifaces: set[str] = set()
        for p in self.ports:
            if p.role in seen_roles:
                raise ValueError(f"Papel duplicado na configuração: {p.role}")
            seen_roles.add(p.role)
            if p.interface:
                if p.interface in seen_ifaces:
                    raise ValueError(
                        f"A interface '{p.interface}' foi atribuída a mais de uma porta."
                    )
                seen_ifaces.add(p.interface)
        return self


class VlanCreate(BaseModel):
    parent_interface: str = Field(..., min_length=1, max_length=15)
    vlan_id: int = Field(..., ge=1, le=4094)
    name: Optional[str] = None
    address: Optional[str] = None
    allow_internet: bool = True
    isolate_internal: bool = False
    apply_firewall_rules: bool = True

    @field_validator("parent_interface")
    @classmethod
    def check_parent(cls, value: str) -> str:
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!") or "." in cleaned:
            raise ValueError(
                f"Interface pai inválida para VLAN 802.1Q: '{value}' (informe a placa física/trunk, sem ponto)."
            )
        return cleaned

    @field_validator("name")
    @classmethod
    def check_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not COMMENT_RE.match(cleaned):
            raise ValueError("Nome/descrição da VLAN contém caracteres inválidos.")
        return cleaned[:48]

    @field_validator("address")
    @classmethod
    def check_address(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        try:
            iface_ip = ipaddress.IPv4Interface(cleaned)
        except ValueError as exc:
            raise ValueError(f"Endereço IP/máscara inválido (ex: 10.10.50.1/24): '{value}'") from exc
        return str(iface_ip)


MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
LEASE_RE = re.compile(r"^(\d+[smhd]|infinite)$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-]{0,62}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,62}$")


class DhcpPoolConfig(BaseModel):
    interface: str = Field(..., min_length=1, max_length=15)
    enabled: bool = True
    range_start: str
    range_end: str
    netmask: Optional[str] = "255.255.255.0"
    gateway: Optional[str] = None
    dns_servers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    lease_time: str = "12h"
    domain: Optional[str] = None

    @field_validator("interface")
    @classmethod
    def check_iface(cls, value: str) -> str:
        cleaned = value.strip()
        if not IFACE_RE.match(cleaned) or cleaned.startswith("!"):
            raise ValueError(f"Interface inválida para DHCP: '{value}'")
        return cleaned

    @field_validator("range_start", "range_end", "netmask", "gateway")
    @classmethod
    def check_ipv4_field(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"Endereço IPv4 inválido: '{value}'") from exc

    @field_validator("dns_servers")
    @classmethod
    def check_dns_list(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            s = item.strip()
            if not s:
                continue
            try:
                cleaned.append(str(ipaddress.IPv4Address(s)))
            except ValueError as exc:
                raise ValueError(f"Servidor DNS IPv4 inválido: '{s}'") from exc
        return cleaned[:4]

    @field_validator("lease_time")
    @classmethod
    def check_lease(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not LEASE_RE.match(cleaned):
            raise ValueError("Tempo de lease inválido (ex: 30m, 12h, 24h, 7d ou infinite).")
        return cleaned

    @field_validator("domain")
    @classmethod
    def check_domain(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip().lower()
        if not DOMAIN_RE.match(cleaned):
            raise ValueError(f"Domínio local inválido: '{value}'")
        return cleaned

    @model_validator(mode="after")
    def check_range_order(self) -> "DhcpPoolConfig":
        start_ip = ipaddress.IPv4Address(self.range_start)
        end_ip = ipaddress.IPv4Address(self.range_end)
        if int(start_ip) > int(end_ip):
            raise ValueError("IP inicial do DHCP deve ser menor ou igual ao IP final.")
        return self


class DhcpReservation(BaseModel):
    mac: str
    ip: str
    hostname: Optional[str] = None
    comment: Optional[str] = None

    @field_validator("mac")
    @classmethod
    def check_mac(cls, value: str) -> str:
        cleaned = value.strip().lower().replace("-", ":")
        if not MAC_RE.match(cleaned):
            raise ValueError(f"Endereço MAC inválido (ex: aa:bb:cc:dd:ee:ff): '{value}'")
        return cleaned

    @field_validator("ip")
    @classmethod
    def check_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"Endereço IPv4 inválido na reserva: '{value}'") from exc

    @field_validator("hostname")
    @classmethod
    def check_hostname(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not HOSTNAME_RE.match(cleaned):
            raise ValueError("Hostname inválido (use apenas letras, números e hífen).")
        return cleaned

    @field_validator("comment")
    @classmethod
    def check_comment(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return value.strip()[:80]


class DhcpPoolsUpdateRequest(BaseModel):
    dns_enabled: bool = False
    pools: list[DhcpPoolConfig] = Field(default_factory=list)
    ensure_firewall_rules: bool = True

    @model_validator(mode="after")
    def check_unique_interfaces(self) -> "DhcpPoolsUpdateRequest":
        seen: set[str] = set()
        for pool in self.pools:
            if pool.interface in seen:
                raise ValueError(f"Pool DHCP duplicado para a interface '{pool.interface}'.")
            seen.add(pool.interface)
        return self


class HostBlockRequest(BaseModel):
    reason: Optional[str] = None

    @field_validator("reason")
    @classmethod
    def check_reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not COMMENT_RE.match(cleaned):
            raise ValueError("Motivo contém caracteres inválidos.")
        return cleaned[:64]


PROXY_USER_RE = re.compile(r"^[a-zA-Z0-9._-]{2,32}$")
PROXY_GROUP_RE = re.compile(r"^[a-zA-Z0-9_-]{2,32}$")
PROXY_CAT_RE = re.compile(r"^[a-z0-9_-]{2,32}$")
PROXY_DOMAIN_RE = re.compile(r"^\.?[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$")
TIME_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$")


def normalize_domain_list(values: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in values:
        item = raw.strip().lower()
        if not item:
            continue
        # Strip scheme/path if user pasted a URL
        item = re.sub(r"^https?://", "", item).split("/", 1)[0].split(":", 1)[0]
        if not item:
            continue
        if not PROXY_DOMAIN_RE.match(item):
            raise ValueError(f"Domínio inválido: '{raw}' (ex: youtube.com ou .facebook.com)")
        if not item.startswith("."):
            item = "." + item
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


class ProxySettingsUpdate(BaseModel):
    enabled: bool = False
    port: int = Field(default=3128, ge=1024, le=65535)
    transparent_mode: bool = False
    transparent_http_port: int = Field(default=3129, ge=1024, le=65535)
    transparent_https_port: int = Field(default=3130, ge=1024, le=65535)
    require_auth: bool = True
    auth_realm: str = Field(default="FW Proxy - Autenticacao Obrigatoria", min_length=2, max_length=80)
    allowed_subnets: list[str] = Field(default_factory=list)
    bypass_ips: list[str] = Field(default_factory=list)
    force_proxy_block_direct: bool = False
    wpad_dhcp_enabled: bool = True
    ensure_firewall_input: bool = True
    global_blocked_categories: list[str] = Field(default_factory=list)
    global_blocked_domains: list[str] = Field(default_factory=list)
    global_allowed_domains: list[str] = Field(default_factory=list)

    @field_validator("allowed_subnets", "bypass_ips")
    @classmethod
    def check_cidrs(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            validated = validate_ip_or_cidr(s, allow_negation=False)
            if validated:
                cleaned.append(validated)
        return list(dict.fromkeys(cleaned))

    @field_validator("global_blocked_categories")
    @classmethod
    def check_cats(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for c in values:
            s = c.strip().lower()
            if not s:
                continue
            if not PROXY_CAT_RE.match(s):
                raise ValueError(f"ID de categoria inválido: '{c}'")
            cleaned.append(s)
        return list(dict.fromkeys(cleaned))

    @field_validator("global_blocked_domains", "global_allowed_domains")
    @classmethod
    def check_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)

    @field_validator("auth_realm")
    @classmethod
    def check_realm(cls, value: str) -> str:
        cleaned = re.sub(r'["\r\n]', "", value.strip())
        if len(cleaned) < 2:
            raise ValueError("Mensagem de autenticação inválida.")
        return cleaned

    @model_validator(mode="after")
    def check_distinct_ports(self) -> "ProxySettingsUpdate":
        if self.transparent_mode:
            ports = {self.port, self.transparent_http_port, self.transparent_https_port}
            if len(ports) < 3:
                raise ValueError(
                    "As portas do Proxy explícito, Transparente HTTP e Transparente HTTPS SNI devem ser diferentes entre si."
                )
        return self


class ProxyCategoryUpdate(BaseModel):
    id: str = Field(..., min_length=2, max_length=32)
    label: str = Field(..., min_length=2, max_length=64)
    domains: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def check_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not PROXY_CAT_RE.match(cleaned):
            raise ValueError("ID da categoria deve usar letras minúsculas, números, _ ou -.")
        return cleaned

    @field_validator("domains")
    @classmethod
    def check_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)


class ProxyGroupCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=32)
    description: Optional[str] = None
    policy: Literal["allow_except_blocked", "deny_except_allowed"] = "allow_except_blocked"
    blocked_categories: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    time_window: Optional[str] = None

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not PROXY_GROUP_RE.match(cleaned):
            raise ValueError("Nome do grupo deve ter 2-32 caracteres (letras, números, _ ou -).")
        return cleaned

    @field_validator("blocked_categories")
    @classmethod
    def check_cats(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for c in values:
            s = c.strip().lower()
            if s and not PROXY_CAT_RE.match(s):
                raise ValueError(f"Categoria inválida: '{c}'")
            if s:
                out.append(s)
        return list(dict.fromkeys(out))

    @field_validator("blocked_domains", "allowed_domains")
    @classmethod
    def check_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)

    @field_validator("time_window")
    @classmethod
    def check_time(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not TIME_WINDOW_RE.match(cleaned):
            raise ValueError("Horário inválido. Use o formato HH:MM-HH:MM (ex: 08:00-18:00).")
        return cleaned


class ProxyUserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=32)
    password: Optional[str] = Field(default=None, min_length=4, max_length=128)
    full_name: Optional[str] = None
    group: str = "padrao"
    enabled: bool = True
    blocked_domains: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)

    @field_validator("username")
    @classmethod
    def check_username(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not PROXY_USER_RE.match(cleaned):
            raise ValueError("Usuário deve ter 2-32 caracteres (letras, números, '.', '_' ou '-').")
        return cleaned

    @field_validator("group")
    @classmethod
    def check_group(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not PROXY_GROUP_RE.match(cleaned):
            raise ValueError("Grupo inválido.")
        return cleaned

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return value.strip()[:64]

    @field_validator("blocked_domains", "allowed_domains")
    @classmethod
    def check_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)


class AllowedMacCreate(BaseModel):
    mac: str = Field(..., min_length=11, max_length=24)
    label: Optional[str] = None
    ip_hint: Optional[str] = None
    group: str = "padrao"
    enabled: bool = True

    @field_validator("mac")
    @classmethod
    def check_mac(cls, value: str) -> str:
        cleaned = value.strip().lower().replace("-", ":")
        if not MAC_RE.match(cleaned):
            raise ValueError(f"Endereço MAC inválido (ex: aa:bb:cc:dd:ee:ff): '{value}'")
        return cleaned

    @field_validator("group")
    @classmethod
    def check_group(cls, value: str) -> str:
        cleaned = (value or "padrao").strip().lower()
        if not PROXY_GROUP_RE.match(cleaned):
            raise ValueError("Grupo de regras inválido.")
        return cleaned

    @field_validator("label")
    @classmethod
    def check_label(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return value.strip()[:64]

    @field_validator("ip_hint")
    @classmethod
    def check_ip_hint(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"IP inválido: '{value}'") from exc


class AccessControlSettingsUpdate(BaseModel):
    enabled: bool = False
    mode: Literal["mac_and_portal", "mac_only"] = "mac_and_portal"
    session_timeout_minutes: int = Field(default=480, ge=0, le=10080)
    portal_title: str = Field(default="FW — Acesso à Internet", min_length=2, max_length=80)
    portal_message: str = Field(
        default="Informe seu usuário e senha para liberar o acesso à rede.",
        min_length=2,
        max_length=200,
    )
    protected_interfaces: list[str] = Field(default_factory=list)
    dns_filter_enabled: bool = False
    force_dns_redirect: bool = True
    dns_upstream_servers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    dns_blocked_categories: list[str] = Field(default_factory=list)
    dns_blocked_domains: list[str] = Field(default_factory=list)
    dns_allowed_domains: list[str] = Field(default_factory=list)

    @field_validator("protected_interfaces")
    @classmethod
    def check_ifaces(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            if not IFACE_RE.match(s) or s.startswith("!"):
                raise ValueError(f"Interface inválida: '{v}'")
            cleaned.append(s)
        return list(dict.fromkeys(cleaned))

    @field_validator("dns_upstream_servers")
    @classmethod
    def check_dns_servers(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            try:
                cleaned.append(str(ipaddress.IPv4Address(s)))
            except ValueError as exc:
                raise ValueError(f"Servidor DNS inválido: '{v}'") from exc
        return list(dict.fromkeys(cleaned)) or ["1.1.1.1", "8.8.8.8"]

    @field_validator("dns_blocked_categories")
    @classmethod
    def check_dns_cats(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for c in values:
            s = c.strip().lower()
            if not s:
                continue
            if not PROXY_CAT_RE.match(s):
                raise ValueError(f"Categoria inválida: '{c}'")
            out.append(s)
        return list(dict.fromkeys(out))

    @field_validator("dns_blocked_domains", "dns_allowed_domains")
    @classmethod
    def check_dns_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)


class PortalLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


# --- v3.0: Hardened Auth, IPS, QoS, WireGuard VPN, Alerts, Diagnostics & Full Backup ---

COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
DIAG_TARGET_RE = re.compile(r"^[A-Za-z0-9.\-:]{1,128}$")


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)
    new_username: Optional[str] = Field(default=None, min_length=2, max_length=64)


class IpsSettingsUpdate(BaseModel):
    enabled: bool = False
    drop_invalid: bool = True
    anti_scan_enabled: bool = True
    anti_syn_flood_enabled: bool = True
    syn_rate_limit: str = "60/sec"
    syn_burst: int = Field(default=120, ge=10, le=5000)
    icmp_rate_limit: str = "15/sec"
    icmp_burst: int = Field(default=30, ge=5, le=1000)
    auto_ban_login_failures: bool = True
    auto_ban_ttl_minutes: int = Field(default=60, ge=5, le=43200)
    geoip_enabled: bool = False
    geoip_blocked_countries: list[str] = Field(default_factory=list)
    enabled_feeds: list[str] = Field(default_factory=list)
    custom_feed_urls: list[str] = Field(default_factory=list)
    whitelist_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.1/32"])

    @field_validator("syn_rate_limit", "icmp_rate_limit")
    @classmethod
    def check_rate(cls, value: str) -> str:
        cleaned = value.strip()
        if not LIMIT_RE.match(cleaned):
            raise ValueError(f"Taxa inválida (use ex: 60/sec, 15/sec): '{value}'")
        return cleaned

    @field_validator("geoip_blocked_countries")
    @classmethod
    def check_countries(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for code in values:
            c = code.strip().upper()
            if not c:
                continue
            if not COUNTRY_CODE_RE.match(c):
                raise ValueError(f"Código ISO de país inválido: '{code}'")
            out.append(c)
        return list(dict.fromkeys(out))

    @field_validator("enabled_feeds")
    @classmethod
    def check_feeds(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for f in values:
            s = f.strip().lower()
            if not s:
                continue
            if not SAFE_ID_RE.match(s):
                raise ValueError(f"ID de feed inválido: '{f}'")
            out.append(s)
        return list(dict.fromkeys(out))

    @field_validator("custom_feed_urls")
    @classmethod
    def check_urls(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for u in values:
            s = u.strip()
            if not s:
                continue
            if not (s.startswith("https://") or s.startswith("http://")) or len(s) > 300:
                raise ValueError(f"URL de feed inválida: '{u}'")
            out.append(s)
        return list(dict.fromkeys(out))[:10]

    @field_validator("whitelist_cidrs")
    @classmethod
    def check_whitelist(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            validated = validate_ip_or_cidr(s, allow_negation=False)
            if validated:
                out.append(validated)
        return list(dict.fromkeys(out))


class IpsBanCreate(BaseModel):
    ip: str = Field(..., min_length=7, max_length=32)
    reason: str = Field(default="Bloqueio manual via IPS", max_length=120)
    ttl_minutes: int = Field(default=60, ge=0, le=525600)

    @field_validator("ip")
    @classmethod
    def check_ip(cls, value: str) -> str:
        validated = validate_ip_or_cidr(value, allow_negation=False)
        if not validated:
            raise ValueError("IP/CIDR inválido.")
        return validated


class QosRuleCreate(BaseModel):
    id: Optional[str] = None
    name: str = Field(..., min_length=1, max_length=48)
    target_cidr: str = Field(..., min_length=7, max_length=32)
    download_mbps: float = Field(default=10.0, ge=0.1, le=10000.0)
    upload_mbps: float = Field(default=5.0, ge=0.1, le=10000.0)
    priority: int = Field(default=3, ge=1, le=4)
    guaranteed_pct: int = Field(default=30, ge=5, le=100)
    enabled: bool = True

    @field_validator("target_cidr")
    @classmethod
    def check_target(cls, value: str) -> str:
        validated = validate_ip_or_cidr(value, allow_negation=False)
        if not validated:
            raise ValueError("IP/CIDR de destino QoS inválido.")
        return validated


class QosSettingsUpdate(BaseModel):
    enabled: bool = False
    wan_interface: Optional[str] = None
    lan_interface: Optional[str] = None
    total_download_mbps: float = Field(default=100.0, ge=1.0, le=10000.0)
    total_upload_mbps: float = Field(default=50.0, ge=1.0, le=10000.0)
    qdisc: Literal["fq_codel", "cake"] = "fq_codel"
    voip_priority: bool = True
    rules: list[QosRuleCreate] = Field(default_factory=list)

    @field_validator("wan_interface", "lan_interface")
    @classmethod
    def check_iface(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        s = value.strip()
        if not IFACE_RE.match(s) or s.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return s


class VpnSettingsUpdate(BaseModel):
    enabled: bool = False
    interface: str = Field(default="wg0", min_length=2, max_length=15)
    listen_port: int = Field(default=51820, ge=1024, le=65535)
    address_cidr: str = "10.8.0.1/24"
    endpoint_host: Optional[str] = Field(default=None, max_length=128)
    dns_servers: str = "1.1.1.1, 8.8.8.8"
    allowed_lan_subnets: list[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    mtu: int = Field(default=1420, ge=1280, le=1500)

    @field_validator("interface")
    @classmethod
    def check_iface(cls, value: str) -> str:
        s = value.strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]{1,14}$", s):
            raise ValueError("Nome de interface WireGuard inválido (ex: wg0).")
        return s

    @field_validator("address_cidr")
    @classmethod
    def check_addr(cls, value: str) -> str:
        s = value.strip()
        try:
            iface = ipaddress.IPv4Interface(s)
        except ValueError as exc:
            raise ValueError(f"CIDR do servidor VPN inválido: '{value}'") from exc
        if not (8 <= iface.network.prefixlen <= 30):
            raise ValueError("Prefixo da rede VPN deve estar entre /8 e /30.")
        return str(iface)

    @field_validator("endpoint_host")
    @classmethod
    def check_endpoint(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        s = value.strip()
        if not DIAG_TARGET_RE.match(s):
            raise ValueError(f"Endpoint público inválido: '{value}'")
        return s

    @field_validator("allowed_lan_subnets")
    @classmethod
    def check_subnets(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            validated = validate_ip_or_cidr(s, allow_negation=False)
            if validated:
                out.append(validated)
        return list(dict.fromkeys(out)) or ["0.0.0.0/0"]


class VpnPeerCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=40)
    tunnel_ip: Optional[str] = None
    full_tunnel: bool = True
    allowed_ips_extra: Optional[str] = None
    keepalive: int = Field(default=25, ge=0, le=300)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not re.match(r"^[A-Za-z0-9._\- ]{2,40}$", cleaned):
            raise ValueError("Nome do peer deve conter apenas letras, números, espaço, '.', '_' ou '-'.")
        return cleaned

    @field_validator("tunnel_ip")
    @classmethod
    def check_ip(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"IP do peer inválido: '{value}'") from exc


class AlertSettingsUpdate(BaseModel):
    enabled: bool = False
    watchdog_enabled: bool = True
    watchdog_interval_seconds: int = Field(default=60, ge=15, le=600)
    cpu_threshold_pct: int = Field(default=90, ge=50, le=99)
    ram_threshold_pct: int = Field(default=90, ge=50, le=99)
    disk_threshold_pct: int = Field(default=90, ge=50, le=99)
    conntrack_threshold_pct: int = Field(default=85, ge=50, le=99)
    notify_wan_failover: bool = True
    notify_ips_ban: bool = True
    notify_watchdog_restart: bool = True
    webhook_url: Optional[str] = Field(default=None, max_length=300)
    telegram_bot_token: Optional[str] = Field(default=None, max_length=120)
    telegram_chat_id: Optional[str] = Field(default=None, max_length=64)
    smtp_host: Optional[str] = Field(default=None, max_length=128)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: Optional[str] = Field(default=None, max_length=128)
    smtp_password: Optional[str] = Field(default=None, max_length=128)
    smtp_from: Optional[str] = Field(default=None, max_length=128)
    smtp_to: Optional[str] = Field(default=None, max_length=128)
    smtp_tls: bool = True

    @field_validator("webhook_url")
    @classmethod
    def check_webhook(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        s = value.strip()
        if not (s.startswith("https://") or s.startswith("http://")):
            raise ValueError("Webhook URL deve iniciar com http:// ou https://.")
        return s


class DiagRequest(BaseModel):
    tool: Literal["ping", "traceroute", "dns", "tcp_port"] = "ping"
    target: str = Field(..., min_length=1, max_length=128)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    count: int = Field(default=4, ge=1, le=8)

    @field_validator("target")
    @classmethod
    def check_target(cls, value: str) -> str:
        s = value.strip()
        if not DIAG_TARGET_RE.match(s) or s.startswith("-"):
            raise ValueError(f"Alvo inválido para diagnóstico: '{value}'")
        return s


class FullBackupImportRequest(BaseModel):
    bundle: dict
    apply_firewall: bool = False
    safe_mode: bool = True


# --- v4.0: Packet Capture & Reusable Network Objects ---

OBJ_NAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")
SVC_SPEC_RE = re.compile(r"^(tcp|udp|icmp):(\d{1,5}(?::\d{1,5})?(?:,\d{1,5}(?::\d{1,5})?){0,14})$")


class PacketCaptureRequest(BaseModel):
    interface: str = Field(default="any", min_length=1, max_length=15)
    protocol: Literal["all", "tcp", "udp", "icmp", "dns", "http", "https", "arp"] = "all"
    host: Optional[str] = Field(default=None, max_length=45)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    count: int = Field(default=40, ge=5, le=200)
    timeout_seconds: int = Field(default=8, ge=3, le=15)

    @field_validator("interface")
    @classmethod
    def check_iface(cls, value: str) -> str:
        s = value.strip()
        if s == "any":
            return s
        if not IFACE_RE.match(s) or s.startswith("!"):
            raise ValueError(f"Interface inválida: '{value}'")
        return s

    @field_validator("host")
    @classmethod
    def check_host(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        s = value.strip()
        try:
            return str(ipaddress.IPv4Address(s))
        except ValueError as exc:
            raise ValueError(f"Endereço IP inválido para filtro: '{value}'") from exc


class NetworkObjectCreate(BaseModel):
    id: Optional[str] = None
    name: str = Field(..., min_length=2, max_length=40)
    obj_type: Literal["host", "subnet", "group", "service"] = "host"
    value: str = Field(..., min_length=1, max_length=320)
    description: Optional[str] = Field(default="", max_length=128)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        s = value.strip()
        if not OBJ_NAME_RE.match(s):
            raise ValueError("Nome inválido (use 2-40 caracteres: letras, números, '.', '_' ou '-').")
        return s

    @model_validator(mode="after")
    def validate_value_by_type(self) -> "NetworkObjectCreate":
        raw = self.value.strip()
        if self.obj_type == "host":
            ipaddress.IPv4Address(raw)
            self.value = raw
        elif self.obj_type == "subnet":
            net = ipaddress.IPv4Network(raw, strict=False)
            self.value = str(net)
        elif self.obj_type == "group":
            parts = [p.strip() for p in raw.split(",") if p.strip()]
            if not parts:
                raise ValueError("Informe ao menos um IP/CIDR no grupo.")
            norm = []
            for p in parts:
                validated = validate_ip_or_cidr(p, allow_negation=False)
                if validated:
                    norm.append(validated)
            self.value = ", ".join(list(dict.fromkeys(norm)))
        elif self.obj_type == "service":
            cleaned = raw.lower().replace(" ", "")
            if not SVC_SPEC_RE.match(cleaned):
                raise ValueError("Formato de serviço inválido (ex: tcp:80,443 ou udp:5060).")
            self.value = cleaned
        return self


# --- v6.0: Suricata IDS/IPS & EVE JSON SIEM ---

IDS_SOURCE_RE = re.compile(r"^[A-Za-z0-9._/\-]{2,64}$")


class IdsEngineSettingsUpdate(BaseModel):
    suricata_enabled: bool = False
    suricata_mode: Literal["ids", "ips"] = "ids"
    suricata_profile: Literal["low-mem", "balanced", "high-throughput"] = "balanced"
    suricata_interfaces: list[str] = Field(default_factory=list)
    suricata_nfq_num: int = Field(default=0, ge=0, le=65535)
    suricata_nfq_bypass: bool = True
    suricata_sources: list[str] = Field(default_factory=lambda: ["et/open", "oisf/trafficid"])
    eve_log_dns: bool = True
    eve_log_http: bool = True
    eve_log_tls: bool = True
    eve_log_stats: bool = True
    home_net: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    auto_block_enabled: bool = False
    auto_block_min_severity: int = Field(default=1, ge=1, le=3)
    auto_block_ttl_minutes: int = Field(default=120, ge=5, le=43200)
    enabled_builtin_sids: list[int] = Field(default_factory=list)

    @field_validator("suricata_interfaces")
    @classmethod
    def check_ifaces(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            if not IFACE_RE.match(s) or s.startswith("!"):
                raise ValueError(f"Interface inválida: '{v}'")
            out.append(s)
        return list(dict.fromkeys(out))

    @field_validator("suricata_sources")
    @classmethod
    def check_sources(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for v in values:
            s = v.strip()
            if not s:
                continue
            if not IDS_SOURCE_RE.match(s):
                raise ValueError(f"Fonte de regras inválida: '{v}'")
            out.append(s)
        return list(dict.fromkeys(out))

    @field_validator("home_net")
    @classmethod
    def check_home_net(cls, value: str) -> str:
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if not parts:
            raise ValueError("HOME_NET não pode ser vazio.")
        norm: list[str] = []
        for p in parts:
            validated = validate_ip_or_cidr(p, allow_negation=False)
            if validated:
                norm.append(validated)
        return ",".join(norm)


class IdsCustomRuleCreate(BaseModel):
    rule: str = Field(..., min_length=10, max_length=1200)


# --- v7.0: NGFW 4-Layer Architecture (L7 App-ID/DNSBL, CrowdSec, Zeek, SIEM) ---


class NgfwL7Update(BaseModel):
    enabled: bool = False
    blocked_apps: list[str] = Field(default_factory=list)
    dnsbl_feeds: list[str] = Field(default_factory=list)
    custom_blocked_domains: list[str] = Field(default_factory=list)
    whitelist_domains: list[str] = Field(default_factory=list)
    sinkhole_ip: Literal["0.0.0.0", "127.0.0.1"] = "0.0.0.0"


class CrowdSecSettingsUpdate(BaseModel):
    enabled: bool = False
    acquire_suricata: bool = True
    acquire_ssh: bool = True
    acquire_squid: bool = False
    default_ban_duration: str = "4h"


class CrowdSecDecisionCreate(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)
    duration: str = Field(default="4h", max_length=12)
    reason: str = Field(default="FW manual ban", max_length=80)


class ZeekSiemSettingsUpdate(BaseModel):
    zeek_enabled: bool = False
    zeek_interface: str = "eth0"
    siem_enabled: bool = False
    siem_format: Literal["gelf", "syslog_json"] = "gelf"
    siem_protocol: Literal["udp", "tcp"] = "udp"
    siem_host: str = ""
    siem_port: int = Field(default=12201, ge=1, le=65535)
    siem_sources: list[str] = Field(default_factory=lambda: ["audit", "suricata", "crowdsec", "zeek", "dnsbl"])


# --- v8.0 Phase 1: Native nftables Sets ---


class NftSetElementRequest(BaseModel):
    element: str = Field(..., min_length=3, max_length=64)
    timeout: Optional[str] = Field(default=None, max_length=12)

    @field_validator("element")
    @classmethod
    def check_elem(cls, value: str) -> str:
        validated = validate_ip_or_cidr(value, allow_negation=False)
        if not validated:
            raise ValueError("IP/CIDR inválido para o set nftables.")
        return validated


# --- v8.0 Phase 3: eBPF / XDP Fast-Path & Anti-DDoS ---


class XdpSettingsUpdate(BaseModel):
    enabled: bool = False
    dry_run: bool = False
    mode: Literal["auto", "drv", "generic"] = "auto"
    interfaces: list[str] = Field(default_factory=list)
    sync_ips_bans: bool = True
    sync_ips_feeds: bool = True
    sync_geoip: bool = True
    sync_crowdsec: bool = True
    syn_guard_enabled: bool = False
    syn_pps_limit: int = Field(default=5000, ge=100, le=10_000_000)
    drop_malformed: bool = True

    @field_validator("interfaces")
    @classmethod
    def check_ifaces(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for raw in values:
            s = (raw or "").strip()
            if not s:
                continue
            if not re.match(r"^[a-zA-Z0-9._-]{1,15}$", s):
                raise ValueError(f"Interface inválida: '{raw}'")
            if s not in out:
                out.append(s)
        return out


class XdpDetachRequest(BaseModel):
    interfaces: list[str] = Field(default_factory=list)


# --- v8.0 Phase 4: Local SOAR & nDPI Layer-7 DPI ---


class SoarSettingsUpdate(BaseModel):
    enabled: bool = False
    dry_run: bool = True
    eve_path: str = Field(default="/var/log/suricata/eve.json", max_length=200)
    zeek_logs_dir: str = Field(default="/opt/zeek/logs/current", max_length=200)
    whitelist_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.0/8", "10.10.20.1/32", "10.10.30.1/32"])
    pb_dns_tunnel_enabled: bool = True
    dns_query_len_threshold: int = Field(default=75, ge=30, le=250)
    dns_entropy_threshold: float = Field(default=3.6, ge=2.0, le=6.0)
    dns_hits_threshold: int = Field(default=5, ge=1, le=100)
    pb_c2_beacon_enabled: bool = True
    beacon_min_hits: int = Field(default=8, ge=4, le=50)
    pb_exploit_xdp_enabled: bool = True
    exploit_min_severity: int = Field(default=1, ge=1, le=3)
    ssh_bruteforce_hits: int = Field(default=3, ge=1, le=50)
    pb_exfil_enabled: bool = True
    exfil_mb_threshold: int = Field(default=250, ge=10, le=100000)
    exfil_offhours_multiplier: float = Field(default=0.4, ge=0.1, le=1.0)
    business_hours: str = Field(default="08:00-19:00", max_length=16)
    quarantine_ttl_minutes: int = Field(default=60, ge=5, le=10080)
    auto_quarantine_exfil: bool = False

    @field_validator("business_hours")
    @classmethod
    def check_bh(cls, v: str) -> str:
        s = (v or "08:00-19:00").strip()
        if not TIME_WINDOW_RE.match(s):
            raise ValueError("Horário comercial inválido (use HH:MM-HH:MM).")
        return s


class SoarSimulateRequest(BaseModel):
    playbook: Literal["dns_tunneling", "c2_beaconing", "exploit_ssh_xdp", "exfiltration_anomaly"] = "exploit_ssh_xdp"
    target_ip: str = Field(default="198.51.100.77", max_length=45)

    @field_validator("target_ip")
    @classmethod
    def check_tip(cls, v: str) -> str:
        return str(ipaddress.ip_address((v or "").strip()))


class NdpiPolicyItem(BaseModel):
    protocol: str = Field(..., min_length=2, max_length=32)
    action: Literal["drop", "qos_high", "qos_low", "alert"] = "alert"
    enabled: bool = True
    note: str = Field(default="", max_length=80)


class NdpiSettingsUpdate(BaseModel):
    enabled: bool = False
    interface: str = Field(default="", max_length=15)
    scan_seconds: int = Field(default=5, ge=2, le=20)
    policies: list[NdpiPolicyItem] = Field(default_factory=list, max_length=64)


class NdpiScanRequest(BaseModel):
    interface: str = Field(default="", max_length=15)
    duration_sec: int = Field(default=5, ge=2, le=20)


# --- v8.0 Pilar 6: ZTNA (LDAP / Active Directory) & Selective SSL Bump ---


class ZtnaGroupMapping(BaseModel):
    ldap_group_dn: str = Field(..., min_length=3, max_length=256)
    fw_group: str = Field(..., min_length=2, max_length=32)

    @field_validator("fw_group")
    @classmethod
    def check_fw_group(cls, v: str) -> str:
        s = (v or "").strip().lower()
        if not PROXY_GROUP_RE.match(s):
            raise ValueError(f"Grupo FW inválido: '{v}'")
        return s


class ZtnaDeviceBinding(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    mac: str
    hostname: str = Field(default="", max_length=64)
    group: str = Field(default="padrao", max_length=32)
    enabled: bool = True
    note: str = Field(default="", max_length=80)

    @field_validator("mac")
    @classmethod
    def check_mac(cls, v: str) -> str:
        cleaned = (v or "").strip().lower().replace("-", ":")
        if not MAC_RE.match(cleaned):
            raise ValueError(f"MAC inválido: '{v}'")
        return cleaned


class ZtnaLdapUpdate(BaseModel):
    enabled: bool = False
    server_uri: str = Field(default="", max_length=200)
    base_dn: str = Field(default="", max_length=256)
    bind_dn: str = Field(default="", max_length=256)
    bind_password: Optional[str] = Field(default=None, max_length=256)
    clear_bind_password: bool = False
    user_attr: str = Field(default="sAMAccountName", max_length=48)
    user_filter: str = Field(default="(&(objectClass=person)(sAMAccountName=%s))", max_length=200)
    group_attr: str = Field(default="memberOf", max_length=48)
    starttls: bool = False
    verify_tls: bool = True
    require_group_membership: bool = False
    group_mappings: list[ZtnaGroupMapping] = Field(default_factory=list, max_length=64)
    device_bindings: list[ZtnaDeviceBinding] = Field(default_factory=list, max_length=500)


class ZtnaLdapTestRequest(BaseModel):
    server_uri: Optional[str] = Field(default=None, max_length=200)
    base_dn: Optional[str] = Field(default=None, max_length=256)
    bind_dn: Optional[str] = Field(default=None, max_length=256)
    user_filter: Optional[str] = Field(default=None, max_length=200)
    starttls: Optional[bool] = None
    verify_tls: Optional[bool] = None
    test_username: str = Field(default="", max_length=64)


class SslBumpUpdate(BaseModel):
    enabled: bool = False
    ca_cn: str = Field(default="FW Internal Inspection CA", min_length=2, max_length=64)
    ca_org: str = Field(default="FW Appliance", min_length=2, max_length=64)
    ca_days: int = Field(default=3650, ge=30, le=7300)
    bump_categories: list[str] = Field(default_factory=list, max_length=32)
    bump_domains: list[str] = Field(default_factory=list, max_length=200)
    splice_bypass_domains: list[str] = Field(default_factory=list, max_length=200)
    sslproxy_cert_error_deny: bool = True
    ssl_db_mb: int = Field(default=16, ge=4, le=128)

    @field_validator("bump_domains", "splice_bypass_domains")
    @classmethod
    def check_domains(cls, values: list[str]) -> list[str]:
        return normalize_domain_list(values)

    @field_validator("bump_categories")
    @classmethod
    def check_cats(cls, values: list[str]) -> list[str]:
        out: list[str] = []
        for c in values:
            s = (c or "").strip().lower()
            if not s:
                continue
            if not PROXY_CAT_RE.match(s):
                raise ValueError(f"Categoria inválida: '{c}'")
            out.append(s)
        return list(dict.fromkeys(out))


class SslCaGenerateRequest(BaseModel):
    common_name: str = Field(default="FW Internal Inspection CA", min_length=2, max_length=64)
    organization: str = Field(default="FW Appliance", min_length=2, max_length=64)
    days: int = Field(default=3650, ge=30, le=7300)
    force: bool = False

