"""Automated Security Posture Score & hardening checklist (0-100)."""

from __future__ import annotations

from typing import Any

from .auth import is_using_default_password
from .config import Settings


def compute_security_posture(
    settings: Settings,
    fw_overview: dict[str, Any],
    ips_status: dict[str, Any],
    ac_status: dict[str, Any],
    proxy_status: dict[str, Any],
    alerts_cfg: dict[str, Any],
    vpn_status: dict[str, Any],
    ids_engines_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(
        check_id: str,
        title: str,
        description: str,
        passed: bool,
        weight: int,
        fix_view: str,
        category: str = "Segurança",
    ) -> None:
        checks.append({
            "id": check_id,
            "title": title,
            "description": description,
            "passed": bool(passed),
            "weight": weight,
            "earned": weight if passed else 0,
            "fix_view": fix_view,
            "category": category,
        })

    # 1. Non-default admin password
    pw_ok = not is_using_default_password(settings)
    add(
        "admin_password",
        "Senha administrativa alterada",
        "Substitua a senha padrão por uma senha forte com hash PBKDF2.",
        pw_ok,
        15,
        "system",
        "Acesso",
    )

    # 2. HTTPS / TLS on panel
    add(
        "panel_tls",
        "HTTPS ativo no painel web",
        "Defina FIREWALL_TLS=1 em /etc/fw/fw.env para criptografar a gerência.",
        bool(settings.tls_enabled),
        10,
        "system",
        "Acesso",
    )

    ips_cfg = ips_status.get("config", {})
    ips_on = bool(ips_cfg.get("enabled"))
    ids_cfg = (ids_engines_status or {}).get("config", {})
    suri_on = bool(ids_cfg.get("suricata_enabled"))
    suri_mode = str(ids_cfg.get("suricata_mode") or "ids")
    any_ids_on = ips_on or suri_on

    # 3. IPS / Suricata IDS/IPS engine active
    ids_label = (
        f"Proteção ativa (IPS/nftables sets{' + ' if ips_on else ''}{'Suricata ' + suri_mode.upper() if suri_on else ''})."
        if any_ids_on
        else "Proteção em tempo real via nftables sets O(1) ou Suricata IDS/IPS."
    )
    add(
        "ips_enabled",
        "Motor IPS / Suricata ativo",
        ids_label,
        any_ids_on,
        15,
        "ids" if (not ips_on and suri_on) else "ips",
        "IPS",
    )

    # 4. Anti-Scan & Anti-SYN flood
    anti_ok = ips_on and bool(ips_cfg.get("anti_scan_enabled")) and bool(ips_cfg.get("anti_syn_flood_enabled"))
    add(
        "ips_flood_scan",
        "Anti Port-Scan & Anti SYN-Flood",
        "Limita rajadas SYN/ICMP e descarta varreduras NULL/XMAS/FIN.",
        anti_ok,
        10,
        "ips",
        "IPS",
    )

    # 5. Threat Intelligence feeds
    feeds_ok = ips_on and (bool(ips_cfg.get("enabled_feeds")) or bool(ips_cfg.get("custom_feed_urls")))
    add(
        "ips_feeds",
        "Feeds de reputação de IP ativos",
        "Bloqueia redes maliciosas conhecidas (Spamhaus, Feodo, FireHOL).",
        feeds_ok,
        10,
        "ips",
        "IPS",
    )

    # 6. Default INPUT policy hardened
    chains = fw_overview.get("tables", {}).get("filter", {}).get("chains", [])
    input_chain = next((c for c in chains if c.get("name") == "INPUT"), {})
    fwd_chain = next((c for c in chains if c.get("name") == "FORWARD"), {})
    add(
        "policy_input",
        "Política INPUT restritiva (DROP)",
        "Bloqueia conexões não autorizadas direcionadas ao firewall.",
        input_chain.get("policy") == "DROP",
        10,
        "rules",
        "Firewall",
    )

    # 7. Default FORWARD policy hardened
    add(
        "policy_forward",
        "Política FORWARD controlada (DROP)",
        "Apenas tráfego explicitamente permitido atravessa o roteador.",
        fwd_chain.get("policy") == "DROP",
        5,
        "rules",
        "Firewall",
    )

    # 8. Web/Access control active
    web_ok = bool(
        ac_status.get("enabled")
        or ac_status.get("dns_filter_enabled")
        or proxy_status.get("enabled")
    )
    add(
        "web_control",
        "Controle de acesso / filtro web ativo",
        "Ative Portal Cativo, Whitelist MAC, Filtro DNS ou Proxy SNI.",
        web_ok,
        10,
        "proxy",
        "Web",
    )

    # 9. Watchdog enabled
    add(
        "watchdog",
        "Watchdog de serviços ativo",
        "Monitoramento e auto-recuperação de Squid e dnsmasq.",
        bool(alerts_cfg.get("watchdog_enabled", True)),
        5,
        "system",
        "Operação",
    )

    # 10. Rules saved persistently & clean
    saved_ok = settings.rules_file.exists() and not fw_overview.get("dirty", False)
    add(
        "rules_persisted",
        "Regras sincronizadas e persistidas",
        "Garante que /etc/fw/rules.nft reflete o estado ativo após reboot.",
        saved_ok,
        10,
        "backup",
        "Operação",
    )

    score = sum(c["earned"] for c in checks)
    max_score = sum(c["weight"] for c in checks)
    if score >= 85:
        grade, label = "A", "Excelente"
    elif score >= 70:
        grade, label = "B", "Bom"
    elif score >= 50:
        grade, label = "C", "Moderado"
    elif score >= 30:
        grade, label = "D", "Atenção"
    else:
        grade, label = "F", "Crítico"

    return {
        "score": score,
        "max_score": max_score,
        "grade": grade,
        "label": label,
        "passed_count": sum(1 for c in checks if c["passed"]),
        "total_checks": len(checks),
        "vpn_active": bool(vpn_status.get("config", {}).get("enabled")),
        "suricata_active": suri_on,
        "suricata_mode": suri_mode if suri_on else "off",
        "checks": checks,
    }
