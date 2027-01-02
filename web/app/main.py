"""FastAPI application for FW (IPTables Web Firewall)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .access_control_manager import AccessControlError, AccessControlManager
from .auth import (
    AuthError,
    LoginThrottle,
    SESSION_COOKIE_NAME,
    change_admin_password,
    create_token,
    extract_token_from_request,
    get_effective_admin_user,
    is_using_default_password,
    make_auth_dependency,
    verify_credentials,
    verify_token,
)
from .backup_manager import BackupError, BackupManager
from .config import Settings, load_settings
from .dhcp_manager import DhcpError, DhcpHostManager
from .ips_manager import IpsError, IpsManager
from .nftables_manager import NftablesError, NftablesManager
from .models import (
    AccessControlSettingsUpdate,
    AlertSettingsUpdate,
    AllowedMacCreate,
    ChainCreate,
    CrowdSecDecisionCreate,
    CrowdSecSettingsUpdate,
    DhcpPoolsUpdateRequest,
    DhcpReservation,
    DiagRequest,
    FlushRequest,
    FullBackupImportRequest,
    HostBlockRequest,
    IdsCustomRuleCreate,
    IdsEngineSettingsUpdate,
    IpForwardUpdate,
    IpsBanCreate,
    IpsSettingsUpdate,
    LoginRequest,
    MasqueradeCreate,
    NetworkObjectCreate,
    NftSetElementRequest,
    NgfwL7Update,
    PacketCaptureRequest,
    PasswordChangeRequest,
    PolicyUpdate,
    PortForwardCreate,
    PortalLoginRequest,
    PresetApplyRequest,
    ProxyCategoryUpdate,
    ProxyGroupCreate,
    ProxySettingsUpdate,
    ProxyUserCreate,
    NdpiScanRequest,
    NdpiSettingsUpdate,
    QosRuleCreate,
    QosSettingsUpdate,
    RawRestoreRequest,
    RuleCreate,
    RuleMoveRequest,
    SnapshotCreate,
    SoarSettingsUpdate,
    SoarSimulateRequest,
    StaticRouteCreate,
    VlanCreate,
    VpnPeerCreate,
    VpnSettingsUpdate,
    XdpDetachRequest,
    XdpSettingsUpdate,
    ZeekSiemSettingsUpdate,
    ZonesApplyRequest,
    SslBumpUpdate,
    SslCaGenerateRequest,
    ZtnaLdapTestRequest,
    ZtnaLdapUpdate,
)
from .crowdsec_manager import CrowdSecError, CrowdSecManager
from .engine_client import EngineClient
from .ids_engine_manager import IdsEngineError, IdsEngineManager, export_alerts_csv
from .metrics_exporter import PROMETHEUS_CONTENT_TYPE, is_metrics_authorized, render_prometheus_metrics
from .ndpi_manager import NdpiManager
from .network_manager import NetworkError, NetworkManager
from .ngfw_l7_manager import NgfwL7Error, NgfwL7Manager
from .objects_manager import ObjectsError, ObjectsManager
from .packages_manager import PackagesError, PackagesManager
from .packet_capture import run_packet_capture
from .proxy_manager import ProxyError, ProxyManager
from .qos_manager import QosError, QosManager
from .security_score import compute_security_posture
from .soar_engine import SoarEngine
from .system_monitor import SystemMonitor
from .traffic_monitor import InterfaceTrafficMonitor
from .vlan_manager import VlanError, VlanManager
from .vpn_manager import VpnError, VpnManager
from .xdp_manager import XdpError, XdpManager
from .zeek_siem_manager import ZeekSiemError, ZeekSiemManager
from .zones_manager import ZonesManager
from .ztna_manager import ZtnaError, ZtnaManager

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(
    settings: Optional[Settings] = None,
    iptables_manager: Optional[NftablesManager] = None,
    nftables_manager: Optional[NftablesManager] = None,
    network_manager: Optional[NetworkManager] = None,
    zones_manager: Optional[ZonesManager] = None,
    vlan_manager: Optional[VlanManager] = None,
    dhcp_manager: Optional[DhcpHostManager] = None,
    proxy_manager: Optional[ProxyManager] = None,
    traffic_monitor: Optional[InterfaceTrafficMonitor] = None,
    access_control_manager: Optional[AccessControlManager] = None,
    ips_manager: Optional[IpsManager] = None,
    qos_manager: Optional[QosManager] = None,
    vpn_manager: Optional[VpnManager] = None,
    system_monitor: Optional[SystemMonitor] = None,
    engine_client: Optional[EngineClient] = None,
) -> FastAPI:
    injected_fw = nftables_manager or iptables_manager
    cfg = settings or load_settings()
    resolved_mode = "rpc" if engine_client is not None else ("direct" if injected_fw is not None else cfg.resolve_engine_mode())
    eng: Optional[EngineClient] = engine_client
    if eng is None and injected_fw is None and resolved_mode == "rpc":
        eng = EngineClient(cfg.engine_socket_path)
    net = network_manager or NetworkManager(cfg, engine_client=eng)
    fw = injected_fw or NftablesManager(cfg, net, engine_client=eng)
    zones = zones_manager or ZonesManager(cfg, net, fw)
    vlans = vlan_manager or VlanManager(cfg, net, fw, zones)
    dhcp = dhcp_manager or DhcpHostManager(cfg, net, fw, zones, vlans)
    proxy = proxy_manager or ProxyManager(cfg, net, fw, zones, vlans, dhcp_manager=dhcp)
    traffic = traffic_monitor or InterfaceTrafficMonitor(net, zones, vlans, engine_client=eng)
    access_control = access_control_manager or AccessControlManager(cfg, net, fw, zones, vlans, dhcp, proxy)
    proxy.access_control = access_control
    vpn = vpn_manager or VpnManager(cfg, fw, zones)
    sys_mon = system_monitor or SystemMonitor(
        cfg,
        fw,
        proxy_manager=proxy,
        dhcp_manager=dhcp,
        access_control_manager=access_control,
        vpn_manager=vpn,
        traffic_monitor=traffic,
        engine_client=eng,
    )
    ips = ips_manager or IpsManager(cfg, net, fw, zones, alert_callback=sys_mon.dispatch_alert)
    ids_engines = IdsEngineManager(cfg, fw, zones_manager=zones, ips_manager=ips, alert_callback=sys_mon.dispatch_alert)
    sys_mon.ids_engines = ids_engines  # type: ignore[attr-defined]
    ngfw_l7 = NgfwL7Manager(cfg, fw)
    crowdsec_mgr = CrowdSecManager(cfg, fw)
    zeek_siem = ZeekSiemManager(cfg, fw, zones_manager=zones)
    xdp_mgr = XdpManager(cfg, fw, zones_manager=zones, ips_manager=ips, crowdsec_manager=crowdsec_mgr)
    soar_mgr = SoarEngine(cfg, fw)
    ndpi_mgr = NdpiManager(cfg, fw, zones_manager=zones)
    ztna_mgr = ZtnaManager(cfg, fw, proxy_manager=proxy)
    proxy.ztna = ztna_mgr
    ips.xdp_manager = xdp_mgr  # type: ignore[attr-defined]
    crowdsec_mgr.xdp_manager = xdp_mgr  # type: ignore[attr-defined]
    qos = qos_manager or QosManager(cfg, fw, zones)
    backup = BackupManager(cfg, fw)
    objects_mgr = ObjectsManager(cfg, fw)
    packages_mgr = PackagesManager(cfg, fw, engine_client=eng)
    zones.alert_callback = sys_mon.dispatch_alert
    login_throttle = LoginThrottle(
        max_attempts=cfg.login_max_attempts,
        window_seconds=300,
        lockout_seconds=cfg.login_lockout_seconds,
    )
    require_user = make_auth_dependency(cfg)

    app = FastAPI(
        title="FW",
        version="8.0.0",
        description="Appliance NGFW Enterprise de Alta Performance (v8.0: nftables + Split-Privilege + eBPF/XDP + SOAR + nDPI DPI + ZTNA LDAP/AD + SSL Bump).",
    )

    app.state.settings = cfg
    app.state.engine_client = eng
    app.state.engine_mode = resolved_mode
    app.state.objects = objects_mgr
    app.state.packages = packages_mgr
    app.state.ids_engines = ids_engines
    app.state.ngfw_l7 = ngfw_l7
    app.state.crowdsec = crowdsec_mgr
    app.state.xdp = xdp_mgr
    app.state.soar = soar_mgr
    app.state.ndpi = ndpi_mgr
    app.state.ztna = ztna_mgr
    app.state.zeek_siem = zeek_siem
    app.state.network = net
    app.state.firewall = fw
    app.state.zones = zones
    app.state.vlans = vlans
    app.state.dhcp = dhcp
    app.state.proxy = proxy
    app.state.traffic = traffic
    app.state.access_control = access_control
    app.state.ips = ips
    app.state.qos = qos
    app.state.vpn = vpn
    app.state.system_monitor = sys_mon
    app.state.backup = backup
    app.state.login_throttle = login_throttle

    # Start background Dual-WAN failover watcher if previously enabled in persisted config
    try:
        saved_zones = zones.load_config()
        if saved_zones.get("failover", {}).get("enabled"):
            zones.start_failover_monitor()
    except Exception:
        pass

    # Start lightweight background telemetry & portal expiry watchers (only in direct mode;
    # in rpc mode the privileged fw-engine owns Ring-Buffer sampling, SQLite flush & Watchdog)
    if dhcp_manager is None and injected_fw is None and eng is None:
        try:
            dhcp.start_traffic_monitor(interval=5)
        except Exception:
            pass
    if traffic_monitor is None and network_manager is None and eng is None:
        try:
            traffic.start()
        except Exception:
            pass
    if access_control_manager is None and injected_fw is None:
        try:
            ac_cfg = access_control.load_config()
            if ac_cfg.get("enabled") or ac_cfg.get("dns_filter_enabled"):
                access_control.sync_firewall(ac_cfg)
            access_control.start_expiry_monitor(interval=30)
        except Exception:
            pass
    if proxy_manager is None and injected_fw is None:
        try:
            p_cfg = proxy.load_config()
            if p_cfg.get("enabled") and p_cfg.get("transparent_mode"):
                proxy.sync_transparent_identities()
        except Exception:
            pass
    if ips_manager is None and injected_fw is None:
        try:
            i_cfg = ips.load_config()
            if i_cfg.get("enabled"):
                ips.sync_firewall(i_cfg)
            ips.start_background_tasks()
        except Exception:
            pass
    if system_monitor is None and injected_fw is None and eng is None:
        try:
            sys_mon.start()
        except Exception:
            pass

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # Security headers, CSRF Origin validation, and Captive Portal redirect middleware
    @app.middleware("http")
    async def security_and_portal_middleware(request: Request, call_next):
        path = request.url.path or "/"
        # Reject cross-origin mutating requests when Origin header is explicitly provided
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and path.startswith("/api/"):
            origin = request.headers.get("origin")
            if origin and not request.headers.get("authorization", "").startswith("Bearer "):
                origin_host = (urlparse(origin).netloc or "").lower()
                req_netloc = (request.headers.get("host") or "").lower()
                if origin_host and req_netloc and origin_host != req_netloc:
                    return PlainTextResponse("Origem cross-site bloqueada.", status_code=403)

        if not path.startswith(("/api/", "/static/", "/portal", "/wpad.dat", "/proxy.pac", "/metrics")):
            req_host = (request.headers.get("host") or "").split(":", 1)[0].strip().lower()
            if req_host and req_host != "testserver":
                ac_cfg = access_control.load_config()
                if ac_cfg.get("enabled") and req_host not in access_control.get_firewall_local_ips():
                    client_ip = request.client.host if request.client else ""
                    portal_ip = access_control.get_preferred_portal_ip(client_ip)
                    return RedirectResponse(
                        url=f"http://{portal_ip}:{cfg.port}/portal",
                        status_code=status.HTTP_302_FOUND,
                    )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if path == "/" or path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        return response

    # --- Frontend, Captive Portal, PAC/WPAD & Health ---

    @app.get("/", include_in_schema=False)
    def index():
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            return PlainTextResponse("Interface web não encontrada.", status_code=404)
        return FileResponse(index_file, headers={"Cache-Control": "no-cache, must-revalidate"})

    @app.get("/portal", include_in_schema=False)
    def captive_portal_page(request: Request):
        client_ip = request.client.host if request.client else ""
        return HTMLResponse(
            access_control.render_portal_html(client_ip),
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.get("/portal/status")
    def captive_portal_status(request: Request):
        client_ip = request.client.host if request.client else ""
        return access_control.get_client_portal_state(client_ip)

    @app.post("/portal/login")
    def captive_portal_login(body: PortalLoginRequest, request: Request):
        client_ip = request.client.host if request.client else "unknown"
        throttle_key = f"portal:{client_ip}"
        allowed, retry_after = login_throttle.check(throttle_key)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Muitas tentativas inválidas. Aguarde {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
        try:
            res = access_control.portal_login(client_ip, body.username, body.password)
            login_throttle.record_success(throttle_key)
            return res
        except (AccessControlError, NftablesError) as exc:
            locked, lock_secs = login_throttle.record_failure(throttle_key)
            if locked:
                raise HTTPException(
                    status_code=429,
                    detail=f"Bloqueado temporariamente por tentativas inválidas ({lock_secs}s).",
                    headers={"Retry-After": str(lock_secs)},
                ) from exc
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @app.post("/portal/logout")
    def captive_portal_logout(request: Request):
        client_ip = request.client.host if request.client else ""
        return access_control.portal_logout(client_ip)

    @app.get("/proxy.pac", include_in_schema=False)
    def proxy_pac(request: Request):
        host = request.headers.get("host", "10.10.20.1")
        return PlainTextResponse(
            proxy.render_pac_file(host, respect_enabled=False),
            media_type="application/x-ns-proxy-autoconfig",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.get("/wpad.dat", include_in_schema=False)
    def wpad_dat(request: Request):
        host = request.headers.get("host", "10.10.20.1")
        return PlainTextResponse(
            proxy.render_pac_file(host, respect_enabled=True),
            media_type="application/x-ns-proxy-autoconfig",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.get("/api/health")
    def health():
        engine_up = True if eng is None else eng.is_available()
        return {
            "status": "ok",
            "version": "3.0.0",
            "fw_version": "8.0.0",
            "engine_mode": resolved_mode,
            "engine_up": engine_up,
            "hostname": net.get_hostname(),
        }

    # --- Authentication & Hardening ---

    @app.get("/api/auth/me")
    def auth_me(request: Request):
        token = extract_token_from_request(request)
        user = verify_token(token or "", cfg)
        if not user:
            return {"authenticated": False}
        return {
            "authenticated": True,
            "username": user,
            "effective_admin_user": get_effective_admin_user(cfg),
            "using_default_password": is_using_default_password(cfg),
            "tls_enabled": cfg.tls_enabled,
            "rollback_timeout_seconds": cfg.rollback_timeout_seconds,
            "panel_port": cfg.port,
        }

    @app.post("/api/auth/login")
    def login(body: LoginRequest, request: Request, response: Response):
        client_ip = request.client.host if request.client else "unknown"
        throttle_key = f"admin:{client_ip}"
        allowed, retry_after = login_throttle.check(throttle_key)
        if not allowed:
            fw.log_audit(body.username, "login_locked", f"IP {client_ip} bloqueado ({retry_after}s)", status="denied")
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Muitas tentativas inválidas. Aguarde {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

        if not verify_credentials(body.username, body.password, cfg):
            newly_locked, lock_secs = login_throttle.record_failure(throttle_key)
            fw.log_audit(body.username, "login_failed", f"Credenciais inválidas ({client_ip})", status="denied")
            if newly_locked:
                if client_ip not in ("unknown", "testclient"):
                    ips.auto_ban_if_enabled(client_ip, "Brute-force no login do painel FW", source="login_bruteforce")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Conta bloqueada temporariamente por {lock_secs}s após múltiplas falhas.",
                    headers={"Retry-After": str(lock_secs)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Usuário ou senha inválidos.",
            )

        login_throttle.record_success(throttle_key)
        token = create_token(body.username, cfg)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            secure=cfg.tls_enabled,
            samesite="lax",
            max_age=cfg.session_ttl_seconds,
        )
        fw.log_audit(body.username, "login", f"Sessão iniciada ({client_ip})")
        return {
            "authenticated": True,
            "username": body.username,
            "token": token,
            "using_default_password": is_using_default_password(cfg),
        }

    @app.post("/api/auth/change-password")
    def change_password(body: PasswordChangeRequest, response: Response, user: str = require_user):
        try:
            updated = change_admin_password(
                current_password=body.current_password,
                new_password=body.new_password,
                settings=cfg,
                new_username=body.new_username,
            )
        except AuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        new_token = create_token(updated["username"], cfg)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=new_token,
            httponly=True,
            secure=cfg.tls_enabled,
            samesite="lax",
            max_age=cfg.session_ttl_seconds,
        )
        fw.log_audit(user, "password_changed", f"Credenciais atualizadas (usuário '{updated['username']}', sessões antigas revogadas)")
        return {
            "ok": True,
            "username": updated["username"],
            "token": new_token,
            "using_default_password": False,
        }

    @app.post("/api/auth/logout")
    def logout(response: Response):
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"authenticated": False}

    # --- Overview & Rules ---

    @app.get("/api/overview")
    def overview(user: str = require_user):
        try:
            ips_st = ips.get_status()
            vpn_st = vpn.get_status()
            return {
                "firewall": fw.get_overview(),
                "system": net.get_system_info(),
                "health": sys_mon.get_health(),
                "ips_summary": {
                    "enabled": ips_st["config"].get("enabled", False),
                    "banned_count": ips_st["totals"]["banned_count"],
                    "drops_total": ips_st["totals"]["drops"]["total"],
                },
                "vpn_summary": {
                    "enabled": vpn_st["config"].get("enabled", False),
                    "total_peers": len(vpn_st["peers"]),
                    "connected_peers": vpn_st["connected_peers"],
                },
                "interfaces": net.get_interfaces(),
                "zones": zones.get_zones_status(),
                "recent_audit": fw.get_audit_log(limit=12),
            }
        except (NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    # --- Real-time WAN & NIC Telemetry Dashboard (PRTG-style) ---

    @app.get("/api/traffic/interfaces")
    def get_interface_traffic(
        window: int = Query(default=300, ge=60, le=1800),
        user: str = require_user,
    ):
        try:
            return traffic.get_dashboard_data(window_seconds=window)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/traffic/interfaces/reset")
    def reset_interface_traffic(user: str = require_user):
        try:
            traffic.reset()
            fw.log_audit(user, "traffic_monitor_reset", "Histórico de tráfego WAN e placas zerado")
            return traffic.get_dashboard_data(window_seconds=300)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    # --- 4-Port Zones (WAN1, WAN2, LAN, LAN_BACKUP) & Dual-WAN Failover ---

    @app.get("/api/zones")
    def get_zones(user: str = require_user):
        try:
            return zones.get_zones_status()
        except NetworkError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/zones/autodetect")
    def autodetect_zones(user: str = require_user):
        try:
            detected = zones.auto_detect_config()
            return {
                **detected,
                "available_interfaces": zones._detect_candidate_interfaces(),
            }
        except NetworkError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/zones")
    def apply_zones(body: ZonesApplyRequest, user: str = require_user):
        try:
            return zones.apply_zones(body, actor=user)
        except (NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/zones/failover/check")
    def check_failover(
        apply_switch: bool = Query(default=False),
        user: str = require_user,
    ):
        try:
            return zones.check_wans_once(apply_failover_switch=apply_switch)
        except NetworkError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    # --- 802.1Q VLANs ---

    @app.get("/api/vlans")
    def list_vlans(user: str = require_user):
        try:
            return vlans.list_status()
        except NetworkError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/vlans", status_code=status.HTTP_201_CREATED)
    def create_vlan(body: VlanCreate, user: str = require_user):
        try:
            return vlans.create_vlan(body, actor=user)
        except (VlanError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/vlans/{ifname}")
    def delete_vlan(ifname: str, user: str = require_user):
        try:
            return vlans.delete_vlan(ifname, actor=user)
        except (VlanError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/vlans/sync-rules")
    def sync_vlan_rules(user: str = require_user):
        try:
            cmds = vlans.sync_firewall_rules(actor=user)
            return {"commands": cmds, "count": len(cmds)}
        except (VlanError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- DHCP Server (dnsmasq) & Local Host Monitoring ---

    @app.get("/api/dhcp")
    def get_dhcp(user: str = require_user):
        try:
            return dhcp.get_dhcp_status()
        except (DhcpError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/dhcp/pools")
    def update_dhcp_pools(body: DhcpPoolsUpdateRequest, user: str = require_user):
        try:
            return dhcp.update_pools(body, actor=user)
        except (DhcpError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/dhcp/reservations", status_code=status.HTTP_201_CREATED)
    def add_dhcp_reservation(body: DhcpReservation, user: str = require_user):
        try:
            return dhcp.upsert_reservation(body, actor=user)
        except (DhcpError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/dhcp/reservations/{mac}")
    def remove_dhcp_reservation(mac: str, user: str = require_user):
        try:
            return dhcp.delete_reservation(mac, actor=user)
        except (DhcpError, NetworkError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/hosts")
    def list_hosts(user: str = require_user):
        try:
            return dhcp.list_hosts()
        except (DhcpError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/hosts/scan")
    def scan_hosts(user: str = require_user):
        try:
            return dhcp.scan_hosts(actor=user)
        except (DhcpError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/hosts/traffic/reset")
    def reset_host_traffic(user: str = require_user):
        try:
            return dhcp.reset_host_traffic(actor=user)
        except (DhcpError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/hosts/{ip}/block")
    def block_host(
        ip: str,
        body: Optional[HostBlockRequest] = None,
        user: str = require_user,
    ):
        try:
            reason = body.reason if body else None
            return dhcp.block_host(ip, reason=reason, actor=user)
        except (DhcpError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/hosts/{ip}/block")
    def unblock_host(ip: str, user: str = require_user):
        try:
            return dhcp.unblock_host(ip, actor=user)
        except (DhcpError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Authenticated Proxy (Squid) & Web Filter ---

    @app.get("/api/proxy")
    def get_proxy(user: str = require_user):
        try:
            return proxy.get_status()
        except (ProxyError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/proxy/settings")
    def update_proxy_settings(body: ProxySettingsUpdate, user: str = require_user):
        try:
            return proxy.update_settings(body, actor=user)
        except (ProxyError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/proxy/categories")
    def upsert_proxy_category(body: ProxyCategoryUpdate, user: str = require_user):
        try:
            return proxy.upsert_category(body, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/categories/{cat_id}")
    def delete_proxy_category(cat_id: str, user: str = require_user):
        try:
            return proxy.delete_category(cat_id, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/proxy/groups")
    def upsert_proxy_group(body: ProxyGroupCreate, user: str = require_user):
        try:
            return proxy.upsert_group(body, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/groups/{name}")
    def delete_proxy_group(name: str, user: str = require_user):
        try:
            return proxy.delete_group(name, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/proxy/users", status_code=status.HTTP_201_CREATED)
    def upsert_proxy_user(body: ProxyUserCreate, user: str = require_user):
        try:
            return proxy.upsert_user(body, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/users/{username}")
    def delete_proxy_user(username: str, user: str = require_user):
        try:
            return proxy.delete_user(username, actor=user)
        except (ProxyError, NftablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/proxy/logs")
    def get_proxy_logs(limit: int = Query(default=120, ge=1, le=500), user: str = require_user):
        return proxy.get_access_logs(limit=limit)

    @app.post("/api/proxy/test")
    def test_proxy(user: str = require_user):
        return proxy.test_proxy()

    # --- Zero-Config Access Control (MAC Whitelist + Captive Portal + DNS Filter) ---

    @app.get("/api/access-control")
    def get_access_control(user: str = require_user):
        try:
            return access_control.get_status()
        except (AccessControlError, NetworkError) as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/access-control/settings")
    def update_access_control_settings(body: AccessControlSettingsUpdate, user: str = require_user):
        try:
            return access_control.update_settings(body, actor=user)
        except (AccessControlError, NftablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/access-control/macs", status_code=status.HTTP_201_CREATED)
    def upsert_allowed_mac(body: AllowedMacCreate, user: str = require_user):
        try:
            return access_control.upsert_allowed_mac(body, actor=user)
        except (AccessControlError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/access-control/macs/{mac}")
    def delete_allowed_mac(mac: str, user: str = require_user):
        try:
            return access_control.delete_allowed_mac(mac, actor=user)
        except (AccessControlError, NftablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/api/access-control/sessions/{ip}")
    def disconnect_portal_session(ip: str, user: str = require_user):
        try:
            return access_control.disconnect_session(ip, actor=user)
        except (AccessControlError, NftablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/tables/{table}")
    def get_table(table: str, user: str = require_user):
        try:
            return fw.list_table(table)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/rules", status_code=status.HTTP_201_CREATED)
    def add_rule(body: RuleCreate, user: str = require_user):
        try:
            return fw.add_rule(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/rules/{table}/{chain}/{rule_num}")
    def delete_rule(
        table: str,
        chain: str,
        rule_num: int,
        safe_mode: bool = Query(default=False),
        user: str = require_user,
    ):
        try:
            return fw.delete_rule(table, chain, rule_num, actor=user, safe_mode=safe_mode)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/rules/move")
    def move_rule(body: RuleMoveRequest, user: str = require_user):
        try:
            return fw.move_rule(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/counters/zero")
    def zero_counters(
        table: str = Query(default="filter"),
        chain: Optional[str] = Query(default=None),
        user: str = require_user,
    ):
        try:
            fw.zero_counters(table, chain, actor=user)
            return {"ok": True}
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put("/api/policies")
    def update_policy(body: PolicyUpdate, user: str = require_user):
        try:
            return fw.set_policy(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/chains", status_code=status.HTTP_201_CREATED)
    def create_chain(body: ChainCreate, user: str = require_user):
        try:
            fw.create_chain(body.table, body.name, actor=user)
            return {"created": body.name, "table": body.table}
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/chains/{table}/{name}")
    def delete_chain(table: str, name: str, user: str = require_user):
        try:
            fw.delete_chain(table, name, actor=user)
            return {"deleted": name, "table": table}
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/flush")
    def flush_rules(body: FlushRequest, user: str = require_user):
        try:
            return fw.flush(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- NAT Wizards ---

    @app.post("/api/nat/port-forward", status_code=status.HTTP_201_CREATED)
    def create_port_forward(body: PortForwardCreate, user: str = require_user):
        try:
            return fw.add_port_forward(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/nat/masquerade", status_code=status.HTTP_201_CREATED)
    def create_masquerade(body: MasqueradeCreate, user: str = require_user):
        try:
            return fw.add_masquerade(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Security Presets ---

    @app.get("/api/presets")
    def get_presets(user: str = require_user):
        return {"presets": fw.list_presets()}

    @app.post("/api/presets/apply")
    def apply_preset(body: PresetApplyRequest, user: str = require_user):
        try:
            return fw.apply_preset(body, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Safe Mode Rollback ---

    @app.get("/api/rollback/status")
    def rollback_status(user: str = require_user):
        return fw.get_rollback_status()

    @app.post("/api/rollback/confirm")
    def rollback_confirm(user: str = require_user):
        return fw.confirm_rollback(actor=user)

    @app.post("/api/rollback/revert")
    def rollback_revert(user: str = require_user):
        try:
            return fw.revert_rollback(actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Persistence, Snapshots & Export/Import ---

    @app.post("/api/save")
    def save_rules(user: str = require_user):
        try:
            return fw.save_persistent(actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/export")
    def export_rules(user: str = require_user):
        try:
            return {"content": fw.export_rules()}
        except NftablesError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/restore")
    def restore_rules(body: RawRestoreRequest, user: str = require_user):
        try:
            return fw.restore_raw(
                content=body.content,
                dry_run=body.dry_run,
                safe_mode=body.safe_mode,
                actor=user,
            )
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/snapshots")
    def list_snapshots(user: str = require_user):
        return {"snapshots": fw.list_snapshots()}

    @app.post("/api/snapshots", status_code=status.HTTP_201_CREATED)
    def create_snapshot(body: SnapshotCreate, user: str = require_user):
        try:
            return fw.create_snapshot(body.name, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/snapshots/{name}/restore")
    def restore_snapshot(
        name: str,
        safe_mode: bool = Query(default=True),
        user: str = require_user,
    ):
        try:
            return fw.restore_snapshot(name, safe_mode=safe_mode, actor=user)
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/snapshots/{name}")
    def delete_snapshot(name: str, user: str = require_user):
        try:
            fw.delete_snapshot(name, actor=user)
            return {"deleted": name}
        except NftablesError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Network, Routes, IP Forwarding, Conntrack ---

    @app.get("/api/network")
    def get_network(user: str = require_user):
        try:
            return {
                "system": net.get_system_info(),
                "interfaces": net.get_interfaces(),
                "routes": net.get_routes(),
                "connections": net.get_connections(),
            }
        except NetworkError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/network/ip-forward")
    def toggle_ip_forward(body: IpForwardUpdate, user: str = require_user):
        try:
            state = net.set_ip_forward(body.enabled)
            fw.log_audit(user, "ip_forward", f"net.ipv4.ip_forward={int(state)}")
            return {"ip_forward": state}
        except NetworkError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/network/routes", status_code=status.HTTP_201_CREATED)
    def add_route(body: StaticRouteCreate, user: str = require_user):
        try:
            net.add_route(body)
            fw.log_audit(
                user,
                "add_route",
                f"{body.destination} via {body.gateway or '-'} dev {body.device or '-'}",
            )
            return {"routes": net.get_routes()}
        except NetworkError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/network/routes")
    def delete_route(
        destination: str = Query(...),
        gateway: Optional[str] = Query(default=None),
        device: Optional[str] = Query(default=None),
        user: str = require_user,
    ):
        try:
            net.delete_route(destination, gateway=gateway, device=device)
            fw.log_audit(user, "delete_route", f"{destination} via {gateway or '-'} dev {device or '-'}")
            return {"routes": net.get_routes()}
        except NetworkError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/network/kernel-logs")
    def get_kernel_logs(limit: int = Query(default=120, ge=1, le=500), user: str = require_user):
        return net.get_kernel_logs(limit=limit)

    # --- Audit ---

    @app.get("/api/audit")
    def get_audit(limit: int = Query(default=100, ge=1, le=500), user: str = require_user):
        return {"entries": fw.get_audit_log(limit=limit)}

    # --- IPS & Threat Defense ---

    @app.get("/api/ips")
    def get_ips(user: str = require_user):
        return ips.get_status()

    @app.put("/api/ips/settings")
    def update_ips_settings(body: IpsSettingsUpdate, user: str = require_user):
        try:
            return ips.update_settings(body, actor=user)
        except (IpsError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ips/bans", status_code=status.HTTP_201_CREATED)
    def add_ips_ban(body: IpsBanCreate, user: str = require_user):
        try:
            return ips.ban_ip(body, source="manual", actor=user)
        except (IpsError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/ips/bans/{ip:path}")
    def remove_ips_ban(ip: str, user: str = require_user):
        try:
            return ips.unban_ip(ip, actor=user)
        except (IpsError, NftablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ips/feeds/refresh")
    def refresh_ips_feeds(user: str = require_user):
        try:
            return ips.refresh_feeds_and_geoip(actor=user)
        except IpsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- QoS & Traffic Shaping ---

    @app.get("/api/qos")
    def get_qos(user: str = require_user):
        return qos.get_status()

    @app.put("/api/qos/settings")
    def update_qos_settings(body: QosSettingsUpdate, user: str = require_user):
        try:
            return qos.update_settings(body, actor=user)
        except QosError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/qos/rules", status_code=status.HTTP_201_CREATED)
    def upsert_qos_rule(body: QosRuleCreate, user: str = require_user):
        try:
            return qos.upsert_rule(body, actor=user)
        except QosError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/qos/rules/{rule_id}")
    def delete_qos_rule(rule_id: str, user: str = require_user):
        try:
            return qos.delete_rule(rule_id, actor=user)
        except QosError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- WireGuard VPN Server ---

    @app.get("/api/vpn")
    def get_vpn(user: str = require_user):
        return vpn.get_status()

    @app.put("/api/vpn/settings")
    def update_vpn_settings(body: VpnSettingsUpdate, user: str = require_user):
        try:
            return vpn.update_settings(body, actor=user)
        except VpnError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/vpn/peers", status_code=status.HTTP_201_CREATED)
    def add_vpn_peer(body: VpnPeerCreate, user: str = require_user):
        try:
            return vpn.add_peer(body, actor=user)
        except VpnError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/vpn/peers/{peer_id}/toggle")
    def toggle_vpn_peer(peer_id: str, enabled: bool = Query(...), user: str = require_user):
        try:
            return vpn.toggle_peer(peer_id, enabled=enabled, actor=user)
        except VpnError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/api/vpn/peers/{peer_id}")
    def delete_vpn_peer(peer_id: str, user: str = require_user):
        try:
            return vpn.delete_peer(peer_id, actor=user)
        except VpnError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/vpn/peers/{peer_id}/config")
    def get_vpn_peer_config(peer_id: str, user: str = require_user):
        try:
            return vpn.get_peer_bundle(peer_id)
        except VpnError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- System Health, SQLite History, Watchdog, Alerts & Diagnostics ---

    @app.get("/api/system/health")
    def get_system_health(user: str = require_user):
        return {
            **sys_mon.get_health(),
            "login_throttle": login_throttle.snapshot(),
        }

    @app.get("/api/system/history")
    def get_system_history(hours: int = Query(default=24, ge=1, le=168), user: str = require_user):
        return sys_mon.get_history(hours=hours)

    @app.get("/api/system/alerts")
    def get_system_alerts(limit: int = Query(default=60, ge=1, le=200), user: str = require_user):
        return {
            "config": sys_mon.public_config(),
            "log": sys_mon.get_alerts_log(limit=limit),
        }

    @app.put("/api/system/alerts/settings")
    def update_alert_settings(body: AlertSettingsUpdate, user: str = require_user):
        return {"config": sys_mon.update_config(body, actor=user)}

    @app.post("/api/system/alerts/test")
    def test_alerts(user: str = require_user):
        return sys_mon.dispatch_alert(
            "test",
            "Teste de Notificação FW",
            f"Alerta de teste disparado manualmente por '{user}'.",
            force=True,
        )

    @app.post("/api/system/watchdog/run")
    def run_watchdog(user: str = require_user):
        actions = sys_mon.run_watchdog_once()
        return {"actions": actions, "services": sys_mon.get_services_status()}

    @app.post("/api/system/diag")
    def run_diagnostic(body: DiagRequest, user: str = require_user):
        return sys_mon.run_diagnostic(body)

    # --- Full Appliance Backup & Restore ---

    @app.get("/api/backup/export-full")
    def export_full_backup(include_secrets: bool = Query(default=False), user: str = require_user):
        try:
            return backup.export_full(include_secrets=include_secrets, actor=user)
        except BackupError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/backup/import-full")
    def import_full_backup(body: FullBackupImportRequest, user: str = require_user):
        try:
            return backup.import_full(
                bundle=body.bundle,
                apply_firewall=body.apply_firewall,
                safe_mode=body.safe_mode,
                actor=user,
            )
        except (BackupError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v4.0: Rolling Backup History ---

    @app.get("/api/backup/history")
    def get_backup_history(user: str = require_user):
        return {"history": backup.list_history()}

    @app.post("/api/backup/history", status_code=status.HTTP_201_CREATED)
    def create_backup_revision(label: str = Query(default="manual", max_length=32), user: str = require_user):
        try:
            return backup.create_revision(label=label, actor=user)
        except BackupError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/backup/history/{filename}")
    def download_backup_revision(filename: str, user: str = require_user):
        try:
            return backup.get_revision_bundle(filename)
        except BackupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/backup/history/{filename}/restore")
    def restore_backup_revision(
        filename: str,
        apply_firewall: bool = Query(default=False),
        safe_mode: bool = Query(default=True),
        user: str = require_user,
    ):
        try:
            bundle = backup.get_revision_bundle(filename)
            return backup.import_full(bundle=bundle, apply_firewall=apply_firewall, safe_mode=safe_mode, actor=user)
        except (BackupError, NftablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/backup/history/{filename}")
    def delete_backup_revision(filename: str, user: str = require_user):
        try:
            return backup.delete_revision(filename, actor=user)
        except BackupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- v4.0: Network Objects & Service Aliases ---

    @app.get("/api/objects")
    def list_objects(user: str = require_user):
        return objects_mgr.list_status()

    @app.post("/api/objects", status_code=status.HTTP_201_CREATED)
    def upsert_object(body: NetworkObjectCreate, user: str = require_user):
        try:
            return objects_mgr.upsert_object(body, actor=user)
        except ObjectsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/objects/{obj_id}")
    def delete_object(obj_id: str, user: str = require_user):
        try:
            return objects_mgr.delete_object(obj_id, actor=user)
        except ObjectsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v4.0: Live Packet Capture (tcpdump) ---

    @app.post("/api/diagnostics/capture")
    def capture_packets(body: PacketCaptureRequest, user: str = require_user):
        fw.log_audit(user, "packet_capture", f"Captura em {body.interface} ({body.protocol}, {body.count} pkts)")
        return run_packet_capture(body, engine_client=eng, actor=user)

    # --- v4.0: Security Posture Score & Aggregated Control Center ---

    @app.get("/api/system/security-score")
    def get_security_score(user: str = require_user):
        fw_ov = fw.get_overview()
        ips_st = ips.get_status()
        ac_st = access_control.get_status()
        px_st = proxy.get_status()
        al_cfg = sys_mon.load_config()
        vpn_st = vpn.get_status()
        ids_st = ids_engines.get_status()
        return compute_security_posture(cfg, fw_ov, ips_st, ac_st, px_st, al_cfg, vpn_st, ids_st)

    @app.get("/api/control-center")
    def get_control_center(user: str = require_user):
        fw_ov = fw.get_overview()
        sys_info = net.get_system_info()
        health = sys_mon.get_health()
        z_status = zones.get_zones_status()
        ips_st = ips.get_status()
        ac_st = access_control.get_status()
        px_st = proxy.get_status()
        vpn_st = vpn.get_status()
        al_cfg = sys_mon.load_config()
        ids_st = ids_engines.get_status()
        posture = compute_security_posture(cfg, fw_ov, ips_st, ac_st, px_st, al_cfg, vpn_st, ids_st)

        try:
            top_hosts = (dhcp.list_hosts().get("hosts") or [])
            top_hosts = sorted(
                top_hosts,
                key=lambda h: (h.get("traffic", {}).get("total_bytes", 0) if isinstance(h.get("traffic"), dict) else 0),
                reverse=True,
            )[:5]
        except Exception:
            top_hosts = []

        try:
            wan_total = traffic.get_dashboard_data(window_seconds=60).get("wan_total", {})
        except Exception:
            wan_total = {}

        try:
            vlan_count = len(vlans.list_status().get("vlans", []))
        except Exception:
            vlan_count = 0

        ids_cfg = ids_st.get("config", {})
        ids_bins = ids_st.get("binaries", {})
        ids_sum = ids_st.get("alerts_summary", {})
        xdp_st = xdp_mgr.get_status()
        xdp_cfg = xdp_st.get("config") or {}
        xdp_stats = xdp_st.get("stats") or {}
        soar_st = (eng.call("soar_status", {}, timeout=3.0) if eng is not None else soar_mgr.get_status())
        soar_stats = (soar_st or {}).get("stats") or {}
        ndpi_st = ndpi_mgr.get_status()
        ndpi_cfg = ndpi_st.get("config") or {}
        ndpi_scan = ndpi_st.get("last_scan") or {}
        ztna_st = ztna_mgr.get_status()
        ztna_ldap = ztna_st.get("ldap") or {}
        ztna_sb = ztna_st.get("ssl_bump") or {}

        return {
            "firewall": fw_ov,
            "system": sys_info,
            "health": health,
            "posture": posture,
            "zones": z_status,
            "vlan_count": vlan_count,
            "wan_total": wan_total,
            "interfaces": net.get_interfaces(),
            "ips": {
                "enabled": ips_st["config"].get("enabled", False),
                "banned_count": ips_st["totals"]["banned_count"],
                "feed_entries": ips_st["totals"]["feed_entries"] + ips_st["totals"]["geoip_entries"],
                "drops": ips_st["totals"]["drops"],
            },
            "xdp": {
                "enabled": bool(xdp_cfg.get("enabled", False)),
                "active": bool(xdp_st.get("active", False)),
                "mode": xdp_cfg.get("mode", "auto"),
                "attached": xdp_stats.get("attached") or {},
                "total_drops": int(xdp_stats.get("total_drops") or 0),
                "drop_pps": int(xdp_stats.get("drop_pps") or 0),
                "map_entries": xdp_stats.get("map_entries") or {},
            },
            "soar": {
                "enabled": bool(soar_stats.get("enabled", False)),
                "dry_run": bool(soar_stats.get("dry_run", True)),
                "incidents_total": int(soar_stats.get("incidents_total") or 0),
                "quarantined_count": int(soar_stats.get("quarantined_count") or 0),
                "xdp_bans_total": int(soar_stats.get("xdp_bans_total") or 0),
            },
            "ndpi": {
                "enabled": bool(ndpi_cfg.get("enabled", False)),
                "installed": bool((ndpi_st.get("system") or {}).get("installed", False)),
                "policies_count": len(ndpi_cfg.get("policies") or []),
                "detected_count": int(ndpi_scan.get("detected_count") or 0),
                "total_flows": int(ndpi_scan.get("total_flows") or 0),
            },
            "ztna": {
                "ldap_enabled": bool(ztna_ldap.get("enabled", False)),
                "group_mappings_count": len(ztna_ldap.get("group_mappings") or []),
                "device_bindings_count": len(ztna_ldap.get("device_bindings") or []),
                "ssl_bump_enabled": bool(ztna_sb.get("enabled", False)),
                "ca_ready": bool((ztna_st.get("ca") or {}).get("exists", False)),
            },
            "ids_engines": {
                "suricata_enabled": bool(ids_cfg.get("suricata_enabled", False)),
                "suricata_mode": ids_cfg.get("suricata_mode", "ids"),
                "suricata_profile": ids_cfg.get("suricata_profile", "balanced"),
                "suricata_installed": bool(ids_bins.get("suricata_installed", False)),
                "suricata_service_state": ids_bins.get("suricata_service_state", "unavailable"),
                "has_sse42": bool(ids_bins.get("has_sse42", True)),
                "alerts_total": int(ids_sum.get("total", 0)),
                "alerts_critical": int(ids_sum.get("critical", 0)),
                "alerts_blocked": int(ids_sum.get("blocked", 0)),
                "custom_rules_count": len(ids_cfg.get("custom_rules") or []),
            },
            "access": {
                "portal_enabled": bool(ac_st.get("enabled", False)),
                "dns_filter_enabled": bool(ac_st.get("dns_filter_enabled", False)),
                "active_sessions": len(ac_st.get("sessions") or []),
                "allowed_macs": len(ac_st.get("allowed_macs") or []),
                "proxy_enabled": bool(px_st.get("enabled", False)),
                "transparent_mode": bool(px_st.get("transparent_mode", False)),
                "squid_active": bool((px_st.get("service") or {}).get("active", False)),
            },
            "vpn": {
                "enabled": vpn_st["config"].get("enabled", False),
                "total_peers": len(vpn_st["peers"]),
                "connected_peers": vpn_st["connected_peers"],
                "rx_bytes": sum(p.get("rx_bytes", 0) for p in vpn_st["peers"]),
                "tx_bytes": sum(p.get("tx_bytes", 0) for p in vpn_st["peers"]),
            },
            "qos": {
                "enabled": bool(qos.load_config().get("enabled")),
                "rules_count": len(qos.load_config().get("rules", [])),
            },
            "objects_count": objects_mgr.list_status()["total"],
            "ngfw_layers": {
                "edge_xdp": {
                    "enabled": bool(xdp_cfg.get("enabled", False)),
                    "active": bool(xdp_st.get("active", False)),
                    "attached_count": len(xdp_stats.get("attached") or {}),
                    "total_drops": int(xdp_stats.get("total_drops") or 0),
                },
                "soar": {
                    "enabled": bool(soar_stats.get("enabled", False)),
                    "incidents_total": int(soar_stats.get("incidents_total") or 0),
                    "quarantined_count": int(soar_stats.get("quarantined_count") or 0),
                },
                "ndpi_dpi": {
                    "enabled": bool(ndpi_cfg.get("enabled", False)),
                    "installed": bool((ndpi_st.get("system") or {}).get("installed", False)),
                    "detected_count": int(ndpi_scan.get("detected_count") or 0),
                },
                "ztna_sslbump": {
                    "ldap_enabled": bool(ztna_ldap.get("enabled", False)),
                    "ssl_bump_enabled": bool(ztna_sb.get("enabled", False)),
                    "ca_ready": bool((ztna_st.get("ca") or {}).get("exists", False)),
                },
                "wan_suricata": {
                    "enabled": bool(ids_cfg.get("suricata_enabled", False)),
                    "mode": ids_cfg.get("suricata_mode", "ids"),
                    "installed": bool(ids_bins.get("suricata_installed", False)),
                },
                "lan_l7_dnsbl": {
                    "enabled": bool(ngfw_l7.load_config().get("enabled", False)),
                    "blocked_apps": len(ngfw_l7.load_config().get("blocked_apps") or []),
                    "total_domains": int(ngfw_l7.get_status().get("total_blocked_domains") or 0),
                },
                "crowdsec": {
                    "enabled": bool(crowdsec_mgr.load_config().get("enabled", False)),
                    "installed": bool(crowdsec_mgr.detect().get("cscli_installed", False)),
                    "engine_state": crowdsec_mgr.detect().get("engine_state", "unavailable"),
                },
                "zeek_siem": {
                    "zeek_enabled": bool(zeek_siem.load_config().get("zeek_enabled", False)),
                    "zeek_installed": bool(zeek_siem.detect().get("zeek_installed", False)),
                    "siem_enabled": bool(zeek_siem.load_config().get("siem_enabled", False)),
                    "siem_format": zeek_siem.load_config().get("siem_format", "gelf"),
                },
            },
            "top_hosts": top_hosts,
            "recent_audit": fw.get_audit_log(limit=10),
        }

    # --- v6.0: Dedicated Suricata IDS/IPS & EVE JSON SIEM ---

    @app.get("/api/ids")
    def get_ids_engines(user: str = require_user):
        return ids_engines.get_status()

    @app.put("/api/ids/settings")
    def update_ids_engines_settings(body: IdsEngineSettingsUpdate, user: str = require_user):
        try:
            return ids_engines.update_settings(body, actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ids/reload")
    def reload_ids_suricata(user: str = require_user):
        return ids_engines.reload_suricata(actor=user)

    @app.post("/api/ids/test")
    def test_ids_engines(user: str = require_user):
        fw.log_audit(user, "suricata_test", "Validação de configuração Suricata (-T)")
        return ids_engines.test_configs()

    @app.post("/api/ids/suricata/update")
    def update_suricata_feeds(user: str = require_user):
        try:
            return ids_engines.update_suricata_rules(actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ids/alerts")
    def get_ids_alerts(
        limit: int = Query(default=150, ge=1, le=500),
        severity: int = Query(default=0, ge=0, le=3),
        action: str = Query(default="all", pattern="^(all|blocked|allowed)$"),
        search: str = Query(default="", max_length=120),
        user: str = require_user,
    ):
        return ids_engines.get_alerts(limit=limit, severity=severity, action=action, search=search)

    @app.get("/api/ids/alerts/export")
    def export_ids_alerts(
        fmt: str = Query(default="csv", pattern="^(csv|json)$"),
        severity: int = Query(default=0, ge=0, le=3),
        action: str = Query(default="all", pattern="^(all|blocked|allowed)$"),
        search: str = Query(default="", max_length=120),
        user: str = require_user,
    ):
        data = ids_engines.get_alerts(limit=500, severity=severity, action=action, search=search)
        if fmt == "csv":
            csv_text = export_alerts_csv(data["alerts"])
            return PlainTextResponse(
                csv_text,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="suricata-alerts.csv"'},
            )
        return Response(
            content=__import__("json").dumps(data, indent=2, ensure_ascii=False),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="suricata-alerts.json"'},
        )

    @app.get("/api/ids/events")
    def get_ids_events(
        event_type: str = Query(default="all", pattern="^(all|dns|http|tls)$"),
        limit: int = Query(default=120, ge=1, le=400),
        search: str = Query(default="", max_length=120),
        user: str = require_user,
    ):
        return ids_engines.get_events(event_type=event_type, limit=limit, search=search)

    @app.get("/api/ids/stats")
    def get_ids_stats(user: str = require_user):
        return ids_engines.get_stats()

    @app.post("/api/ids/rules", status_code=status.HTTP_201_CREATED)
    def add_ids_custom_rule(body: IdsCustomRuleCreate, user: str = require_user):
        try:
            return ids_engines.add_custom_rule(body.rule, actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/ids/rules/{sid}")
    def delete_ids_custom_rule(sid: int, user: str = require_user):
        try:
            return ids_engines.delete_custom_rule(sid, actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ids/suppress/{sid}")
    def suppress_ids_sid(sid: int, user: str = require_user):
        try:
            return ids_engines.suppress_sid(sid, actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/ids/suppress/{sid}")
    def unsuppress_ids_sid(sid: int, user: str = require_user):
        try:
            return ids_engines.unsuppress_sid(sid, actor=user)
        except IdsEngineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v5.1: Firewall Packages & Modules Manager ---

    @app.get("/api/packages")
    def get_packages_status(refresh: bool = Query(default=False), user: str = require_user):
        return packages_mgr.get_status(force_apt_check=refresh)

    @app.get("/api/packages/job")
    def get_packages_job(user: str = require_user):
        return packages_mgr.get_job_status()

    @app.post("/api/packages/update-index")
    def update_packages_index(user: str = require_user):
        try:
            return packages_mgr.update_index(actor=user)
        except PackagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/packages/install-missing")
    def install_missing_packages(user: str = require_user):
        try:
            return packages_mgr.install_missing(actor=user)
        except PackagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/packages/repair")
    def repair_packages_dpkg(user: str = require_user):
        try:
            return packages_mgr.repair_dpkg(actor=user)
        except PackagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/packages/{name}/install")
    def install_single_package(name: str, user: str = require_user):
        try:
            return packages_mgr.install_package(name, actor=user)
        except PackagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/packages/{name}/remove")
    def remove_single_package(name: str, user: str = require_user):
        try:
            return packages_mgr.remove_package(name, actor=user)
        except PackagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v7.0: NGFW 4-Layer Architecture (L7 App-ID/DNSBL, CrowdSec, Zeek, SIEM) ---

    @app.get("/api/ngfw/overview")
    def get_ngfw_overview(user: str = require_user):
        suri_st = ids_engines.get_status()
        l7_st = ngfw_l7.get_status()
        cs_st = crowdsec_mgr.get_status()
        zk_st = zeek_siem.get_status()
        return {
            "wan_suricata": {
                "enabled": bool(suri_st["config"].get("suricata_enabled")),
                "mode": suri_st["config"].get("suricata_mode", "ids"),
                "installed": bool(suri_st["binaries"].get("suricata_installed")),
            },
            "lan_l7": l7_st,
            "crowdsec": cs_st,
            "zeek_siem": zk_st,
        }

    @app.get("/api/ngfw/l7")
    def get_ngfw_l7(user: str = require_user):
        return ngfw_l7.get_status()

    @app.put("/api/ngfw/l7")
    def update_ngfw_l7(body: NgfwL7Update, user: str = require_user):
        try:
            return ngfw_l7.update_settings(body.model_dump(), actor=user)
        except NgfwL7Error as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ngfw/l7/refresh-feeds")
    def refresh_ngfw_dnsbl_feeds(user: str = require_user):
        try:
            return ngfw_l7.refresh_feeds(actor=user)
        except NgfwL7Error as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ngfw/crowdsec")
    def get_ngfw_crowdsec(user: str = require_user):
        return crowdsec_mgr.get_status()

    @app.put("/api/ngfw/crowdsec")
    def update_ngfw_crowdsec(body: CrowdSecSettingsUpdate, user: str = require_user):
        try:
            return crowdsec_mgr.update_settings(body.model_dump(), actor=user)
        except CrowdSecError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ngfw/crowdsec/decisions", status_code=status.HTTP_201_CREATED)
    def add_crowdsec_decision(body: CrowdSecDecisionCreate, user: str = require_user):
        try:
            return crowdsec_mgr.add_decision(body.ip, body.duration, body.reason, actor=user)
        except CrowdSecError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/ngfw/crowdsec/decisions")
    def delete_crowdsec_decision(ip: str = Query(..., min_length=3, max_length=64), user: str = require_user):
        try:
            return crowdsec_mgr.delete_decision(ip, actor=user)
        except CrowdSecError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ngfw/crowdsec/hub-update")
    def update_crowdsec_hub(user: str = require_user):
        return crowdsec_mgr.hub_update(actor=user)

    @app.get("/api/ngfw/zeek-siem")
    def get_ngfw_zeek_siem(user: str = require_user):
        return zeek_siem.get_status()

    @app.put("/api/ngfw/zeek-siem")
    def update_ngfw_zeek_siem(body: ZeekSiemSettingsUpdate, user: str = require_user):
        try:
            return zeek_siem.update_settings(body.model_dump(), actor=user)
        except ZeekSiemError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ngfw/zeek/logs")
    def get_ngfw_zeek_logs(
        log_type: str = Query(default="conn", pattern="^(conn|dns|ssl|http|notice)$"),
        limit: int = Query(default=120, ge=1, le=400),
        search: str = Query(default="", max_length=120),
        user: str = require_user,
    ):
        try:
            return zeek_siem.get_zeek_logs(log_type=log_type, limit=limit, search=search)
        except ZeekSiemError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ngfw/siem/test")
    def test_ngfw_siem(user: str = require_user):
        try:
            return zeek_siem.test_siem(actor=user)
        except ZeekSiemError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v8.0 Phase 1: Native nftables O(1) Sets API ---

    @app.get("/api/firewall/sets")
    def list_nft_sets(table: str = Query(default="filter", pattern="^(filter|nat|mangle)$"), user: str = require_user):
        try:
            return {"backend": "nftables", "table": table, "sets": fw.list_sets(table)}
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/firewall/sets/{set_name}/elements", status_code=status.HTTP_201_CREATED)
    def add_nft_set_elem(set_name: str, body: NftSetElementRequest, user: str = require_user):
        try:
            fw.add_set_element(set_name, body.element, timeout=body.timeout)
            fw.log_audit(user, "nft_set_add", f"@{set_name} += {body.element}" + (f" timeout {body.timeout}" if body.timeout else ""))
            return {"ok": True, "set": set_name, "element": body.element, "timeout": body.timeout}
        except NftablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/firewall/sets/{set_name}/elements")
    def delete_nft_set_elem(set_name: str, element: str = Query(..., min_length=3, max_length=64), user: str = require_user):
        try:
            fw.delete_set_element(set_name, element)
            fw.log_audit(user, "nft_set_del", f"@{set_name} -= {element}")
            return {"ok": True, "set": set_name, "element": element}
        except (NftablesError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- v8.0 Phase 2: Engine RPC Status & Native Prometheus Exporter ---

    @app.get("/api/engine/status")
    def engine_status(user: str = require_user):
        if eng is None:
            return {
                "mode": resolved_mode,
                "connected": True,
                "socket": str(cfg.engine_socket_path),
                "ping": {"status": "direct"},
                "watchdog_events": [],
            }
        try:
            ping = eng.ping(timeout=3.0)
            wd = eng.call("get_watchdog_events", {"limit": 20}, timeout=3.0)
            return {
                "mode": resolved_mode,
                "connected": True,
                "socket": str(cfg.engine_socket_path),
                "ping": ping,
                "watchdog_events": (wd or {}).get("events", []),
            }
        except Exception as exc:
            return {
                "mode": resolved_mode,
                "connected": False,
                "socket": str(cfg.engine_socket_path),
                "error": str(exc),
                "watchdog_events": [],
            }

    @app.get("/metrics")
    def prometheus_metrics(request: Request):
        if not is_metrics_authorized(request, cfg):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Acesso negado ao exporter /metrics (use Bearer token ou rede de gerência).",
            )
        engine_up = True
        snapshot: dict = {}
        if eng is not None:
            try:
                snapshot = dict(eng.call("get_telemetry_snapshot", {"window_seconds": 60}, timeout=4.0))
            except Exception:
                engine_up = False
                snapshot = {}
        else:
            # Direct/test fallback assembled from in-process managers
            try:
                h = sys_mon.get_health()
                tdata = traffic.get_dashboard_data(window_seconds=60)
                ifaces_list = [
                    {
                        "name": i.get("name"),
                        "role": i.get("role") or "UNASSIGNED",
                        "status": i.get("status"),
                        "rx_bytes": (i.get("stats") or {}).get("rx_bytes_total", 0),
                        "tx_bytes": (i.get("stats") or {}).get("tx_bytes_total", 0),
                        "rx_packets": (i.get("stats") or {}).get("rx_packets_total", 0),
                        "tx_packets": (i.get("stats") or {}).get("tx_packets_total", 0),
                        "rx_bps": (i.get("current") or {}).get("rx_bps", 0),
                        "tx_bps": (i.get("current") or {}).get("tx_bps", 0),
                    }
                    for i in (tdata.get("interfaces") or [])
                ]
                fw_ov = fw.get_overview()
                snapshot = {
                    "health": h,
                    "interfaces": ifaces_list,
                    "nft_sets": [
                        {"name": s.get("name"), "table": "filter", "count": int(s.get("count") or 0)}
                        for s in (fw_ov.get("sets") or [])
                    ],
                    "services": h.get("services") or [],
                    "xdp": xdp_mgr.get_stats_only(),
                    "soar": soar_mgr.get_status().get("stats") or {},
                }
            except Exception:
                snapshot = {}

        if "soar" not in snapshot:
            try:
                snapshot["soar"] = soar_mgr.get_status().get("stats") or {}
            except Exception:
                pass
        try:
            nst = ndpi_mgr.get_status()
            snapshot["ndpi"] = {
                "enabled": bool((nst.get("config") or {}).get("enabled", False)),
                "total_flows": int((nst.get("last_scan") or {}).get("total_flows") or 0),
                "detected_count": int((nst.get("last_scan") or {}).get("detected_count") or 0),
            }
        except Exception:
            pass
        try:
            zst = ztna_mgr.get_status()
            zldap = zst.get("ldap") or {}
            zsb = zst.get("ssl_bump") or {}
            snapshot["ztna"] = {
                "ldap_enabled": bool(zldap.get("enabled", False)),
                "group_mappings_count": len(zldap.get("group_mappings") or []),
                "device_bindings_count": len(zldap.get("device_bindings") or []),
                "ssl_bump_enabled": bool(zsb.get("enabled", False)),
                "ca_ready": bool((zst.get("ca") or {}).get("exists", False)),
            }
        except Exception:
            pass

        body = render_prometheus_metrics(snapshot, engine_up=engine_up)
        return Response(content=body, media_type=PROMETHEUS_CONTENT_TYPE)

    # --- v8.0 Phase 3: eBPF / XDP Fast-Path & Anti-DDoS ---

    @app.get("/api/xdp")
    def get_xdp_status(user: str = require_user):
        return xdp_mgr.get_status()

    @app.get("/api/xdp/stats")
    def get_xdp_stats(user: str = require_user):
        return xdp_mgr.get_stats_only()

    @app.put("/api/xdp/settings")
    def update_xdp_settings(body: XdpSettingsUpdate, user: str = require_user):
        try:
            return xdp_mgr.apply_settings(body.model_dump(), actor=user)
        except (XdpError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/xdp/build")
    def build_xdp(user: str = require_user):
        try:
            res = xdp_mgr.build(actor=user)
            if not res.get("ok"):
                raise HTTPException(status_code=400, detail=res.get("error") or "Falha ao compilar fw_xdp.c.")
            return res
        except XdpError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/xdp/sync")
    def sync_xdp(user: str = require_user):
        try:
            return {"sync": xdp_mgr.sync_maps(actor=user, replace=True), "status": xdp_mgr.get_status()}
        except XdpError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/xdp/detach")
    def detach_xdp(body: Optional[XdpDetachRequest] = None, user: str = require_user):
        try:
            return xdp_mgr.detach(actor=user, interfaces=(body.interfaces if body else None))
        except XdpError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- v8.0 Phase 4: Local SOAR Correlation Engine ---

    @app.get("/api/soar")
    def get_soar_status(user: str = require_user):
        if eng is not None:
            try:
                return dict(eng.call("soar_status", {}, timeout=5.0))
            except Exception:
                pass
        return soar_mgr.get_status()

    @app.put("/api/soar/settings")
    def update_soar_settings(body: SoarSettingsUpdate, user: str = require_user):
        soar_mgr.save_config(body.model_dump())
        fw.log_audit(user, "soar_settings", f"enabled={body.enabled} dry_run={body.dry_run}")
        return get_soar_status(user=user)

    @app.post("/api/soar/simulate")
    def simulate_soar(body: SoarSimulateRequest, user: str = require_user):
        if eng is not None:
            try:
                res = dict(eng.call("soar_simulate", body.model_dump(), timeout=8.0))
                return {"result": res, "status": get_soar_status(user=user)}
            except Exception as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        res = soar_mgr.simulate_playbook(body.playbook, body.target_ip)
        return {"result": res, "status": soar_mgr.get_status()}

    @app.delete("/api/soar/quarantine/{ip:path}")
    def release_soar_quarantine(ip: str, user: str = require_user):
        try:
            if eng is not None:
                res = dict(eng.call("soar_release_quarantine", {"ip": ip}, timeout=6.0))
            else:
                res = soar_mgr.release_quarantine(ip, actor=user)
            return {"result": res, "status": get_soar_status(user=user)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/soar/bans/{ip:path}")
    def release_soar_ban(ip: str, user: str = require_user):
        try:
            if eng is not None:
                res = dict(eng.call("soar_release_ban", {"ip": ip}, timeout=6.0))
            else:
                res = soar_mgr.release_xdp_ban(ip, actor=user)
            return {"result": res, "status": get_soar_status(user=user)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/soar/incidents/clear")
    def clear_soar_incidents(user: str = require_user):
        if eng is not None:
            eng.call("soar_clear_incidents", {}, timeout=5.0)
        else:
            soar_mgr.clear_incidents(actor=user)
        return get_soar_status(user=user)

    # --- v8.0 Phase 4: nDPI Layer-7 DPI ---

    @app.get("/api/ndpi")
    def get_ndpi_status(user: str = require_user):
        return ndpi_mgr.get_status()

    @app.put("/api/ndpi/settings")
    def update_ndpi_settings(body: NdpiSettingsUpdate, user: str = require_user):
        try:
            return ndpi_mgr.update_settings(body.model_dump(), actor=user)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/ndpi/scan")
    def scan_ndpi(body: Optional[NdpiScanRequest] = None, user: str = require_user):
        try:
            iface = body.interface if body else ""
            dur = body.duration_sec if body else 5
            res = ndpi_mgr.run_scan(actor=user, interface=iface, duration_sec=dur)
            if not res.get("scan", {}).get("ok"):
                raise HTTPException(status_code=400, detail=res.get("scan", {}).get("error") or "Falha ao executar varredura nDPI.")
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- v8.0 Pilar 6: ZTNA (LDAP/AD + Device Posture) & Selective SSL Bump (CA/GPO) ---

    @app.get("/api/ztna")
    def get_ztna_status(request: Request, user: str = require_user):
        host = request.headers.get("host") or f"10.10.20.1:{cfg.port}"
        scheme = "https" if cfg.tls_enabled else "http"
        return ztna_mgr.get_status(panel_base_url=f"{scheme}://{host}")

    @app.put("/api/ztna/ldap")
    def update_ztna_ldap(body: ZtnaLdapUpdate, user: str = require_user):
        try:
            return ztna_mgr.update_ldap(body.model_dump(), actor=user)
        except (ZtnaError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ztna/ldap/test")
    def test_ztna_ldap(body: ZtnaLdapTestRequest, user: str = require_user):
        try:
            return ztna_mgr.test_ldap(body.model_dump(), actor=user)
        except (ZtnaError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put("/api/ssl-bump")
    def update_ssl_bump(body: SslBumpUpdate, user: str = require_user):
        try:
            return ztna_mgr.update_ssl_bump(body.model_dump(), actor=user)
        except (ZtnaError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ssl-bump/ca/generate")
    def generate_ssl_ca(body: SslCaGenerateRequest, user: str = require_user):
        try:
            return ztna_mgr.generate_ca(body.model_dump(), actor=user)
        except (ZtnaError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ssl-bump/ca.crt")
    def download_ssl_ca_pem(request: Request):
        if not is_metrics_authorized(request, cfg):
            raise HTTPException(status_code=403, detail="Download da CA restrito à LAN/gerência ou sessão autenticada.")
        try:
            data, media_type, filename = ztna_mgr.read_public_ca_bytes("pem")
            return Response(
                content=data,
                media_type=media_type,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except ZtnaError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/ssl-bump/ca.cer")
    def download_ssl_ca_der(request: Request):
        if not is_metrics_authorized(request, cfg):
            raise HTTPException(status_code=403, detail="Download da CA restrito à LAN/gerência ou sessão autenticada.")
        try:
            data, media_type, filename = ztna_mgr.read_public_ca_bytes("der")
            return Response(
                content=data,
                media_type=media_type,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except ZtnaError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_app()
