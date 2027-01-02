"""FastAPI application for FW (IPTables Web Firewall)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .access_control_manager import AccessControlError, AccessControlManager
from .auth import (
    SESSION_COOKIE_NAME,
    create_token,
    extract_token_from_request,
    make_auth_dependency,
    verify_credentials,
    verify_token,
)
from .config import Settings, load_settings
from .dhcp_manager import DhcpError, DhcpHostManager
from .iptables_manager import IptablesError, IptablesManager
from .models import (
    AccessControlSettingsUpdate,
    AllowedMacCreate,
    ChainCreate,
    DhcpPoolsUpdateRequest,
    DhcpReservation,
    FlushRequest,
    HostBlockRequest,
    IpForwardUpdate,
    LoginRequest,
    MasqueradeCreate,
    PolicyUpdate,
    PortForwardCreate,
    PortalLoginRequest,
    PresetApplyRequest,
    ProxyCategoryUpdate,
    ProxyGroupCreate,
    ProxySettingsUpdate,
    ProxyUserCreate,
    RawRestoreRequest,
    RuleCreate,
    RuleMoveRequest,
    SnapshotCreate,
    StaticRouteCreate,
    VlanCreate,
    ZonesApplyRequest,
)
from .network_manager import NetworkError, NetworkManager
from .proxy_manager import ProxyError, ProxyManager
from .traffic_monitor import InterfaceTrafficMonitor
from .vlan_manager import VlanError, VlanManager
from .zones_manager import ZonesManager

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(
    settings: Optional[Settings] = None,
    iptables_manager: Optional[IptablesManager] = None,
    network_manager: Optional[NetworkManager] = None,
    zones_manager: Optional[ZonesManager] = None,
    vlan_manager: Optional[VlanManager] = None,
    dhcp_manager: Optional[DhcpHostManager] = None,
    proxy_manager: Optional[ProxyManager] = None,
    traffic_monitor: Optional[InterfaceTrafficMonitor] = None,
    access_control_manager: Optional[AccessControlManager] = None,
) -> FastAPI:
    cfg = settings or load_settings()
    net = network_manager or NetworkManager(cfg)
    fw = iptables_manager or IptablesManager(cfg, net)
    zones = zones_manager or ZonesManager(cfg, net, fw)
    vlans = vlan_manager or VlanManager(cfg, net, fw, zones)
    dhcp = dhcp_manager or DhcpHostManager(cfg, net, fw, zones, vlans)
    proxy = proxy_manager or ProxyManager(cfg, net, fw, zones, vlans, dhcp_manager=dhcp)
    traffic = traffic_monitor or InterfaceTrafficMonitor(net, zones, vlans)
    access_control = access_control_manager or AccessControlManager(cfg, net, fw, zones, vlans, dhcp, proxy)
    proxy.access_control = access_control
    require_user = make_auth_dependency(cfg)

    app = FastAPI(
        title="FW",
        version="2.0.0",
        description="Servidor web completo de gerenciamento de firewall iptables para Debian Linux.",
    )

    app.state.settings = cfg
    app.state.network = net
    app.state.firewall = fw
    app.state.zones = zones
    app.state.vlans = vlans
    app.state.dhcp = dhcp
    app.state.proxy = proxy
    app.state.traffic = traffic
    app.state.access_control = access_control

    # Start background Dual-WAN failover watcher if previously enabled in persisted config
    try:
        saved_zones = zones.load_config()
        if saved_zones.get("failover", {}).get("enabled"):
            zones.start_failover_monitor()
    except Exception:
        pass

    # Start lightweight background telemetry & portal expiry watchers (production instances)
    if dhcp_manager is None and iptables_manager is None:
        try:
            dhcp.start_traffic_monitor(interval=5)
        except Exception:
            pass
    if traffic_monitor is None and network_manager is None:
        try:
            traffic.start()
        except Exception:
            pass
    if access_control_manager is None and iptables_manager is None:
        try:
            ac_cfg = access_control.load_config()
            if ac_cfg.get("enabled") or ac_cfg.get("dns_filter_enabled"):
                access_control.sync_firewall(ac_cfg)
            access_control.start_expiry_monitor(interval=30)
        except Exception:
            pass
    if proxy_manager is None and iptables_manager is None:
        try:
            p_cfg = proxy.load_config()
            if p_cfg.get("enabled") and p_cfg.get("transparent_mode"):
                proxy.sync_transparent_identities()
        except Exception:
            pass

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # Captive Portal redirect middleware for HTTP port 80 requests redirected by iptables
    @app.middleware("http")
    async def captive_portal_redirect_middleware(request: Request, call_next):
        path = request.url.path or "/"
        if not path.startswith(("/api/", "/static/", "/portal", "/wpad.dat", "/proxy.pac")):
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
        client_ip = request.client.host if request.client else ""
        try:
            return access_control.portal_login(client_ip, body.username, body.password)
        except (AccessControlError, IptablesError) as exc:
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
        return {"status": "ok", "hostname": net.get_hostname()}

    # --- Authentication ---

    @app.get("/api/auth/me")
    def auth_me(request: Request):
        token = extract_token_from_request(request)
        user = verify_token(token or "", cfg)
        if not user:
            return {"authenticated": False}
        return {
            "authenticated": True,
            "username": user,
            "using_default_password": cfg.using_default_password,
            "rollback_timeout_seconds": cfg.rollback_timeout_seconds,
            "panel_port": cfg.port,
        }

    @app.post("/api/auth/login")
    def login(body: LoginRequest, response: Response):
        if not verify_credentials(body.username, body.password, cfg):
            fw.log_audit(body.username, "login_failed", "Credenciais inválidas", status="denied")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Usuário ou senha inválidos.",
            )
        token = create_token(body.username, cfg)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=cfg.session_ttl_seconds,
        )
        fw.log_audit(body.username, "login", "Sessão iniciada")
        return {
            "authenticated": True,
            "username": body.username,
            "token": token,
            "using_default_password": cfg.using_default_password,
        }

    @app.post("/api/auth/logout")
    def logout(response: Response):
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"authenticated": False}

    # --- Overview & Rules ---

    @app.get("/api/overview")
    def overview(user: str = require_user):
        try:
            return {
                "firewall": fw.get_overview(),
                "system": net.get_system_info(),
                "interfaces": net.get_interfaces(),
                "zones": zones.get_zones_status(),
                "recent_audit": fw.get_audit_log(limit=12),
            }
        except (IptablesError, NetworkError) as exc:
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
        except (IptablesError, NetworkError) as exc:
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
        except (VlanError, IptablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/vlans/{ifname}")
    def delete_vlan(ifname: str, user: str = require_user):
        try:
            return vlans.delete_vlan(ifname, actor=user)
        except (VlanError, IptablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/vlans/sync-rules")
    def sync_vlan_rules(user: str = require_user):
        try:
            cmds = vlans.sync_firewall_rules(actor=user)
            return {"commands": cmds, "count": len(cmds)}
        except (VlanError, IptablesError, NetworkError) as exc:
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
        except (DhcpError, IptablesError, NetworkError) as exc:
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
        except (DhcpError, IptablesError, NetworkError) as exc:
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
        except (DhcpError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/hosts/{ip}/block")
    def unblock_host(ip: str, user: str = require_user):
        try:
            return dhcp.unblock_host(ip, actor=user)
        except (DhcpError, IptablesError) as exc:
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
        except (ProxyError, IptablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/proxy/categories")
    def upsert_proxy_category(body: ProxyCategoryUpdate, user: str = require_user):
        try:
            return proxy.upsert_category(body, actor=user)
        except (ProxyError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/categories/{cat_id}")
    def delete_proxy_category(cat_id: str, user: str = require_user):
        try:
            return proxy.delete_category(cat_id, actor=user)
        except (ProxyError, IptablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/proxy/groups")
    def upsert_proxy_group(body: ProxyGroupCreate, user: str = require_user):
        try:
            return proxy.upsert_group(body, actor=user)
        except (ProxyError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/groups/{name}")
    def delete_proxy_group(name: str, user: str = require_user):
        try:
            return proxy.delete_group(name, actor=user)
        except (ProxyError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/proxy/users", status_code=status.HTTP_201_CREATED)
    def upsert_proxy_user(body: ProxyUserCreate, user: str = require_user):
        try:
            return proxy.upsert_user(body, actor=user)
        except (ProxyError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/proxy/users/{username}")
    def delete_proxy_user(username: str, user: str = require_user):
        try:
            return proxy.delete_user(username, actor=user)
        except (ProxyError, IptablesError) as exc:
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
        except (AccessControlError, IptablesError, NetworkError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/access-control/macs", status_code=status.HTTP_201_CREATED)
    def upsert_allowed_mac(body: AllowedMacCreate, user: str = require_user):
        try:
            return access_control.upsert_allowed_mac(body, actor=user)
        except (AccessControlError, IptablesError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/access-control/macs/{mac}")
    def delete_allowed_mac(mac: str, user: str = require_user):
        try:
            return access_control.delete_allowed_mac(mac, actor=user)
        except (AccessControlError, IptablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/api/access-control/sessions/{ip}")
    def disconnect_portal_session(ip: str, user: str = require_user):
        try:
            return access_control.disconnect_session(ip, actor=user)
        except (AccessControlError, IptablesError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/tables/{table}")
    def get_table(table: str, user: str = require_user):
        try:
            return fw.list_table(table)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/rules", status_code=status.HTTP_201_CREATED)
    def add_rule(body: RuleCreate, user: str = require_user):
        try:
            return fw.add_rule(body, actor=user)
        except IptablesError as exc:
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
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/rules/move")
    def move_rule(body: RuleMoveRequest, user: str = require_user):
        try:
            return fw.move_rule(body, actor=user)
        except IptablesError as exc:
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
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put("/api/policies")
    def update_policy(body: PolicyUpdate, user: str = require_user):
        try:
            return fw.set_policy(body, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/chains", status_code=status.HTTP_201_CREATED)
    def create_chain(body: ChainCreate, user: str = require_user):
        try:
            fw.create_chain(body.table, body.name, actor=user)
            return {"created": body.name, "table": body.table}
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/chains/{table}/{name}")
    def delete_chain(table: str, name: str, user: str = require_user):
        try:
            fw.delete_chain(table, name, actor=user)
            return {"deleted": name, "table": table}
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/flush")
    def flush_rules(body: FlushRequest, user: str = require_user):
        try:
            return fw.flush(body, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- NAT Wizards ---

    @app.post("/api/nat/port-forward", status_code=status.HTTP_201_CREATED)
    def create_port_forward(body: PortForwardCreate, user: str = require_user):
        try:
            return fw.add_port_forward(body, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/nat/masquerade", status_code=status.HTTP_201_CREATED)
    def create_masquerade(body: MasqueradeCreate, user: str = require_user):
        try:
            return fw.add_masquerade(body, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Security Presets ---

    @app.get("/api/presets")
    def get_presets(user: str = require_user):
        return {"presets": fw.list_presets()}

    @app.post("/api/presets/apply")
    def apply_preset(body: PresetApplyRequest, user: str = require_user):
        try:
            return fw.apply_preset(body, actor=user)
        except IptablesError as exc:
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
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Persistence, Snapshots & Export/Import ---

    @app.post("/api/save")
    def save_rules(user: str = require_user):
        try:
            return fw.save_persistent(actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/export")
    def export_rules(user: str = require_user):
        try:
            return {"content": fw.export_rules()}
        except IptablesError as exc:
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
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/snapshots")
    def list_snapshots(user: str = require_user):
        return {"snapshots": fw.list_snapshots()}

    @app.post("/api/snapshots", status_code=status.HTTP_201_CREATED)
    def create_snapshot(body: SnapshotCreate, user: str = require_user):
        try:
            return fw.create_snapshot(body.name, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/snapshots/{name}/restore")
    def restore_snapshot(
        name: str,
        safe_mode: bool = Query(default=True),
        user: str = require_user,
    ):
        try:
            return fw.restore_snapshot(name, safe_mode=safe_mode, actor=user)
        except IptablesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/snapshots/{name}")
    def delete_snapshot(name: str, user: str = require_user):
        try:
            fw.delete_snapshot(name, actor=user)
            return {"deleted": name}
        except IptablesError as exc:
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

    return app


app = create_app()
