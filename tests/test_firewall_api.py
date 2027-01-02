"""Automated tests for FW v8.0 (nftables Web NGFW) validation, auth, parser, and API routes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "web"))

from app.config import Settings
from app.nftables_manager import NftablesManager, parse_nft_json_table
from app.main import create_app
from app.models import RuleCreate
from app.network_manager import NetworkManager


SAMPLE_NFT_FILTER_JSON = {
    "nftables": [
        {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
        {"table": {"family": "inet", "name": "fw_filter", "handle": 1}},
        {"set": {"family": "inet", "name": "ips_whitelist", "table": "fw_filter", "type": "ipv4_addr", "flags": ["interval"], "elem": ["10.0.0.0/8", {"prefix": {"addr": "192.168.1.0", "len": 24}}]}},
        {"chain": {"family": "inet", "table": "fw_filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
        {"chain": {"family": "inet", "table": "fw_filter", "name": "FORWARD", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
        {"chain": {"family": "inet", "table": "fw_filter", "name": "OUTPUT", "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
        {
            "rule": {
                "family": "inet", "table": "fw_filter", "chain": "INPUT", "handle": 10,
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}},
                    {"counter": {"packets": 10, "bytes": 840}},
                    {"accept": None},
                ],
            }
        },
        {
            "rule": {
                "family": "inet", "table": "fw_filter", "chain": "INPUT", "handle": 11,
                "comment": "web-ui",
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.10.20.0", "len": 24}}}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}},
                    {"counter": {"packets": 20, "bytes": 1600}},
                    {"accept": None},
                ],
            }
        },
    ]
}

SAMPLE_NFT_TEXT_TABLE = """table inet fw_filter {
    chain INPUT {
        type filter hook input priority filter; policy accept;
        iifname "lo" counter packets 10 bytes 840 accept
    }
}
"""


def make_settings(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8080,
        admin_user="admin",
        admin_password="secret-test-password",
        using_default_password=False,
        data_dir=tmp_path,
        rules_file=tmp_path / "rules.nft",
        snapshots_dir=tmp_path / "snapshots",
        audit_file=tmp_path / "audit.jsonl",
        secret_key="unit-test-secret-key",
        session_ttl_seconds=3600,
        rollback_timeout_seconds=30,
        nft_bin="nft",
        ip_bin="ip",
        conntrack_bin="conntrack",
    )


def test_rule_validation_rejects_injection_and_invalid_inputs():
    with pytest.raises(ValueError):
        RuleCreate(chain="INPUT; rm -rf /", target="ACCEPT")
    with pytest.raises(ValueError):
        RuleCreate(chain="INPUT", source="999.999.999.999", target="DROP")
    with pytest.raises(ValueError):
        RuleCreate(chain="INPUT", protocol="icmp", dport="80", target="ACCEPT")
    with pytest.raises(ValueError):
        RuleCreate(table="filter", chain="INPUT", target="DNAT", to_destination="10.0.0.2:80")
    with pytest.raises(ValueError):
        RuleCreate(chain="INPUT", in_interface="eth0;id", target="ACCEPT")


def test_build_nft_rule_expr_supports_sets_negation_conntrack_ipv6_and_dnat(tmp_path: Path):
    cfg = make_settings(tmp_path)
    fw = NftablesManager(cfg, NetworkManager(cfg))

    r1 = RuleCreate(
        table="filter",
        chain="INPUT",
        position=1,
        in_interface="!lo",
        source="10.10.20.0/24",
        protocol="tcp",
        dport="80,443",
        states=["NEW", "ESTABLISHED"],
        limit="25/sec",
        limit_burst=50,
        comment="Allow web",
        target="ACCEPT",
    )
    expr = fw.build_nft_rule_expr(r1)
    assert expr == (
        'iifname != "lo" ip saddr 10.10.20.0/24 tcp dport { 80, 443 } '
        'ct state { new, established } limit rate 25/second burst 50 packets '
        'counter accept comment "Allow web"'
    )

    r2 = RuleCreate(
        table="nat",
        chain="PREROUTING",
        in_interface="eth0",
        protocol="tcp",
        dport="8081",
        target="DNAT",
        to_destination="172.28.20.10:80",
    )
    assert fw.build_nft_rule_expr(r2).endswith("counter dnat ip to 172.28.20.10:80")

    r_v6 = RuleCreate(
        table="filter",
        chain="INPUT",
        source="2001:db8::/32",
        protocol="icmpv6",
        target="ACCEPT",
    )
    expr_v6 = fw.build_nft_rule_expr(r_v6)
    assert "ip6 saddr 2001:db8::/32" in expr_v6
    assert "meta l4proto ipv6-icmp" in expr_v6


def test_list_table_parses_nft_json_chains_rules_and_sets(tmp_path: Path):
    cfg = make_settings(tmp_path)
    fw = NftablesManager(cfg, NetworkManager(cfg))

    fw._exec_nft = MagicMock(return_value=json.dumps(SAMPLE_NFT_FILTER_JSON))  # type: ignore[method-assign]
    parsed = fw.list_table("filter")
    assert len(parsed["chains"]) == 3
    input_chain = parsed["chains"][0]
    assert input_chain["name"] == "INPUT"
    assert input_chain["policy"] == "ACCEPT"
    assert len(input_chain["rules"]) == 2
    assert input_chain["rules"][1]["handle"] == 11
    assert input_chain["rules"][1]["source"] == "10.10.20.0/24"
    assert input_chain["rules"][1]["comment"] == "web-ui"
    assert len(parsed["sets"]) == 1
    assert parsed["sets"][0]["name"] == "ips_whitelist"
    assert parsed["sets"][0]["count"] == 2

    # Direct parser handles IPv6 rules and flags
    parsed_v6 = parse_nft_json_table(
        "filter",
        {
            "nftables": [
                {"chain": {"table": "fw_filter", "name": "INPUT", "hook": "input", "policy": "drop"}},
                {
                    "rule": {
                        "table": "fw_filter",
                        "chain": "INPUT",
                        "handle": 25,
                        "comment": "allow-ssh6",
                        "expr": [
                            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": {"prefix": {"addr": "2001:db8::", "len": 32}}}},
                            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                            {"accept": None},
                        ],
                    }
                },
            ]
        },
    )
    rule = parsed_v6["chains"][0]["rules"][0]
    assert rule["in_interface"] == "eth0"
    assert rule["source"] == "2001:db8::/32"
    assert rule["comment"] == "allow-ssh6"


def test_api_auth_and_endpoints_with_mocked_backend(tmp_path: Path):
    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "test-fw"
    net.get_ip_forward.return_value = True
    net.get_interfaces.return_value = [
        {"name": "eth0", "state": "UP", "mtu": 1500, "mac": "aa:bb:cc:dd:ee:01", "flags": [], "ipv4": ["172.28.10.2/24"], "ipv6": []}
    ]
    net.get_routes.return_value = [{"dst": "default", "gateway": "172.28.10.1", "dev": "eth0", "protocol": "boot", "scope": "", "prefsrc": "", "metric": None}]
    net.get_connections.return_value = {"available": True, "source": "conntrack", "entries": [], "total": 0}
    net.get_system_info.return_value = {"hostname": "test-fw", "os": "Fedora Linux 41", "kernel": "6.8", "arch": "x86_64", "ip_forward": True, "pid": 1}

    fw = NftablesManager(cfg, net)
    fw._run = MagicMock(  # type: ignore[method-assign]
        side_effect=lambda args, stdin_text=None, timeout=15: subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout=(
                "nftables v1.0.9 (Old Doc Yak #3)\n"
                if "--version" in args
                else json.dumps(SAMPLE_NFT_FILTER_JSON)
                if "-j" in args
                else SAMPLE_NFT_TEXT_TABLE
                if "list" in args
                else ""
            ),
            stderr="",
        )
    )

    app = create_app(settings=cfg, nftables_manager=fw, network_manager=net)
    client = TestClient(app)

    # Unauthenticated access rejected
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/overview").status_code == 401

    # Wrong credentials rejected
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad.status_code == 401

    # Login succeeds & sets cookie
    ok = client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})
    assert ok.status_code == 200
    assert ok.json()["authenticated"] is True

    # Overview & tables work
    ov = client.get("/api/overview")
    assert ov.status_code == 200
    assert ov.json()["system"]["hostname"] == "test-fw"

    # Snapshot creation & listing
    snap = client.post("/api/snapshots", json={"name": "baseline"})
    assert snap.status_code == 201
    snaps = client.get("/api/snapshots")
    assert any(s["name"] == "baseline" for s in snaps.json()["snapshots"])

    # Safe mode add rule arms rollback, then confirm disarms it
    add = client.post(
        "/api/rules",
        json={"table": "filter", "chain": "INPUT", "protocol": "tcp", "dport": "443", "target": "ACCEPT", "safe_mode": True},
    )
    assert add.status_code == 201
    assert add.json()["rollback"]["pending"] is True

    conf = client.post("/api/rollback/confirm")
    assert conf.status_code == 200
    assert conf.json()["confirmed"] is True
    assert client.get("/api/rollback/status").json()["pending"] is False


def test_kernel_log_parser_extracts_iptables_log_entries(tmp_path: Path):
    cfg = make_settings(tmp_path)
    net = NetworkManager(cfg)
    sample = (
        "2027-01-01T12:00:01+0000 fw kernel: [FW-DROP] IN=eth0 OUT= "
        "MAC=aa:bb SRC=203.0.113.5 DST=172.28.10.2 LEN=60 PROTO=TCP SPT=54321 DPT=22 WINDOW=64240 SYN\n"
        "2027-01-01T12:00:02+0000 fw kernel: unrelated kernel message\n"
    )
    net._run = MagicMock(  # type: ignore[method-assign]
        return_value=subprocess.CompletedProcess(args=["journalctl"], returncode=0, stdout=sample, stderr="")
    )
    result = net.get_kernel_logs(limit=20)
    assert result["available"] is True
    assert len(result["entries"]) == 1
    entry = result["entries"][0]
    assert entry["in_interface"] == "eth0"
    assert entry["src"] == "203.0.113.5"
    assert entry["dst"] == "172.28.10.2"
    assert entry["proto"] == "TCP"
    assert entry["dpt"] == "22"


def test_zones_autodetect_render_and_dual_wan_failover(tmp_path: Path):
    from app.models import FailoverConfig, ZonePortConfig, ZonesApplyRequest
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_interfaces.return_value = [
        {"name": "lo", "state": "UNKNOWN", "mtu": 65536, "mac": "", "flags": [], "ipv4": ["127.0.0.1/8"], "ipv6": []},
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "52:54:00:00:00:01", "flags": [], "ipv4": ["192.168.122.10/24"], "ipv6": []},
        {"name": "ens4", "state": "UP", "mtu": 1500, "mac": "52:54:00:00:00:02", "flags": [], "ipv4": ["192.168.123.10/24"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "52:54:00:00:00:03", "flags": [], "ipv4": [], "ipv6": []},
        {"name": "ens6", "state": "DOWN", "mtu": 1500, "mac": "52:54:00:00:00:04", "flags": [], "ipv4": [], "ipv6": []},
    ]
    net.get_routes.return_value = [
        {"dst": "default", "gateway": "192.168.122.1", "dev": "ens3", "protocol": "dhcp", "scope": "", "prefsrc": "", "metric": 100},
        {"dst": "default", "gateway": "192.168.123.1", "dev": "ens4", "protocol": "dhcp", "scope": "", "prefsrc": "", "metric": 200},
    ]
    fw = NftablesManager(cfg, net)
    zm = ZonesManager(cfg, net, fw)

    # 1. Auto-detect maps 4 NICs in order: ens3=WAN1, ens4=WAN2, ens5=LAN, ens6=LAN_BACKUP
    detected = zm.auto_detect_config()
    mapping = {p["role"]: p["interface"] for p in detected["ports"]}
    assert mapping == {"WAN1": "ens3", "WAN2": "ens4", "LAN": "ens5", "LAN_BACKUP": "ens6"}

    # 2. Duplicate interface assignment is rejected by Pydantic
    with pytest.raises(ValueError):
        ZonesApplyRequest(
            ports=[
                ZonePortConfig(role="WAN1", interface="ens3", mode="dhcp"),
                ZonePortConfig(role="WAN2", interface="ens3", mode="dhcp"),
            ]
        )

    # 3. Debian /etc/network/interfaces.d rendering includes metrics & static CIDRs
    ports = [
        ZonePortConfig(role="WAN1", interface="ens3", mode="dhcp", metric=100),
        ZonePortConfig(role="WAN2", interface="ens4", mode="static", address="200.10.10.2/30", gateway="200.10.10.1", metric=200),
        ZonePortConfig(role="LAN", interface="ens5", mode="static", address="10.10.20.1/24"),
        ZonePortConfig(role="LAN_BACKUP", interface="ens6", mode="static", address="10.10.30.1/24"),
    ]
    rendered = zm.render_debian_interfaces(ports)
    assert "iface ens3 inet dhcp" in rendered
    assert "metric 100" in rendered
    assert "address 200.10.10.2/30" in rendered
    assert "address 10.10.20.1/24" in rendered
    assert "address 10.10.30.1/24" in rendered

    # 4. Dual-WAN failover promotes WAN2 when WAN1 ping fails
    zm.save_config(
        {
            "ports": [p.model_dump() for p in ports],
            "allow_lan_to_backup": True,
            "failover": FailoverConfig(enabled=True, check_host="1.1.1.1", interval_seconds=10).model_dump(),
        }
    )
    route_cmds: list[list[str]] = []

    def fake_run(args, timeout=8):
        if args[0] == "ping":
            iface = args[2]
            if iface == "ens3":
                return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="unreachable")
            return subprocess.CompletedProcess(args=args, returncode=0, stdout="64 bytes: time=8.4 ms", stderr="")
        route_cmds.append(args)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    zm._run = fake_run  # type: ignore[method-assign]
    fo_state = zm.check_wans_once(apply_failover_switch=True)
    assert fo_state["active_wan"] == "WAN2"
    assert fo_state["wans"]["WAN1"]["status"] == "offline"
    assert fo_state["wans"]["WAN2"]["status"] == "online"
    assert fo_state["wans"]["WAN2"]["latency_ms"] == 8.4
    assert any("200.10.10.1" in cmd and "100" in cmd for cmd in route_cmds)


def test_vlan_validation_render_and_isolation_rules(tmp_path: Path):
    from app.models import VlanCreate
    from app.vlan_manager import VlanManager, build_vlan_ifname
    from app.zones_manager import ZonesManager

    # Validation checks
    with pytest.raises(ValueError):
        VlanCreate(parent_interface="ens5.10", vlan_id=20)
    with pytest.raises(ValueError):
        VlanCreate(parent_interface="ens5", vlan_id=5000)

    # IFNAMSIZ 15-char fallback
    assert build_vlan_ifname("ens5", 10) == "ens5.10"
    assert build_vlan_ifname("enp0s31f6long", 4094) == "vlan4094"

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_interfaces.return_value = [
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens3", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens5", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)

    vlans = [
        {
            "ifname": "ens5.30",
            "parent_interface": "ens5",
            "vlan_id": 30,
            "name": "Visitantes",
            "address": "10.10.30.1/24",
            "allow_internet": True,
            "isolate_internal": True,
        }
    ]
    rendered = vm.render_debian_vlans(vlans)
    assert "auto ens5.30" in rendered
    assert "vlan-raw-device ens5" in rendered
    assert "address 10.10.30.1/24" in rendered

    # Verify sync_firewall_rules emits atomic nftables isolation drop + established + WAN1 accept
    vm.save_vlans(vlans)
    executed: list[str] = []
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(return_value={"table": "filter", "chains": [], "sets": []})  # type: ignore[method-assign]
    fw._get_rule_specs = MagicMock(return_value={"FORWARD": []})  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock(side_effect=lambda lines: executed.extend(lines))  # type: ignore[method-assign]

    cmds = vm.sync_firewall_rules(actor="admin")
    assert len(cmds) == 3
    assert any('iifname "ens5.30"' in c and 'oifname "ens5"' in c and "drop" in c for c in executed)
    assert any('iifname "ens5.30"' in c and 'oifname "ens3"' in c and "accept" in c for c in executed)


def test_vlan_api_endpoints_crud(tmp_path: Path):
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_ip_forward.return_value = True
    net.set_ip_forward.return_value = True
    net.get_interfaces.return_value = [
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw._run = MagicMock(  # type: ignore[method-assign]
        return_value=subprocess.CompletedProcess(args=["nft"], returncode=0, stdout='{"nftables":[]}', stderr="")
    )
    zm = ZonesManager(cfg, net, fw)
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(  # type: ignore[method-assign]
        return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr="")
    )
    vm._write_debian_vlans_file = MagicMock(return_value=["ok"])  # type: ignore[method-assign]
    vm._ensure_8021q_module = MagicMock()  # type: ignore[method-assign]

    app = create_app(settings=cfg, nftables_manager=fw, network_manager=net, zones_manager=zm, vlan_manager=vm)
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    r_create = client.post(
        "/api/vlans",
        json={
            "parent_interface": "ens5",
            "vlan_id": 20,
            "name": "Servidores",
            "address": "10.10.200.1/24",
            "allow_internet": True,
            "isolate_internal": True,
        },
    )
    assert r_create.status_code == 201
    assert r_create.json()["vlan"]["ifname"] == "ens5.20"

    r_list = client.get("/api/vlans")
    assert r_list.status_code == 200
    assert any(v["ifname"] == "ens5.20" for v in r_list.json()["vlans"])

    r_del = client.delete("/api/vlans/ens5.20")
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] == "ens5.20"
    assert r_del.json()["status"]["vlans"] == []


def test_dhcp_config_rendering_and_host_monitoring(tmp_path: Path):
    from app.dhcp_manager import DhcpHostManager, suggest_pool_from_cidr
    from app.models import DhcpPoolConfig, DhcpReservation
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    # Range suggestion & validation
    sug = suggest_pool_from_cidr("10.10.20.1/24")
    assert sug == {
        "range_start": "10.10.20.100",
        "range_end": "10.10.20.200",
        "netmask": "255.255.255.0",
        "gateway": "10.10.20.1",
    }
    with pytest.raises(ValueError):
        DhcpPoolConfig(interface="ens5", range_start="10.10.20.200", range_end="10.10.20.100")
    with pytest.raises(ValueError):
        DhcpReservation(mac="invalid-mac", ip="10.10.20.50")

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.apply_nft_script = MagicMock(return_value="")  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(return_value={"table": "filter", "chains": [{"name": "INPUT", "rules": []}, {"name": "FORWARD", "rules": []}], "sets": []})  # type: ignore[method-assign]
    fw.list_chain_json = MagicMock(return_value={"nftables": []})  # type: ignore[method-assign]

    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens3", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens5", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    leases_file = tmp_path / "dnsmasq.leases"
    leases_file.write_text("1900000000 aa:bb:cc:dd:ee:01 10.10.20.105 notebook-ana *\n", encoding="utf-8")
    conf_file = tmp_path / "99-fw-dhcp.conf"

    dm = DhcpHostManager(cfg, net, fw, zm, vm, leases_file=leases_file, conf_file=conf_file)
    arp_json = '[{"dst":"10.10.20.105","dev":"ens5","lladdr":"aa:bb:cc:dd:ee:01","state":["REACHABLE"]},{"dst":"10.10.20.50","dev":"ens5","lladdr":"aa:bb:cc:dd:ee:02","state":["STALE"]}]'

    def fake_run(args, timeout=8):
        if args[0] == "ip" and "neigh" in args:
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=arp_json, stderr="")
        if args[0] == "dnsmasq":
            return subprocess.CompletedProcess(args=args, returncode=0, stdout="Dnsmasq version 2.90\n", stderr="")
        if args[0] == "ping":
            return subprocess.CompletedProcess(args=args, returncode=0, stdout="64 bytes: time=1.2 ms", stderr="")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    dm._run = fake_run  # type: ignore[method-assign]

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        dhcp_manager=dm,
    )
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    # Reject DHCP on WAN1
    bad_wan = client.put(
        "/api/dhcp/pools",
        json={"pools": [{"interface": "ens3", "enabled": True, "range_start": "200.1.1.1", "range_end": "200.1.1.2"}]},
    )
    assert bad_wan.status_code == 400

    # Configure LAN DHCP pool
    ok_pool = client.put(
        "/api/dhcp/pools",
        json={
            "dns_enabled": False,
            "ensure_firewall_rules": True,
            "pools": [
                {
                    "interface": "ens5",
                    "enabled": True,
                    "range_start": "10.10.20.100",
                    "range_end": "10.10.20.200",
                    "netmask": "255.255.255.0",
                    "gateway": "10.10.20.1",
                    "dns_servers": ["1.1.1.1", "8.8.8.8"],
                    "lease_time": "12h",
                }
            ],
        },
    )
    assert ok_pool.status_code == 200
    conf_text = conf_file.read_text(encoding="utf-8")
    assert "port=0" in conf_text
    assert "no-dhcp-interface=ens3" in conf_text
    assert "dhcp-range=set:ens5,10.10.20.100,10.10.20.200,255.255.255.0,12h" in conf_text

    # Add static reservation & verify host inventory merges DHCP + ARP + Reservation
    r_resv = client.post(
        "/api/dhcp/reservations",
        json={"mac": "aa:bb:cc:dd:ee:02", "ip": "10.10.20.50", "hostname": "srv-db"},
    )
    assert r_resv.status_code == 201
    assert "dhcp-host=aa:bb:cc:dd:ee:02,srv-db,10.10.20.50" in conf_file.read_text(encoding="utf-8")

    r_hosts = client.get("/api/hosts")
    assert r_hosts.status_code == 200
    hosts = {h["ip"]: h for h in r_hosts.json()["hosts"]}
    assert hosts["10.10.20.105"]["hostname"] == "notebook-ana"
    assert hosts["10.10.20.105"]["status"] == "online"
    assert hosts["10.10.20.50"]["reserved"] is True
    assert hosts["10.10.20.50"]["hostname"] == "srv-db"

    # Active ping scan updates latency
    r_scan = client.post("/api/hosts/scan")
    assert r_scan.status_code == 200
    scanned = {h["ip"]: h for h in r_scan.json()["hosts"]}
    assert scanned["10.10.20.50"]["latency_ms"] == 1.2

    # Block host in iptables
    r_blk = client.post("/api/hosts/10.10.20.105/block", json={"reason": "teste"})
    assert r_blk.status_code == 200
    assert r_blk.json()["blocked"] is True


def test_proxy_auth_groups_categories_and_logs(tmp_path: Path):
    from app.dhcp_manager import DhcpHostManager
    from app.proxy_manager import ProxyManager
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.apply_nft_script = MagicMock(return_value="")  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(return_value={"table": "filter", "chains": [{"name": "INPUT", "rules": []}, {"name": "FORWARD", "rules": []}], "sets": []})  # type: ignore[method-assign]
    fw.list_chain_json = MagicMock(return_value={"nftables": []})  # type: ignore[method-assign]

    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens3", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens5", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]
    dm = DhcpHostManager(cfg, net, fw, zm, vm)

    squid_conf = tmp_path / "squid.conf"
    access_log = tmp_path / "access.log"
    access_log.write_text(
        "1735740000.123 15 10.10.20.105 TCP_DENIED/403 3981 CONNECT tiktok.com:443 maria HIER_NONE/- text/html\n"
        "1735740005.456 90 10.10.20.105 TCP_TUNNEL/200 12000 CONNECT google.com:443 maria HIER_DIRECT/142.250.1.1 -\n",
        encoding="utf-8",
    )

    pm = ProxyManager(cfg, net, fw, zm, vm, squid_conf_file=squid_conf, access_log_file=access_log)

    def fake_run(args, stdin_text=None, timeout=10):
        if args[0] == "htpasswd":
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=f"{args[4]}:$6$saltsalt$hashedpw\n", stderr="")
        if args[0] == "squid":
            return subprocess.CompletedProcess(args=args, returncode=0, stdout="Squid Cache: Version 5.7\n", stderr="")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    pm._run = fake_run  # type: ignore[method-assign]

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        dhcp_manager=dm,
        proxy_manager=pm,
    )
    client = TestClient(app)

    # /proxy.pac works without login
    pac = client.get("/proxy.pac", headers={"host": "10.10.20.1:8080"})
    assert pac.status_code == 200
    assert "PROXY 10.10.20.1:3128" in pac.text

    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    # Create strict whitelist group 'caixa'
    g_res = client.post(
        "/api/proxy/groups",
        json={
            "name": "caixa",
            "description": "Somente ERP e banco",
            "policy": "deny_except_allowed",
            "allowed_domains": ["erp.empresa.com.br", "banco.com.br"],
            "time_window": "08:00-18:00",
        },
    )
    assert g_res.status_code == 200

    # Create user 'maria' in group 'restrito' with personal allowed domain
    u_res = client.post(
        "/api/proxy/users",
        json={
            "username": "maria",
            "password": "SenhaForte123",
            "full_name": "Maria RH",
            "group": "restrito",
            "enabled": True,
            "allowed_domains": ["linkedin.com"],
            "blocked_domains": ["globo.com"],
        },
    )
    assert u_res.status_code == 201
    assert "password_hash" not in u_res.json()["user"]

    # Create user 'caixa01' in strict whitelist group
    u2 = client.post(
        "/api/proxy/users",
        json={"username": "caixa01", "password": "CaixaPass1", "group": "caixa", "enabled": True},
    )
    assert u2.status_code == 201

    # Enable proxy with auth + force direct block + WPAD DHCP Option 252
    s_res = client.put(
        "/api/proxy/settings",
        json={
            "enabled": True,
            "port": 3128,
            "require_auth": True,
            "allowed_subnets": ["10.10.20.0/24"],
            "bypass_ips": ["10.10.20.10"],
            "force_proxy_block_direct": True,
            "wpad_dhcp_enabled": True,
            "ensure_firewall_input": True,
            "global_blocked_categories": ["adulto", "apostas"],
            "global_allowed_domains": ["gov.br"],
        },
    )
    assert s_res.status_code == 200

    conf_text = squid_conf.read_text(encoding="utf-8")
    assert "http_port 0.0.0.0:3128" in conf_text
    assert "cache deny all" in conf_text
    assert "dns_v4_first" not in conf_text
    assert "acl authenticated proxy_auth REQUIRED" in conf_text
    assert "http_access deny !authenticated" in conf_text
    assert "http_access allow usr_maria usr_maria_allow" in conf_text
    assert "http_access deny usr_maria usr_maria_block" in conf_text
    assert "acl grp_caixa_time time SMTWHFA 08:00-18:00" in conf_text
    assert "http_access deny grp_caixa" in conf_text
    assert "maria:$6$saltsalt$hashedpw" in pm.passwd_file.read_text(encoding="utf-8")

    # /wpad.dat returns strict PROXY when enabled + force_proxy
    wpad = client.get("/wpad.dat", headers={"host": "10.10.20.1:8080"})
    assert wpad.status_code == 200
    assert 'return "PROXY 10.10.20.1:3128";' in wpad.text

    # DHCP config automatically includes Option 252 pointing to /wpad.dat
    dhcp_conf_preview = dm.render_dnsmasq_config(
        {
            "dns_enabled": False,
            "pools": [
                {
                    "interface": "ens5",
                    "enabled": True,
                    "range_start": "10.10.20.100",
                    "range_end": "10.10.20.200",
                    "netmask": "255.255.255.0",
                    "gateway": "10.10.20.1",
                    "dns_servers": ["1.1.1.1"],
                    "lease_time": "12h",
                }
            ],
            "reservations": [],
        }
    )
    assert 'dhcp-option=tag:ens5,252,"http://10.10.20.1:8080/wpad.dat"' in dhcp_conf_preview

    # /api/proxy/test returns structured diagnostic report
    t_res = client.post("/api/proxy/test")
    assert t_res.status_code == 200
    assert t_res.json()["enabled_users"] == 2
    assert t_res.json()["wpad_url"] == "http://10.10.20.1:8080/wpad.dat"

    # Access log parser extracts DENIED and ALLOWED with username
    logs = client.get("/api/proxy/logs")
    assert logs.status_code == 200
    entries = logs.json()["entries"]
    assert len(entries) == 2
    assert any(e["username"] == "maria" and e["action"] == "DENIED" and "tiktok.com" in e["url"] for e in entries)


def test_host_traffic_accounting_and_ranking(tmp_path: Path):
    from app.dhcp_manager import DhcpHostManager
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens3", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.zero_counters = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(
        return_value={"table": "mangle", "chains": [{"name": "PREROUTING", "rules": []}, {"name": "POSTROUTING", "rules": []}], "sets": []}
    )  # type: ignore[method-assign]

    # Simulate kernel inet fw_mangle accounting counters evolving between two samples
    sample_step = {"n": 0}

    def _acct_json(rows: list[tuple[str, str, int, int, str]]) -> dict:
        nft_objs = []
        for field, ip, pkts, bts, cmt in rows:
            nft_objs.append({
                "rule": {
                    "table": "fw_mangle",
                    "comment": cmt,
                    "expr": [
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": field}}, "right": ip}},
                        {"counter": {"packets": pkts, "bytes": bts}},
                        {"return": None},
                    ],
                }
            })
        return {"nftables": nft_objs}

    def fake_chain_json(table: str, chain: str) -> dict:
        if table == "mangle" and chain == "FW_ACCT_UP":
            if sample_step["n"] == 0:
                return _acct_json([
                    ("saddr", "10.10.20.105", 100, 1000000, "fw-acct-up-10.10.20.105"),
                    ("saddr", "10.10.20.50", 50, 200000, "fw-acct-up-10.10.20.50"),
                ])
            if sample_step["n"] == 1:
                return _acct_json([
                    ("saddr", "10.10.20.105", 150, 1500000, "fw-acct-up-10.10.20.105"),
                    ("saddr", "10.10.20.50", 50, 200000, "fw-acct-up-10.10.20.50"),
                ])
            return {"nftables": []}
        if table == "mangle" and chain == "FW_ACCT_DOWN":
            if sample_step["n"] == 0:
                return _acct_json([
                    ("daddr", "10.10.20.105", 500, 8000000, "fw-acct-down-10.10.20.105"),
                    ("daddr", "10.10.20.50", 100, 1800000, "fw-acct-down-10.10.20.50"),
                ])
            if sample_step["n"] == 1:
                return _acct_json([
                    ("daddr", "10.10.20.105", 900, 10000000, "fw-acct-down-10.10.20.105"),
                    ("daddr", "10.10.20.50", 100, 1800000, "fw-acct-down-10.10.20.50"),
                ])
            return {"nftables": []}
        return {"nftables": []}

    fw.list_chain_json = fake_chain_json  # type: ignore[method-assign]

    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens3", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens5", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    leases_file = tmp_path / "dnsmasq.leases"
    leases_file.write_text(
        "1900000000 aa:bb:cc:dd:ee:01 10.10.20.105 notebook-ana *\n"
        "1900000000 aa:bb:cc:dd:ee:02 10.10.20.50 pc-joao *\n",
        encoding="utf-8",
    )
    dm = DhcpHostManager(cfg, net, fw, zm, vm, leases_file=leases_file, conf_file=tmp_path / "99-fw-dhcp.conf")
    dm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        dhcp_manager=dm,
    )
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    # Sample 1: Initial accounting totals & ranking
    r1 = client.get("/api/hosts")
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["traffic"]["available"] is True
    ranking = body1["traffic"]["ranking"]
    assert len(ranking) == 2
    assert ranking[0]["ip"] == "10.10.20.105"
    assert ranking[0]["rank"] == 1
    assert ranking[0]["rx_bytes"] == 8_000_000
    assert ranking[0]["tx_bytes"] == 1_000_000
    assert ranking[0]["total_bytes"] == 9_000_000
    assert ranking[0]["share_pct"] == 81.8
    assert ranking[1]["ip"] == "10.10.20.50"
    assert ranking[1]["total_bytes"] == 2_000_000

    # Sample 2: Simulate 2 seconds elapsed with +2MB download and +500KB upload on 10.10.20.105
    sample_step["n"] = 1
    dm.traffic._last_sample_ts = (dm.traffic._last_sample_ts or 0) - 2.0
    r2 = client.get("/api/hosts")
    assert r2.status_code == 200
    hosts2 = {h["ip"]: h for h in r2.json()["hosts"]}
    assert hosts2["10.10.20.105"]["rx_bytes"] == 10_000_000
    assert hosts2["10.10.20.105"]["tx_bytes"] == 1_500_000
    assert hosts2["10.10.20.105"]["rx_bps"] > 500_000
    assert hosts2["10.10.20.105"]["tx_bps"] > 100_000

    # Reset counters clears totals cleanly
    sample_step["n"] = -1
    r_reset = client.post("/api/hosts/traffic/reset")
    assert r_reset.status_code == 200
    assert r_reset.json()["summary"]["total_bytes"] == 0


def test_prtg_interface_traffic_dashboard(tmp_path: Path):
    from app.traffic_monitor import InterfaceTrafficMonitor
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens4", "state": "UP", "mtu": 1500, "mac": "52:54:00:00:00:04", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens5", "state": "DOWN", "mtu": 1500, "mac": "52:54:00:00:00:05", "flags": [], "ipv4": [], "ipv6": []},
        {"name": "ens6", "state": "UP", "mtu": 1500, "mac": "52:54:00:00:00:06", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens4", "mode": "dhcp"},
                {"role": "WAN2", "interface": "ens5", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens6", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    # Mock /proc/net/dev and /sys/class/net
    proc_file = tmp_path / "proc_net_dev"
    sys_dir = tmp_path / "sys_net"
    for nic, op, car, spd in [("ens4", "up", "1", "1000"), ("ens5", "down", "0", "-1"), ("ens6", "up", "1", "1000")]:
        d = sys_dir / nic
        d.mkdir(parents=True, exist_ok=True)
        (d / "operstate").write_text(op + "\n", encoding="utf-8")
        (d / "carrier").write_text(car + "\n", encoding="utf-8")
        (d / "speed").write_text(spd + "\n", encoding="utf-8")

    proc_file.write_text(
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"
        "  ens4: 1000000 1000 0 0 0 0 0 0 500000 500 0 0 0 0 0 0\n"
        "  ens5: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        "  ens6: 500000 500 0 0 0 0 0 0 1000000 1000 0 0 0 0 0 0\n",
        encoding="utf-8",
    )

    tm = InterfaceTrafficMonitor(net, zm, vm, proc_net_dev=proc_file, sys_class_net=sys_dir)
    tm.sample(force=True)

    # Simulate 2 seconds elapsed with +2.5 MB RX (10 Mbps) and +500 KB TX (2 Mbps) on WAN1 (ens4)
    proc_file.write_text(
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"
        "  ens4: 3500000 3000 0 0 0 0 0 0 1000000 1000 0 0 0 0 0 0\n"
        "  ens5: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        "  ens6: 1000000 1000 0 0 0 0 0 0 3500000 3000 0 0 0 0 0 0\n",
        encoding="utf-8",
    )
    tm._last_sample_mono = (tm._last_sample_mono or 0) - 2.0
    tm.sample(force=True)

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        traffic_monitor=tm,
    )
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    res = client.get("/api/traffic/interfaces?window=300")
    assert res.status_code == 200
    body = res.json()

    assert body["summary"]["sensors_total"] == 3
    assert body["summary"]["sensors_up"] == 2
    assert body["summary"]["sensors_down"] == 1
    # 2,500,000 bytes * 8 / 2s = 10,000,000 bps (10 Mbps)
    assert 9_000_000 <= body["summary"]["wan_rx_bps"] <= 11_000_000
    assert 1_800_000 <= body["summary"]["wan_tx_bps"] <= 2_200_000

    by_name = {i["name"]: i for i in body["interfaces"]}
    assert by_name["ens4"]["role"] == "WAN1"
    assert by_name["ens4"]["status"] == "up"
    assert by_name["ens4"]["speed_mbps"] == 1000
    assert by_name["ens5"]["role"] == "WAN2"
    assert by_name["ens5"]["status"] == "down"
    assert len(body["wan_aggregate"]["points"]) >= 1

    # Reset history endpoint works cleanly
    rst = client.post("/api/traffic/interfaces/reset")
    assert rst.status_code == 200
    assert rst.json()["summary"]["wan_rx_bytes_session"] == 0


def test_access_control_mac_portal_and_dns_filter(tmp_path: Path):
    from app.access_control_manager import AccessControlManager
    from app.dhcp_manager import DhcpHostManager
    from app.proxy_manager import ProxyManager
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens4", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens6", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.apply_nft_script = MagicMock(return_value="")  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(
        return_value={"table": "filter", "chains": [{"name": "INPUT", "rules": []}, {"name": "FORWARD", "rules": []}, {"name": "PREROUTING", "rules": []}], "sets": []}
    )  # type: ignore[method-assign]

    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens4", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens6", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]
    dm = DhcpHostManager(cfg, net, fw, zm, vm, leases_file=tmp_path / "leases", conf_file=tmp_path / "99-fw-dhcp.conf")
    dm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    pm = ProxyManager(cfg, net, fw, zm, vm, dhcp_manager=dm, squid_conf_file=tmp_path / "squid.conf", access_log_file=tmp_path / "access.log")
    pm.verify_user_credentials = MagicMock(
        side_effect=lambda u, p: {"username": "joao", "full_name": "João", "group": "padrao"} if (u == "joao" and p == "Senha123") else None
    )  # type: ignore[method-assign]

    dns_conf = tmp_path / "98-fw-dns-filter.conf"
    ac = AccessControlManager(cfg, net, fw, zm, vm, dm, pm, dns_filter_conf=dns_conf)
    ac._run = MagicMock(return_value=subprocess.CompletedProcess(args=["dnsmasq"], returncode=0, stdout="", stderr=""))  # type: ignore[method-assign]

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        dhcp_manager=dm,
        proxy_manager=pm,
        access_control_manager=ac,
    )
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    # 1. Add authorized MAC (VIP whitelist)
    m_res = client.post(
        "/api/access-control/macs",
        json={"mac": "aa:bb:cc:dd:ee:01", "label": "PC Diretoria", "ip_hint": "10.10.20.10", "enabled": True},
    )
    assert m_res.status_code == 201
    assert len(m_res.json()["status"]["allowed_macs"]) == 1

    # 2. Enable MAC + Captive Portal + Transparent DNS Filter (zero Windows proxy config!)
    s_res = client.put(
        "/api/access-control/settings",
        json={
            "enabled": True,
            "mode": "mac_and_portal",
            "session_timeout_minutes": 480,
            "portal_title": "FW — Acesso à Internet",
            "portal_message": "Digite seu login e senha.",
            "dns_filter_enabled": True,
            "force_dns_redirect": True,
            "dns_upstream_servers": ["1.1.1.1", "8.8.8.8"],
            "dns_blocked_categories": ["redes_sociais", "apostas"],
            "dns_blocked_domains": ["exemplo-bloqueado.com"],
            "dns_allowed_domains": ["reddit.com"],
        },
    )
    assert s_res.status_code == 200
    assert s_res.json()["status"]["enabled"] is True
    assert s_res.json()["status"]["dns_filter_enabled"] is True

    # Verify dnsmasq DNS sinkhole file was rendered cleanly
    dns_text = dns_conf.read_text(encoding="utf-8")
    assert "address=/facebook.com/0.0.0.0" in dns_text
    assert "address=/exemplo-bloqueado.com/0.0.0.0" in dns_text
    assert "address=/reddit.com/0.0.0.0" not in dns_text  # Allowed exception preserved

    # Verify DHCP config omits port=0 and advertises FW gateway as DNS when DNS filter is active
    dhcp_txt = dm.render_dnsmasq_config(
        {
            "dns_enabled": False,
            "pools": [
                {
                    "interface": "ens6",
                    "enabled": True,
                    "range_start": "10.10.20.100",
                    "range_end": "10.10.20.200",
                    "netmask": "255.255.255.0",
                    "gateway": "10.10.20.1",
                    "dns_servers": ["8.8.8.8"],
                    "lease_time": "12h",
                }
            ],
            "reservations": [],
        }
    )
    assert "port=0" not in dhcp_txt
    assert "dhcp-option=tag:ens6,option:dns-server,10.10.20.1" in dhcp_txt

    # 3. Verify Windows 10 NCSI probe gets 302 redirect to /portal!
    redir = client.get(
        "/connecttest.txt",
        headers={"host": "www.msftconnecttest.com"},
        follow_redirects=False,
    )
    assert redir.status_code == 302
    assert "/portal" in redir.headers["location"]

    # 4. Captive Portal HTML renders login form and /portal/login creates active session
    page = client.get("/portal")
    assert page.status_code == 200
    assert "Liberar Acesso" in page.text

    bad = client.post("/portal/login", json={"username": "joao", "password": "wrong"})
    assert bad.status_code == 401

    good = client.post("/portal/login", json={"username": "joao", "password": "Senha123"})
    assert good.status_code == 200
    assert good.json()["authorized"] is True
    assert good.json()["session"]["username"] == "joao"

    # Admin sees active session and can disconnect it
    st = client.get("/api/access-control").json()
    assert len(st["sessions"]) == 1
    sess_ip = st["sessions"][0]["ip"]
    disc = client.delete(f"/api/access-control/sessions/{sess_ip}")
    assert disc.status_code == 200
    assert len(disc.json()["status"]["sessions"]) == 0


def test_transparent_sni_per_user_and_group(tmp_path: Path):
    from app.access_control_manager import AccessControlManager
    from app.dhcp_manager import DhcpHostManager
    from app.proxy_manager import ProxyManager
    from app.vlan_manager import VlanManager
    from app.zones_manager import ZonesManager

    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_interfaces.return_value = [
        {"name": "ens4", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["200.1.1.2/30"], "ipv6": []},
        {"name": "ens6", "state": "UP", "mtu": 1500, "mac": "", "flags": [], "ipv4": ["10.10.20.1/24"], "ipv6": []},
    ]
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.apply_nft_script = MagicMock(return_value="")  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(
        return_value={
            "table": "filter",
            "chains": [
                {"name": "INPUT", "rules": []},
                {"name": "FORWARD", "rules": []},
                {"name": "PREROUTING", "rules": []},
            ],
            "sets": [],
        }
    )  # type: ignore[method-assign]

    zm = ZonesManager(cfg, net, fw)
    zm.save_config(
        {
            "ports": [
                {"role": "WAN1", "interface": "ens4", "mode": "dhcp"},
                {"role": "LAN", "interface": "ens6", "mode": "static", "address": "10.10.20.1/24"},
            ]
        }
    )
    vm = VlanManager(cfg, net, fw, zm)
    vm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    leases_file = tmp_path / "leases"
    leases_file.write_text("1900000000 aa:bb:cc:dd:ee:10 10.10.20.10 pc-diretoria *\n", encoding="utf-8")
    dm = DhcpHostManager(cfg, net, fw, zm, vm, leases_file=leases_file, conf_file=tmp_path / "99-fw-dhcp.conf")
    dm._run = MagicMock(return_value=subprocess.CompletedProcess(args=["ip"], returncode=0, stdout="[]", stderr=""))  # type: ignore[method-assign]

    squid_conf = tmp_path / "squid.conf"
    access_log = tmp_path / "access.log"
    access_log.write_text(
        "1735760000.123 12 10.10.20.50 NONE_NONE/200 0 CONNECT 157.240.22.35:443 - HIER_NONE/- - terminate www.tiktok.com\n"
        "1735760005.456 85 10.10.20.10 TCP_TUNNEL/200 4521 CONNECT 142.250.218.78:443 - ORIGINAL_DST/142.250.218.78 - splice www.youtube.com\n",
        encoding="utf-8",
    )

    pm = ProxyManager(cfg, net, fw, zm, vm, dhcp_manager=dm, squid_conf_file=squid_conf, access_log_file=access_log)
    pm._hash_password = MagicMock(side_effect=lambda u, p: f"{u}:$6$saltsalt$hashedpw")  # type: ignore[method-assign]
    pm._run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["squid"],
            returncode=0,
            stdout="Squid Cache: Version 6.13\nconfigure options: '--with-openssl' '--enable-ssl-crtd'\n",
            stderr="",
        )
    )  # type: ignore[method-assign]
    pm.verify_user_credentials = MagicMock(
        side_effect=lambda u, p: {"username": "maria", "full_name": "Maria RH", "group": "restrito"}
        if (u == "maria" and p == "Senha123")
        else None
    )  # type: ignore[method-assign]

    ac = AccessControlManager(cfg, net, fw, zm, vm, dm, pm, dns_filter_conf=tmp_path / "98-fw-dns-filter.conf")
    ac._run = MagicMock(return_value=subprocess.CompletedProcess(args=["dnsmasq"], returncode=0, stdout="", stderr=""))  # type: ignore[method-assign]

    app = create_app(
        settings=cfg,
        nftables_manager=fw,
        network_manager=net,
        zones_manager=zm,
        vlan_manager=vm,
        dhcp_manager=dm,
        proxy_manager=pm,
        access_control_manager=ac,
    )
    client = TestClient(app)
    client.post("/api/auth/login", json={"username": "admin", "password": "secret-test-password"})

    # 1. Create user 'maria' in group 'restrito' with personal allowed domain linkedin.com
    u_res = client.post(
        "/api/proxy/users",
        json={
            "username": "maria",
            "password": "Senha123",
            "full_name": "Maria RH",
            "group": "restrito",
            "enabled": True,
            "allowed_domains": ["linkedin.com"],
            "blocked_domains": ["globo.com"],
        },
    )
    assert u_res.status_code == 201

    # 2. Authorize Director MAC bound directly to 'administradores' group
    mac_res = client.post(
        "/api/access-control/macs",
        json={
            "mac": "aa:bb:cc:dd:ee:10",
            "label": "PC Diretoria",
            "group": "administradores",
            "ip_hint": "10.10.20.10",
            "enabled": True,
        },
    )
    assert mac_res.status_code == 201
    assert mac_res.json()["mac"]["group"] == "administradores"

    # 3. Simulate active Captive Portal session for 'maria' on IP 10.10.20.50
    ac_cfg = ac.load_config()
    ac_cfg["sessions"] = [
        {
            "ip": "10.10.20.50",
            "mac": "aa:bb:cc:dd:ee:50",
            "username": "maria",
            "full_name": "Maria RH",
            "group": "restrito",
            "login_at": "2027-01-01T12:00:00+00:00",
            "expires_at": None,
        }
    ]
    ac.save_config(ac_cfg)

    # 4. Enable Transparent HTTP + HTTPS SNI Peek-and-Splice mode (zero Windows proxy config!)
    s_res = client.put(
        "/api/proxy/settings",
        json={
            "enabled": True,
            "port": 3128,
            "transparent_mode": True,
            "transparent_http_port": 3129,
            "transparent_https_port": 3130,
            "require_auth": True,
            "allowed_subnets": ["10.10.20.0/24"],
            "global_blocked_categories": ["adulto", "apostas"],
            "global_allowed_domains": ["gov.br"],
        },
    )
    assert s_res.status_code == 200
    assert s_res.json()["status"]["transparent_mode"] is True
    assert s_res.json()["status"]["active_identities_count"] == 2

    conf_text = squid_conf.read_text(encoding="utf-8")
    # Transparent HTTP + HTTPS SNI ports & Peek-and-Splice logformat
    assert "http_port 0.0.0.0:3129 intercept" in conf_text
    assert "https_port 0.0.0.0:3130 intercept ssl-bump" in conf_text
    assert "logformat fw_sni" in conf_text
    assert "%ssl::bump_mode %ssl::>sni" in conf_text
    assert "http_access allow localnet ssl_intercept" in conf_text
    assert "ssl_bump peek step1" in conf_text
    # Per-person exception & per-group SNI rules
    assert "acl t_usr_maria src 10.10.20.50" in conf_text
    assert "ssl_bump splice t_usr_maria sni_usr_maria_allow" in conf_text
    assert "ssl_bump terminate t_usr_maria sni_usr_maria_block" in conf_text
    assert "acl t_grp_restrito src 10.10.20.50" in conf_text
    assert "ssl_bump terminate t_grp_restrito sni_cat_redes_sociais" in conf_text
    assert "acl t_grp_administradores src 10.10.20.10" in conf_text
    assert "ssl_bump splice t_grp_administradores" in conf_text
    assert "ssl_bump splice all" in conf_text
    # Never decrypts TLS (no ssl_bump bump)
    assert "ssl_bump bump" not in conf_text

    # WPAD returns DIRECT in transparent mode so Windows never opens 407 popup
    wpad = client.get("/wpad.dat", headers={"host": "10.10.20.1:8080"})
    assert 'return "DIRECT";' in wpad.text

    # Enriched access logs resolve SNI domain + Portal user + MAC label + groups!
    logs = client.get("/api/proxy/logs").json()["entries"]
    assert len(logs) == 2
    by_ip = {e["client_ip"]: e for e in logs}
    assert by_ip["10.10.20.50"]["action"] == "DENIED"
    assert by_ip["10.10.20.50"]["url"] == "www.tiktok.com"
    assert by_ip["10.10.20.50"]["method"] == "HTTPS/SNI"
    assert by_ip["10.10.20.50"]["username"] == "maria"
    assert by_ip["10.10.20.50"]["group"] == "restrito"

    assert by_ip["10.10.20.10"]["action"] == "ALLOWED"
    assert by_ip["10.10.20.10"]["url"] == "www.youtube.com"
    assert "PC Diretoria" in by_ip["10.10.20.10"]["username"]
    assert by_ip["10.10.20.10"]["group"] == "administradores"


# ============================================================
# v3.0 Tests: Auth Hardening, IPS, QoS, VPN, ECMP/PBR, System, Backup
# ============================================================

def _make_v3_client(tmp_path: Path):
    settings = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-test"
    net.get_ip_forward.return_value = True
    net.get_system_info.return_value = {"hostname": "fw-test", "os": "Debian 13", "kernel": "6.12", "ip_forward": True}
    net.get_interfaces.return_value = [
        {"name": "eth0", "state": "UP", "ipv4": ["203.0.113.2/24"], "mac": "00:11:22:33:44:01"},
        {"name": "eth1", "state": "UP", "ipv4": ["198.51.100.2/24"], "mac": "00:11:22:33:44:02"},
        {"name": "eth2", "state": "UP", "ipv4": ["10.10.20.1/24"], "mac": "00:11:22:33:44:03"},
    ]
    net.get_routes.return_value = [
        {"dst": "default", "dev": "eth0", "gateway": "203.0.113.1"},
        {"dst": "default", "dev": "eth1", "gateway": "198.51.100.1"},
    ]

    fw = NftablesManager(settings, net)
    fw.get_version = MagicMock(return_value="nftables v1.0.9")  # type: ignore[method-assign]
    fw.ensure_base_tables = MagicMock()  # type: ignore[method-assign]
    fw.apply_nft_script = MagicMock(return_value="")  # type: ignore[method-assign]
    fw.exec_rule_batch = MagicMock()  # type: ignore[method-assign]
    fw.list_table = MagicMock(return_value={"table": "filter", "chains": [], "sets": []})  # type: ignore[method-assign]
    fw.list_chain_json = MagicMock(return_value={"nftables": []})  # type: ignore[method-assign]
    fw.export_rules = MagicMock(return_value=SAMPLE_NFT_TEXT_TABLE)  # type: ignore[method-assign]
    fw.restore_raw = MagicMock(return_value={"restored": True, "rollback": None})  # type: ignore[method-assign]

    app = create_app(settings=settings, nftables_manager=fw, network_manager=net)
    return TestClient(app), app, settings, fw


def test_v3_security_headers_csrf_lockout_and_password_change(tmp_path: Path):
    client, _app, settings, _fw = _make_v3_client(tmp_path)

    # Security headers present on responses
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["version"] == "3.0.0"
    assert r_health.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_health.headers.get("X-Frame-Options") == "DENY"

    # Cross-origin mutating API call rejected (CSRF protection)
    r_csrf = client.post(
        "/api/auth/logout",
        headers={"Origin": "https://evil.example.com", "Host": "testserver"},
    )
    assert r_csrf.status_code == 403

    # Brute-force lockout after 5 failed attempts -> HTTP 429
    for _ in range(4):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    r_lock = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert r_lock.status_code == 429
    assert "Retry-After" in r_lock.headers

    # Even valid password rejected while locked out
    assert client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).status_code == 429

    # Fresh app instance -> test password change invalidates old token immediately
    client2, _app2, settings2, _fw2 = _make_v3_client(tmp_path / "pw")
    login1 = client2.post("/api/auth/login", json={"username": "admin", "password": settings2.admin_password})
    assert login1.status_code == 200
    old_token = login1.json()["token"]

    chg = client2.post(
        "/api/auth/change-password",
        json={"current_password": settings2.admin_password, "new_password": "new-strong-password-99"},
        headers={"Authorization": f"Bearer {old_token}"},
    )
    assert chg.status_code == 200
    new_token = chg.json()["token"]
    assert settings2.admin_auth_file.exists()
    raw_auth = settings2.admin_auth_file.read_text(encoding="utf-8")
    assert "new-strong-password-99" not in raw_auth  # PBKDF2 hashed, never plaintext!

    # Old token is now rejected, new token works
    assert client2.get("/api/ips", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
    assert client2.get("/api/ips", headers={"Authorization": f"Bearer {new_token}"}).status_code == 200


def test_v3_ips_feeds_parser_bans_and_plan(tmp_path: Path):
    from app.ips_manager import parse_ip_feed_text

    parsed = parse_ip_feed_text(
        "# comment\n; spamhaus\n203.0.113.0/24 ; SBL123\n198.51.100.7\n127.0.0.1/32\n0.0.0.0/0\nnot-an-ip\n"
    )
    assert parsed == ["203.0.113.0/24", "198.51.100.7"]

    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    res_cfg = client.put(
        "/api/ips/settings",
        json={
            "enabled": True,
            "drop_invalid": True,
            "anti_scan_enabled": True,
            "anti_syn_flood_enabled": True,
            "syn_rate_limit": "50/sec",
            "icmp_rate_limit": "10/sec",
            "enabled_feeds": ["spamhaus_drop"],
            "whitelist_cidrs": ["127.0.0.1/32", "10.0.0.0/8"],
        },
        headers=headers,
    )
    assert res_cfg.status_code == 200
    assert res_cfg.json()["settings"]["config"]["enabled"] is True

    # Auto-ban respects whitelist
    app.state.ips.auto_ban_if_enabled("10.10.20.5", "should skip")
    assert all(b["ip"] != "10.10.20.5" for b in client.get("/api/ips", headers=headers).json()["banned_ips"])

    # Manual ban and unban work
    ban = client.post("/api/ips/bans", json={"ip": "203.0.113.55", "reason": "scan", "ttl_minutes": 30}, headers=headers)
    assert ban.status_code == 201
    assert any(b["ip"] == "203.0.113.55" for b in client.get("/api/ips", headers=headers).json()["banned_ips"])
    assert client.delete("/api/ips/bans/203.0.113.55", headers=headers).status_code == 200

    plan = app.state.ips.build_iptables_plan(app.state.ips.load_config())
    flat = " ".join(plan)
    assert "FW_IPS_IN" in flat and "FW_IPS_FWD" in flat
    assert "fw-ips-synflood" in flat and "fw-ips-scan-xmas" in flat


def test_v3_qos_htb_cake_and_rules(tmp_path: Path):
    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    r = client.put(
        "/api/qos/settings",
        json={
            "enabled": True,
            "wan_interface": "eth0",
            "lan_interface": "eth2",
            "total_download_mbps": 200,
            "total_upload_mbps": 100,
            "qdisc": "fq_codel",
            "voip_priority": True,
            "rules": [],
        },
        headers=headers,
    )
    assert r.status_code == 200

    r2 = client.post(
        "/api/qos/rules",
        json={"name": "Convidados", "target_cidr": "10.10.30.0/24", "download_mbps": 20, "upload_mbps": 5, "priority": 4},
        headers=headers,
    )
    assert r2.status_code == 201
    rid = r2.json()["rule"]["id"]

    cmds = app.state.qos.build_tc_commands(app.state.qos.load_config())
    text = "\n".join(" ".join(c) for c in cmds)
    assert "htb default 30" in text
    assert "10.10.30.0/24" in text
    assert "dport 5060" in text  # VoIP SIP priority

    assert client.delete(f"/api/qos/rules/{rid}", headers=headers).status_code == 200


def test_v3_vpn_wireguard_keygen_peers_and_configs(tmp_path: Path):
    import base64
    from app.vpn_manager import generate_wireguard_keypair

    priv, pub = generate_wireguard_keypair()
    assert len(base64.b64decode(priv)) == 32
    assert len(base64.b64decode(pub)) == 32
    assert priv != pub

    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    r_cfg = client.put(
        "/api/vpn/settings",
        json={
            "enabled": False,
            "interface": "wg0",
            "listen_port": 51820,
            "address_cidr": "10.8.0.1/24",
            "endpoint_host": "vpn.example.org",
            "allowed_lan_subnets": ["10.10.20.0/24"],
        },
        headers=headers,
    )
    assert r_cfg.status_code == 200

    p1 = client.post("/api/vpn/peers", json={"name": "Notebook", "full_tunnel": True}, headers=headers)
    assert p1.status_code == 201
    assert p1.json()["peer"]["tunnel_ip"] == "10.8.0.2"
    pid = p1.json()["peer"]["id"]

    p2 = client.post("/api/vpn/peers", json={"name": "Celular", "full_tunnel": False}, headers=headers)
    assert p2.status_code == 201
    assert p2.json()["peer"]["tunnel_ip"] == "10.8.0.3"

    bundle = client.get(f"/api/vpn/peers/{pid}/config", headers=headers).json()
    assert "Endpoint = vpn.example.org:51820" in bundle["config_text"]
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in bundle["config_text"]
    assert "PresharedKey =" in bundle["config_text"]

    p2_bundle = client.get(f"/api/vpn/peers/{p2.json()['peer']['id']}/config", headers=headers).json()
    assert "10.10.20.0/24" in p2_bundle["config_text"]
    assert "0.0.0.0/0" not in p2_bundle["config_text"]

    assert client.post(f"/api/vpn/peers/{pid}/toggle?enabled=false", headers=headers).status_code == 200
    assert client.delete(f"/api/vpn/peers/{pid}", headers=headers).status_code == 200


def test_v3_dual_wan_ecmp_and_pbr(tmp_path: Path):
    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    ecmp_cmd = app.state.zones.build_ecmp_route_cmd(
        {"interface": "eth0", "gateway": "203.0.113.1"},
        {"interface": "eth1", "gateway": "198.51.100.1"},
        3,
        1,
    )
    assert "nexthop" in ecmp_cmd and "weight" in ecmp_cmd and "3" in ecmp_cmd

    r = client.put(
        "/api/zones",
        json={
            "ports": [
                {"role": "WAN1", "interface": "eth0", "mode": "dhcp"},
                {"role": "WAN2", "interface": "eth1", "mode": "dhcp"},
                {"role": "LAN", "interface": "eth2", "mode": "static", "address": "10.10.20.1/24"},
                {"role": "LAN_BACKUP", "interface": None, "mode": "manual"},
            ],
            "apply_network": False,
            "apply_firewall_rules": True,
            "failover": {"enabled": False, "mode": "load_balance", "check_host": "1.1.1.1", "interval_seconds": 15, "wan1_weight": 2, "wan2_weight": 1},
            "pbr_rules": [{"name": "Backup via WAN2", "source": "10.10.30.0/24", "target_wan": "WAN2"}],
        },
        headers=headers,
    )
    assert r.status_code == 200
    assert r.json()["status"]["failover"]["mode"] == "load_balance"
    assert len(r.json()["status"]["pbr_rules"]) == 1


def test_v3_system_monitor_diag_and_full_backup(tmp_path: Path):
    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Health & overview enrichment
    ov = client.get("/api/overview", headers=headers).json()
    assert "health" in ov and "ips_summary" in ov and "vpn_summary" in ov

    # SQLite sample persistence
    app.state.system_monitor._record_sample(app.state.system_monitor.get_health())
    hist = client.get("/api/system/history?hours=1", headers=headers).json()
    assert len(hist["samples"]) >= 1

    # Alert secret preservation
    client.put(
        "/api/system/alerts/settings",
        json={"enabled": False, "telegram_bot_token": "SECRET_TG_TOKEN", "telegram_chat_id": "12345"},
        headers=headers,
    )
    r_keep = client.put(
        "/api/system/alerts/settings",
        json={"enabled": False, "telegram_bot_token": "", "telegram_chat_id": "12345"},
        headers=headers,
    )
    assert r_keep.json()["config"]["has_telegram_token"] is True
    assert r_keep.json()["config"]["telegram_bot_token"] == ""

    # Diagnostic rejects shell injection attempts
    bad_diag = client.post("/api/system/diag", json={"tool": "ping", "target": "1.1.1.1; rm -rf /"}, headers=headers)
    assert bad_diag.status_code == 422

    # Full backup export redacts secrets by default & ignores disallowed filenames on import
    bundle = client.get("/api/backup/export-full", headers=headers).json()
    assert bundle["schema"] == "fw-backup/v8"
    assert bundle["configs"]["alerts.json"]["telegram_bot_token"] is None

    bundle["configs"]["../evil.json"] = {"hack": True}
    imp = client.post("/api/backup/import-full", json={"bundle": bundle, "apply_firewall": True}, headers=headers)
    assert imp.status_code == 200
    assert "../evil.json" in imp.json()["skipped_files"]
    assert imp.json()["firewall_applied"] is True
    # Local telegram token survived redacted restore!
    assert app.state.system_monitor.load_config()["telegram_bot_token"] == "SECRET_TG_TOKEN"


# ============================================================
# v4.0 Tests: Control Center, Security Score, Objects, Capture, Revisions
# ============================================================

def test_v4_control_center_and_security_score(tmp_path: Path):
    client, _app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    score = client.get("/api/system/security-score", headers=headers).json()
    assert 0 <= score["score"] <= score["max_score"]
    assert score["grade"] in ("A", "B", "C", "D", "F")
    assert len(score["checks"]) == 10

    cc = client.get("/api/control-center", headers=headers).json()
    for key in ("firewall", "system", "health", "posture", "zones", "ips", "access", "vpn", "qos", "objects_count", "top_hosts"):
        assert key in cc
    assert cc["objects_count"] >= 5


def test_v4_objects_crud_and_validation(tmp_path: Path):
    client, _app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    initial = client.get("/api/objects", headers=headers).json()
    assert initial["total"] >= 5
    # Built-in cannot be deleted
    assert client.delete("/api/objects/obj_rfc1918", headers=headers).status_code == 400

    # Create host, service, and invalid service
    r_host = client.post("/api/objects", json={"name": "ERP_Server", "obj_type": "host", "value": "10.10.20.40"}, headers=headers)
    assert r_host.status_code == 201
    oid = r_host.json()["object"]["id"]

    r_svc = client.post("/api/objects", json={"name": "App_Custom", "obj_type": "service", "value": "tcp:8443,9000"}, headers=headers)
    assert r_svc.status_code == 201

    assert client.post("/api/objects", json={"name": "Bad_Svc", "obj_type": "service", "value": "rm -rf"}, headers=headers).status_code == 422
    assert client.delete(f"/api/objects/{oid}", headers=headers).status_code == 200


def test_v4_packet_capture_parser_and_validation(tmp_path: Path):
    from app.models import PacketCaptureRequest
    from app.packet_capture import build_bpf_filter, parse_tcpdump_output

    sample = (
        "12:00:01.123456 IP 10.10.20.5.54321 > 1.1.1.1.53: 1234+ A? example.com. (30)\n"
        "12:00:01.223456 IP 10.10.20.5.55111 > 93.184.216.34.443: Flags [S], length 0\n"
    )
    parsed = parse_tcpdump_output(sample)
    assert parsed["count"] == 2
    assert parsed["packets"][0]["protocol"] == "DNS"
    assert parsed["packets"][0]["src_ip"] == "10.10.20.5"
    assert parsed["packets"][1]["protocol"] == "HTTPS"
    assert parsed["top_talkers"][0]["ip"] == "10.10.20.5"

    req = PacketCaptureRequest(interface="eth0", protocol="https", host="10.10.20.5", port=443)
    assert build_bpf_filter(req) == ["tcp port 443 and host 10.10.20.5 and port 443"]

    client, _app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/diagnostics/capture", json={"interface": "eth0;id", "protocol": "all"}, headers=headers).status_code == 422


def test_v4_rolling_backup_history(tmp_path: Path):
    client, _app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    created = client.post("/api/backup/history?label=pre-v4", headers=headers)
    assert created.status_code == 201
    fname = created.json()["filename"]
    assert fname.endswith("-pre-v4.json")

    hist = client.get("/api/backup/history", headers=headers).json()["history"]
    assert any(h["filename"] == fname for h in hist)

    # Path traversal blocked
    assert client.delete("/api/backup/history/..%2Fsecret.json", headers=headers).status_code in (400, 404)

    rst = client.post(f"/api/backup/history/{fname}/restore?apply_firewall=false", headers=headers)
    assert rst.status_code == 200
    assert client.delete(f"/api/backup/history/{fname}", headers=headers).status_code == 200


# ============================================================
# v6.0 Tests: Dedicated Suricata IDS/IPS & EVE JSON SIEM
# ============================================================


def test_v6_suricata_parsers_stats_events_and_csv():
    from app.ids_engine_manager import (
        IdsEngineError,
        export_alerts_csv,
        parse_ethtool_offloads,
        parse_suricata_eve_events,
        parse_suricata_eve_lines,
        parse_suricata_eve_stats,
        validate_ids_rule,
    )

    good = validate_ids_rule('alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH Probe"; flags:S; sid:9100099; rev:1;)')
    assert good["sid"] == 9100099
    assert good["msg"] == "SSH Probe"
    assert good["action"] == "alert"

    for bad_rule in (
        "",
        "# commented rule",
        "rm -rf /",
        'alert tcp any any -> any 80 (msg:"No SID";)',
        'alert tcp any any -> any 80 (msg:"Bad parens"; sid:9100001;',
        "alert tcp any any -> any 80\nalert tcp any any -> any 443 (sid:9100002;)",
    ):
        with pytest.raises(IdsEngineError):
            validate_ids_rule(bad_rule)

    eve_lines = [
        json.dumps({"event_type": "dns", "timestamp": "2027-01-02T10:00:00Z", "src_ip": "10.10.20.15", "dest_ip": "8.8.8.8", "dest_port": 53, "proto": "UDP", "dns": {"type": "query", "rrname": "evil.example", "rrtype": "TXT"}}),
        json.dumps({"event_type": "tls", "timestamp": "2027-01-02T10:00:01Z", "src_ip": "10.10.20.15", "dest_ip": "198.51.100.8", "dest_port": 443, "proto": "TCP", "tls": {"sni": "c2.example", "version": "TLS 1.3", "ja3": {"hash": "abc123def4567890"}}}),
        json.dumps({
            "event_type": "alert",
            "timestamp": "2027-01-02T10:00:02Z",
            "proto": "TCP",
            "src_ip": "198.51.100.42",
            "src_port": 54321,
            "dest_ip": "10.10.20.1",
            "dest_port": 80,
            "http": {"hostname": "app.local"},
            "alert": {
                "severity": 1,
                "signature_id": 9000003,
                "signature": "=FW-IDS Tentativa SQL Injection HTTP",
                "category": "Web Application Attack",
                "action": "blocked",
            },
        }),
        json.dumps({
            "event_type": "stats",
            "timestamp": "2027-01-02T10:00:10Z",
            "stats": {
                "uptime": 3600,
                "capture": {"kernel_packets": 9900, "kernel_drops": 100},
                "decoder": {"bytes": 1048576},
                "flow": {"memuse": 16 * 1024 * 1024},
                "detect": {"alert": 7},
            },
        }),
    ]

    alerts = parse_suricata_eve_lines(eve_lines, action="blocked", search="app.local")
    assert len(alerts) == 1
    assert alerts[0]["engine"] == "suricata"
    assert alerts[0]["severity"] == 1
    assert alerts[0]["detail"] == "app.local"
    assert parse_suricata_eve_lines(eve_lines, action="allowed") == []

    # Formula-injection safe CSV export
    csv_out = export_alerts_csv(alerts)
    assert "'=FW-IDS Tentativa SQL Injection HTTP" in csv_out

    # EVE protocol explorer (DNS/TLS/JA3)
    events = parse_suricata_eve_events(eve_lines, event_type="tls")
    assert len(events) == 1
    assert events[0]["detail"] == "c2.example"
    assert "abc123def456" in events[0]["extra"]
    assert len(parse_suricata_eve_events(eve_lines, event_type="all")) == 2

    # Stats parser
    stats = parse_suricata_eve_stats(eve_lines)
    assert stats["available"] is True
    assert stats["kernel_packets"] == 9900
    assert stats["kernel_drops"] == 100
    assert stats["drop_pct"] == 1.0
    assert stats["flow_memuse_mb"] == 16.0

    # ethtool offload parser
    offloads = parse_ethtool_offloads("generic-receive-offload: off\nlarge-receive-offload: off [fixed]\ntcp-segmentation-offload: on\n")
    assert offloads == {"GRO": "off", "LRO": "off", "TSO": "on"}


def test_v6_suricata_api_profiles_export_and_control_center(tmp_path: Path):
    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    st = client.get("/api/ids", headers=headers)
    assert st.status_code == 200
    body = st.json()
    assert len(body["builtin_signatures"]) == 15
    assert len(body["rule_templates"]) == 6
    assert "snort_config" not in body["previews"]
    assert "low-mem" in body["profiles"] and "high-throughput" in body["profiles"]

    # Legacy Snort download endpoint is removed
    assert client.post("/api/ids/snort/download", headers=headers).status_code in (404, 405)

    # Enable Suricata IPS mode with low-mem profile + EVE modules
    upd = client.put(
        "/api/ids/settings",
        json={
            "suricata_enabled": True,
            "suricata_mode": "ips",
            "suricata_profile": "low-mem",
            "suricata_interfaces": ["ens4", "ens6"],
            "suricata_nfq_num": 0,
            "suricata_nfq_bypass": True,
            "suricata_sources": ["et/open", "sslbl/ja3-fingerprints"],
            "eve_log_http": True,
            "eve_log_dns": True,
            "eve_log_tls": True,
            "eve_log_stats": True,
            "home_net": "10.10.20.0/24,192.168.1.0/24",
            "auto_block_enabled": True,
            "auto_block_min_severity": 1,
            "auto_block_ttl_minutes": 90,
            "enabled_builtin_sids": [9000001, 9000003, 9000011, 9000015],
        },
        headers=headers,
    )
    assert upd.status_code == 200
    previews = upd.json()["status"]["previews"]
    assert "max-pending-packets: 512" in previews["suricata_yaml"]
    assert "ja3: yes" in previews["suricata_yaml"]
    for req_var in ("HTTP_SERVERS:", "SMTP_SERVERS:", "SQL_SERVERS:", "DNS_SERVERS:", "ENIP_SERVER:", "FILE_DATA_PORTS:", "GENEVE_PORTS:", "VXLAN_PORTS:", "TEREDO_PORTS:"):
        assert req_var in previews["suricata_yaml"], f"Missing Suricata var {req_var}"
    assert "drop http any any -> any any" in previews["custom_rules"]
    assert "sid:9000011;" in previews["custom_rules"]
    assert "sid:9000015;" in previews["custom_rules"]
    assert "sid:9000002;" not in previews["custom_rules"]

    # Ensure every builtin signature and template hex-encodes ';' inside content:"..."
    import re as _re
    from app.ids_engine_manager import BUILTIN_SIGNATURES, SURICATA_RULE_TEMPLATES
    for item in [*BUILTIN_SIGNATURES, *SURICATA_RULE_TEMPLATES]:
        for match in _re.finditer(r'content\s*:\s*"([^"]*)"', item["rule"]):
            assert ";" not in match.group(1), f"Unescaped ';' in Suricata content: {item}"
    shellshock = next(s for s in BUILTIN_SIGNATURES if s["sid"] == 9000006)
    assert "|3B|" in shellshock["rule"]

    # Security posture credits Suricata cleanly
    sc = client.get("/api/system/security-score", headers=headers).json()
    assert sc["max_score"] == 100
    assert sc["suricata_active"] is True
    assert sc["suricata_mode"] == "ips"
    assert "snort_active" not in sc
    assert next(c for c in sc["checks"] if c["id"] == "ips_enabled")["passed"] is True

    # Invalid HOME_NET & rule rejected
    assert client.put("/api/ids/settings", json={"home_net": "not-a-cidr;id"}, headers=headers).status_code == 422
    assert client.post("/api/ids/rules", json={"rule": "invalid rule syntax here"}, headers=headers).status_code == 400

    # Custom rule CRUD + SID suppression
    add_r = client.post(
        "/api/ids/rules",
        json={"rule": 'drop tcp any any -> any 23 (msg:"FW-CUSTOM Bloqueio Telnet"; flags:S; sid:9100001; rev:1;)'},
        headers=headers,
    )
    assert add_r.status_code == 201
    assert "sid:9100001;" in add_r.json()["status"]["previews"]["custom_rules"]
    assert client.post("/api/ids/suppress/9100001", headers=headers).status_code == 200
    assert "sid:9100001;" not in client.get("/api/ids", headers=headers).json()["previews"]["custom_rules"]
    assert client.delete("/api/ids/suppress/9100001", headers=headers).status_code == 200
    assert client.delete("/api/ids/rules/9100001", headers=headers).status_code == 200
    assert client.delete("/api/ids/rules/9999999", headers=headers).status_code == 404

    # Test, reload, stats endpoints work cleanly even without binary installed
    tst = client.post("/api/ids/test", headers=headers)
    assert tst.status_code == 200 and "suricata" in tst.json() and "snort" not in tst.json()
    assert client.post("/api/ids/reload", headers=headers).status_code == 200
    assert client.get("/api/ids/stats", headers=headers).status_code == 200

    # EVE alerts, search, export CSV/JSON, events & Control Center
    eve_file = tmp_path / "eve.json"
    eve_file.write_text(
        json.dumps({
            "event_type": "alert",
            "timestamp": "2027-01-02T11:00:00Z",
            "proto": "TCP",
            "src_ip": "198.51.100.55",
            "src_port": 44444,
            "dest_ip": "10.10.20.1",
            "dest_port": 80,
            "alert": {"severity": 1, "signature_id": 9000003, "signature": "SQLi Test", "category": "exploit", "action": "blocked"},
        })
        + "\n"
        + json.dumps({
            "event_type": "dns",
            "timestamp": "2027-01-02T11:00:05Z",
            "src_ip": "10.10.20.20",
            "dest_ip": "1.1.1.1",
            "dest_port": 53,
            "proto": "UDP",
            "dns": {"type": "query", "rrname": "portal.local", "rrtype": "A"},
        })
        + "\n",
        encoding="utf-8",
    )
    ids_cfg = app.state.ids_engines.load_config()
    ids_cfg["suricata_eve_path"] = str(eve_file)
    app.state.ids_engines.save_config(ids_cfg)

    alerts = client.get("/api/ids/alerts?severity=1&action=blocked&search=198.51.100.55", headers=headers)
    assert alerts.status_code == 200
    assert alerts.json()["summary"]["total"] == 1
    assert alerts.json()["summary"]["top_attackers"][0]["ip"] == "198.51.100.55"

    csv_exp = client.get("/api/ids/alerts/export?fmt=csv", headers=headers)
    assert csv_exp.status_code == 200
    assert "SQLi Test" in csv_exp.text
    assert client.get("/api/ids/alerts/export?fmt=json", headers=headers).status_code == 200

    ev_res = client.get("/api/ids/events?event_type=dns&search=portal", headers=headers)
    assert ev_res.status_code == 200
    assert ev_res.json()["counts"]["dns"] == 1

    cc = client.get("/api/control-center", headers=headers)
    assert cc.status_code == 200
    ids_cc = cc.json()["ids_engines"]
    assert ids_cc["suricata_enabled"] is True
    assert ids_cc["suricata_profile"] == "low-mem"
    assert "snort_enabled" not in ids_cc
    assert ids_cc["alerts_total"] == 1
    assert ids_cc["alerts_critical"] == 1


# ============================================================
# v5.1 / v6.0 Tests: Firewall Packages & Modules Manager
# ============================================================


def test_v51_packages_parser_and_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import app.packages_manager as pm_mod
    from app.packages_manager import parse_dpkg_query_output

    sample_dpkg = "\n".join([
        "nftables\tii \t1.0.9-1",
        "dnsutils\tii \t1:9.20.30",
        "ethtool\tiU \t1:6.11-1",
        "librte-eal25\tiU \t24.11.8",
        "dnsmasq\trc \t2.91-1",
    ])
    parsed = parse_dpkg_query_output(sample_dpkg)
    assert parsed["nftables"]["state"] == "installed"
    assert parsed["dnsutils"]["state"] == "installed"
    assert parsed["ethtool"]["state"] == "broken"
    assert parsed["librte-eal25"]["state"] == "broken"
    assert parsed["dnsmasq"]["state"] == "removed"

    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    pkg_mgr = app.state.packages
    monkeypatch.setattr(pkg_mgr, "_has_apt", lambda: True)
    monkeypatch.setattr(pkg_mgr, "_query_dpkg", lambda: parsed)
    monkeypatch.setattr(pkg_mgr, "_check_apt_availability", lambda force=False: {})
    monkeypatch.setattr(pm_mod, "detect_cpu_sse42", lambda: False)

    res = client.get("/api/packages", headers=headers)
    assert res.status_code == 200
    body = res.json()
    assert body["has_sse42"] is False
    assert body["broken_count"] == 2
    by_name = {p["name"]: p for p in body["packages"]}
    assert "snort" not in by_name and "fwsnort" not in by_name
    assert "ethtool" in by_name
    assert by_name["nftables"]["state"] == "installed"
    assert by_name["nftables"]["can_remove"] is False
    assert "iptables" not in by_name and "ipset" not in by_name
    assert by_name["bind9-dnsutils"]["state"] == "installed"
    assert by_name["bind9-dnsutils"]["matched_package"] == "dnsutils"
    assert by_name["ethtool"]["state"] == "broken"
    assert by_name["suricata"]["state"] == "incompatible_cpu"
    assert by_name["suricata"]["can_install"] is False
    assert by_name["dnsmasq"]["state"] == "missing"
    assert by_name["dnsmasq"]["can_install"] is True

    # Allowlist rejects arbitrary or removed package names
    assert client.post("/api/packages/netcat-openbsd;id/install", headers=headers).status_code == 400
    assert client.post("/api/packages/snort/install", headers=headers).status_code == 400
    # Essential package cannot be removed
    assert client.post("/api/packages/nftables/remove", headers=headers).status_code == 400
    # SSE4.2 guard blocks Suricata on CPUs lacking SSE4.2
    assert client.post("/api/packages/suricata/install", headers=headers).status_code == 400
    # Job endpoint always returns clean status
    job = client.get("/api/packages/job", headers=headers)
    assert job.status_code == 200
    assert job.json()["running"] is False


# ============================================================
# v7.0 Tests: NGFW 4-Layer Stack (L7/DNSBL, CrowdSec, Zeek, SIEM)
# ============================================================


def test_v7_ngfw_4layers_api_and_parsers(tmp_path: Path):
    import socket as _socket

    from app.crowdsec_manager import (
        CrowdSecError,
        parse_cscli_collections,
        parse_cscli_decisions,
        validate_ip_target,
    )
    from app.ngfw_l7_manager import NgfwL7Error, normalize_domain, parse_dnsbl_text
    from app.zeek_siem_manager import (
        format_siem_payload,
        parse_zeek_json_logs,
        send_siem_event,
    )

    # 1. DNSBL & domain normalization helpers
    assert normalize_domain("https://www.Exemplo.COM/path") == "exemplo.com"
    try:
        normalize_domain("invalid domain; rm -rf /")
        raise AssertionError("Expected NgfwL7Error for invalid domain")
    except NgfwL7Error:
        pass

    raw_feed = "\n".join([
        "# Comment",
        "0.0.0.0 localhost",
        "0.0.0.0 evil-c2.example",
        "127.0.0.1 phishing.example # inline note",
        "*.tracker.example",
        "evil-c2.example",  # duplicate
        "not_a_domain",
    ])
    parsed_feed = parse_dnsbl_text(raw_feed, max_entries=100)
    assert parsed_feed == ["evil-c2.example", "phishing.example", "tracker.example"]

    # 2. CrowdSec parsers & IP validation
    assert validate_ip_target("203.0.113.5") == "203.0.113.5"
    assert validate_ip_target("198.51.100.42/24") == "198.51.100.0/24"
    try:
        validate_ip_target("bad;ip")
        raise AssertionError("Expected CrowdSecError")
    except CrowdSecError:
        pass

    cs_decisions = parse_cscli_decisions(json.dumps([{
        "id": 7,
        "scenario": "crowdsecurity/ssh-bf",
        "created_at": "2027-01-02T10:00:00Z",
        "decisions": [{"id": 99, "value": "203.0.113.99", "type": "ban", "scope": "Ip", "origin": "crowdsec", "duration": "4h"}],
    }]))
    assert len(cs_decisions) == 1 and cs_decisions[0]["value"] == "203.0.113.99"
    cs_cols = parse_cscli_collections(json.dumps({"collections": [{"name": "crowdsecurity/suricata", "status": "enabled", "local_version": "0.1"}]}))
    assert cs_cols[0]["name"] == "crowdsecurity/suricata"

    # 3. Zeek JSON log parser & SIEM payload formatter + real UDP loopback send
    zeek_lines = [
        json.dumps({"ts": 1767348000, "id.orig_h": "10.10.20.15", "id.resp_h": "1.1.1.1", "id.resp_p": 443, "proto": "tcp", "service": "ssl", "conn_state": "SF", "orig_bytes": 500, "resp_bytes": 2400}),
    ]
    z_conn = parse_zeek_json_logs(zeek_lines, log_type="conn")
    assert z_conn[0]["src_ip"] == "10.10.20.15" and "ssl" in z_conn[0]["detail"]

    z_dns = parse_zeek_json_logs([json.dumps({"ts": 1767348001, "id.orig_h": "10.10.20.15", "id.resp_h": "10.10.20.1", "id.resp_p": 53, "proto": "udp", "query": "corp.local", "qtype_name": "A", "rcode_name": "NOERROR"})], log_type="dns")
    assert "corp.local" in z_dns[0]["detail"]

    gelf_bytes = format_siem_payload({"source": "suricata", "severity": 2, "message": "ET Scan"}, fmt="gelf", hostname="fw-lab")
    gelf_doc = json.loads(gelf_bytes.decode("utf-8"))
    assert gelf_doc["version"] == "1.1" and gelf_doc["host"] == "fw-lab" and gelf_doc["_fw_source"] == "suricata"

    syslog_bytes = format_siem_payload({"source": "dnsbl", "severity": 4, "message": "Blocked C2"}, fmt="syslog_json", hostname="fw-lab")
    syslog_text = syslog_bytes.decode("utf-8")
    assert syslog_text.startswith("<132>1 ") and "fw-ngfw" in syslog_text and "Blocked C2" in syslog_text

    # Real UDP loopback delivery
    rx = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(2.0)
    udp_port = rx.getsockname()[1]
    try:
        send_res = send_siem_event(
            {"siem_host": "127.0.0.1", "siem_port": udp_port, "siem_protocol": "udp", "siem_format": "gelf"},
            {"source": "fw_test", "message": "Loopback SIEM OK"},
            hostname="fw-test",
        )
        assert send_res["ok"] is True
        raw_pkt, _ = rx.recvfrom(4096)
        pkt_doc = json.loads(raw_pkt.decode("utf-8"))
        assert pkt_doc["short_message"] == "Loopback SIEM OK"
    finally:
        rx.close()

    # 4. API endpoints end-to-end
    client, app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # L7 update with whitelist override
    app.state.ngfw_l7.dnsbl_dir.mkdir(parents=True, exist_ok=True)
    (app.state.ngfw_l7.dnsbl_dir / "urlhaus.txt").write_text("bad.example\nallowed.example\n", encoding="utf-8")
    l7_res = client.put(
        "/api/ngfw/l7",
        json={
            "enabled": True,
            "blocked_apps": ["gambling", "crypto_mining"],
            "dnsbl_feeds": ["urlhaus"],
            "custom_blocked_domains": ["custom-block.example", "allowed.example"],
            "whitelist_domains": ["allowed.example"],
            "sinkhole_ip": "0.0.0.0",
        },
        headers=headers,
    )
    assert l7_res.status_code == 200
    l7_st = l7_res.json()["status"]
    assert "bad.example" in l7_st["preview_head"]
    assert "custom-block.example" in l7_st["preview_head"]
    assert "allowed.example" not in l7_st["preview_head"]
    assert l7_st["total_blocked_domains"] >= 20

    # CrowdSec update
    cs_res = client.put(
        "/api/ngfw/crowdsec",
        json={"enabled": True, "acquire_suricata": True, "acquire_ssh": True, "acquire_squid": False, "default_ban_duration": "12h"},
        headers=headers,
    )
    assert cs_res.status_code == 200
    assert "/var/log/suricata/eve.json" in cs_res.json()["status"]["acquis_yaml"]

    # Bad CrowdSec duration rejected
    assert client.put("/api/ngfw/crowdsec", json={"default_ban_duration": "bad"}, headers=headers).status_code == 400

    # Zeek & SIEM update + logs + SIEM test endpoint
    zk_log_dir = tmp_path / "zeek_logs"
    zk_log_dir.mkdir(parents=True, exist_ok=True)
    (zk_log_dir / "dns.log").write_text(
        json.dumps({"ts": 1767348001, "id.orig_h": "10.10.20.9", "id.resp_h": "10.10.20.1", "id.resp_p": 53, "proto": "udp", "query": "test.local", "qtype_name": "A", "rcode_name": "NOERROR"}) + "\n",
        encoding="utf-8",
    )
    zcfg = app.state.zeek_siem.load_config()
    zcfg["zeek_log_dir"] = str(zk_log_dir)
    app.state.zeek_siem.save_config(zcfg)

    zk_res = client.put(
        "/api/ngfw/zeek-siem",
        json={
            "zeek_enabled": True,
            "zeek_interface": "ens6",
            "siem_enabled": True,
            "siem_format": "syslog_json",
            "siem_protocol": "udp",
            "siem_host": "127.0.0.1",
            "siem_port": 514,
            "siem_sources": ["audit", "suricata", "zeek"],
        },
        headers=headers,
    )
    assert zk_res.status_code == 200
    assert "ens6" in zk_res.json()["status"]["local_zeek"]

    logs_res = client.get("/api/ngfw/zeek/logs?log_type=dns&search=test.local", headers=headers)
    assert logs_res.status_code == 200
    assert logs_res.json()["total"] == 1

    # Overview & Control Center ngfw_layers
    ov = client.get("/api/ngfw/overview", headers=headers)
    assert ov.status_code == 200
    assert ov.json()["lan_l7"]["config"]["enabled"] is True

    cc = client.get("/api/control-center", headers=headers)
    assert cc.status_code == 200
    nl = cc.json()["ngfw_layers"]
    assert nl["lan_l7_dnsbl"]["enabled"] is True
    assert nl["crowdsec"]["enabled"] is True
    assert nl["zeek_siem"]["zeek_enabled"] is True
    assert nl["zeek_siem"]["siem_format"] == "syslog_json"

    # Central de Pacotes lists all 30 packages including NGFW & SIEM
    pkgs = client.get("/api/packages", headers=headers).json()["packages"]
    names = {p["name"] for p in pkgs}
    assert len(pkgs) == 35
    assert {"nftables", "crowdsec", "crowdsec-firewall-bouncer-nftables", "zeek-lts", "wazuh-agent"}.issubset(names)


# ============================================================
# v8.0 Phase 1 Tests: Native nftables (inet, O(1) sets, atomic export)
# ============================================================


def test_v8_phase1_nftables_sets_inet_and_atomic_export(tmp_path: Path):
    from app.nftables_manager import render_base_tables_nft

    # 1. Base skeleton creates unified inet tables and safe O(1) set flags
    skeleton = render_base_tables_nft()
    assert "table inet fw_filter" in skeleton
    assert "table inet fw_nat" in skeleton
    assert "table inet fw_mangle" in skeleton
    assert "set ips_whitelist" in skeleton
    assert "set ips_banlist" in skeleton
    assert "set crowdsec_ban_v4" in skeleton
    assert "set crowdsec_ban_v6" in skeleton
    assert "set quarantine_v4" in skeleton
    assert "set net_objects_v4" in skeleton
    assert "set fw_syn_in" in skeleton
    # Verify auto-merge is NEVER combined with flags interval, timeout
    for block in skeleton.split("set "):
        if "flags interval, timeout" in block:
            assert "auto-merge" not in block.split("}")[0]

    # 2. IPv6 DNAT / SNAT & rule compilation
    cfg = make_settings(tmp_path)
    net = MagicMock(spec=NetworkManager)
    net.get_hostname.return_value = "fw-v8"
    net.get_interfaces.return_value = []
    net.get_routes.return_value = []
    fw = NftablesManager(cfg, net)

    dnat6 = RuleCreate(
        table="nat",
        chain="PREROUTING",
        protocol="tcp",
        dport="443",
        target="DNAT",
        to_destination="[2001:db8::10]:8443",
    )
    assert "dnat ip6 to [2001:db8::10]:8443" in fw.build_nft_rule_expr(dnat6)

    # 3. Atomic export replaces only FW tables (preserves CrowdSec/external tables)
    fw._exec_nft = MagicMock(return_value=SAMPLE_NFT_TEXT_TABLE)  # type: ignore[method-assign]
    exported = fw.export_rules()
    assert "flush ruleset" not in exported
    assert "add table inet fw_filter" in exported
    assert "delete table inet fw_filter" in exported
    assert "add table inet fw_nat" in exported
    assert "delete table inet fw_nat" in exported

    # 4. API endpoints for O(1) nftables sets CRUD
    client, app, settings, real_fw = _make_v3_client(tmp_path)
    applied_scripts: list[str] = []
    real_fw.apply_nft_script = MagicMock(side_effect=lambda s, dry_run=False, timeout=20: applied_scripts.append(s) or "")  # type: ignore[method-assign]
    real_fw.list_table = MagicMock(return_value=parse_nft_json_table("filter", SAMPLE_NFT_FILTER_JSON))  # type: ignore[method-assign]

    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    r_sets = client.get("/api/firewall/sets?table=filter", headers=headers)
    assert r_sets.status_code == 200
    assert r_sets.json()["backend"] == "nftables"
    assert r_sets.json()["sets"][0]["name"] == "ips_whitelist"

    r_add = client.post(
        "/api/firewall/sets/quarantine_v4/elements",
        json={"element": "10.10.20.99", "timeout": "30m"},
        headers=headers,
    )
    assert r_add.status_code == 201
    assert any("10.10.20.99 timeout 30m" in s for s in applied_scripts)

    r_bad = client.post(
        "/api/firewall/sets/nonexistent_set/elements",
        json={"element": "10.10.20.99"},
        headers=headers,
    )
    assert r_bad.status_code == 400

    r_del = client.delete("/api/firewall/sets/quarantine_v4/elements?element=10.10.20.99", headers=headers)
    assert r_del.status_code == 200
    assert any("delete element inet fw_filter quarantine_v4 { 10.10.20.99 }" in s for s in applied_scripts)

    # 5. CrowdSec status targets nftables bouncer package
    cs_st = app.state.crowdsec.get_status()
    assert cs_st["system"]["bouncer_package"] == "crowdsec-firewall-bouncer-nftables"


# ============================================================
# v8.0 Phase 2 Tests: Split-Privilege RPC, SO_PEERCRED, Ring-Buffer, /metrics
# ============================================================


def test_v8_phase2_rpc_allowlist_peercred_and_unix_socket(tmp_path: Path):
    import asyncio
    import os
    import threading
    from app.engine_client import EngineClient, EngineRpcError
    from app.engine_daemon import EngineDaemon, is_peer_authorized
    from app.engine_protocol import ALLOWED_PACKAGES, ESSENTIAL_PACKAGES, validate_rpc_request

    # 1. Immutable 35-package allowlist & zero arbitrary shell actions
    assert len(ALLOWED_PACKAGES) == 35
    assert "nftables" in ESSENTIAL_PACKAGES
    for forbidden_action in ("exec_cmd", "run_shell", "bash", "apt_exec"):
        with pytest.raises(ValueError):
            validate_rpc_request({"id": "1", "action": forbidden_action, "params": {}})

    # Extra unknown params rejected (extra='forbid')
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "2", "action": "update_nft_set", "params": {"set_name": "ips_banlist", "op": "add", "element": "1.2.3.4", "shell": "id"}})

    # Arbitrary package name or flags rejected
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "3", "action": "package_install", "params": {"package": "netcat-openbsd"}})
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "4", "action": "package_install", "params": {"package": "-o Dpkg::Options::=--force"}})

    # Invalid systemd unit rejected
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "5", "action": "restart_service", "params": {"unit": "ssh;id"}})

    # 2. SO_PEERCRED authorization logic
    assert is_peer_authorized((123, 0, 0), {999}, {999}) is True
    assert is_peer_authorized((124, 999, 998), {999}, {998}) is True
    assert is_peer_authorized((125, 999, 1000), {999}, {998}) is False
    assert is_peer_authorized((126, 1000, 998), {999}, {998}) is False
    assert is_peer_authorized(None, {999}, {998}) is False

    # 3. Real Unix Domain Socket round-trip between EngineDaemon and EngineClient
    cfg = make_settings(tmp_path)
    sock_path = tmp_path / "engine.sock"
    daemon = EngineDaemon(
        settings=cfg,
        socket_path=sock_path,
        allowed_uids={os.getuid()},
        allowed_gids={os.getgid()},
        enable_background_loops=False,
    )
    daemon.telemetry.sample_once(force_slow=True)
    daemon.telemetry.flush_sqlite()

    loop = asyncio.new_event_loop()
    ready = threading.Event()

    async def _run_srv():
        t = asyncio.create_task(daemon.serve())
        for _ in range(50):
            if sock_path.exists():
                break
            await asyncio.sleep(0.02)
        ready.set()
        return t

    srv_task_holder: list = []

    def _thread_main():
        asyncio.set_event_loop(loop)
        t = loop.run_until_complete(_run_srv())
        srv_task_holder.append(t)
        try:
            loop.run_until_complete(t)
        except asyncio.CancelledError:
            pass

    th = threading.Thread(target=_thread_main, daemon=True)
    th.start()
    assert ready.wait(timeout=3.0)

    try:
        client = EngineClient(sock_path, timeout=5.0)
        ping = client.ping()
        assert ping["status"] == "ok"
        assert ping["phase"] == 2
        assert ping["allowed_packages_count"] == 35

        snap = client.call("get_telemetry_snapshot", {"window_seconds": 300})
        assert snap["max_samples"] == 900
        assert snap["samples_in_buffer"] >= 1
        assert "health" in snap and "interfaces" in snap

        hist = client.call("get_telemetry_history", {"hours": 1})
        assert len(hist["samples"]) >= 1

        # Reject essential package removal directly inside fw-engine
        with pytest.raises(EngineRpcError):
            client.call("package_remove", {"package": "nftables"})
        # Reject unknown action directly inside fw-engine
        with pytest.raises(EngineRpcError):
            client.call("exec_shell", {"cmd": "id"})

        # FastAPI wired to real RPC socket exposes /api/engine/status & /metrics
        rpc_cfg = make_settings(tmp_path / "web")
        object.__setattr__(rpc_cfg, "engine_socket_path", sock_path)
        object.__setattr__(rpc_cfg, "engine_mode", "rpc")
        object.__setattr__(rpc_cfg, "metrics_token", "prom-secret-token")
        rpc_app = create_app(settings=rpc_cfg, engine_client=client)
        tc = TestClient(rpc_app)

        assert tc.get("/api/health").json()["engine_mode"] == "rpc"
        assert tc.get("/api/health").json()["engine_up"] is True

        # /metrics rejects missing or wrong token
        assert tc.get("/metrics").status_code == 403
        assert tc.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 403

        r_met = tc.get("/metrics", headers={"Authorization": "Bearer prom-secret-token"})
        assert r_met.status_code == 200
        assert "text/plain" in r_met.headers.get("content-type", "")
        assert "fw_engine_up 1" in r_met.text
        assert "fw_conntrack_entries" in r_met.text
        assert "fw_cpu_percent" in r_met.text
        assert "fw_memory_percent" in r_met.text
    finally:
        if srv_task_holder:
            loop.call_soon_threadsafe(srv_task_holder[0].cancel)
        th.join(timeout=3.0)
        loop.close()


def test_v8_phase2_pbkdf2_env_strip_and_systemd_hardening(tmp_path: Path):
    import stat
    from app.auth import bootstrap_admin_auth_from_env, verify_credentials

    env_file = tmp_path / "fw.env"
    env_file.write_text(
        "FIREWALL_HOST=0.0.0.0\n"
        "FIREWALL_PORT=8080\n"
        "FIREWALL_USER=admin\n"
        "FIREWALL_PASSWORD=SuperSecretInitial99\n"
        "FIREWALL_TLS=0\n",
        encoding="utf-8",
    )
    cfg = make_settings(tmp_path)
    created = bootstrap_admin_auth_from_env(cfg, env_file=env_file)
    assert created is True
    assert cfg.admin_auth_file.exists()
    assert stat.S_IMODE(cfg.admin_auth_file.stat().st_mode) == 0o640
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640

    # Plaintext password stripped from fw.env while keeping other env vars
    cleaned_env = env_file.read_text(encoding="utf-8")
    assert "FIREWALL_PASSWORD" not in cleaned_env
    assert "SuperSecretInitial99" not in cleaned_env
    assert "FIREWALL_PORT=8080" in cleaned_env
    assert verify_credentials("admin", "SuperSecretInitial99", cfg) is True

    # Verify systemd hardening directives are present in repo unit files
    root = Path(__file__).resolve().parent.parent
    eng_unit = (root / "systemd" / "fw-engine.service").read_text(encoding="utf-8")
    web_unit = (root / "systemd" / "fw-web.service").read_text(encoding="utf-8")
    tmpfiles = (root / "systemd" / "fw-tmpfiles.conf").read_text(encoding="utf-8")

    for req_eng in (
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "CAP_NET_ADMIN",
        "CAP_NET_RAW",
        "CAP_SYS_ADMIN",
        "CAP_KILL",
        "CAP_DAC_OVERRIDE",
        "app.engine_daemon",
    ):
        assert req_eng in eng_unit, f"Missing {req_eng} in fw-engine.service"

    for req_web in (
        "User=fw-ui",
        "Group=fw-ui",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "ReadWritePaths=/etc/fw /var/log/fw",
        "FW_ENGINE_MODE=rpc",
    ):
        assert req_web in web_unit, f"Missing {req_web} in fw-web.service"

    assert "/run/fw 0750 root fw-ui" in tmpfiles


def test_v8_phase3_xdp_helpers_rpc_metrics_and_api(tmp_path: Path):
    import json as _json
    import struct as _struct
    from app.engine_protocol import ALLOWED_PACKAGES, validate_rpc_request
    from app.ids_engine_manager import BUILTIN_SIGNATURES
    from app.metrics_exporter import render_prometheus_metrics
    from app.packages_manager import FIREWALL_PACKAGES
    from app.xdp_manager import (
        encode_ipv4_hash_key_hex,
        encode_lpm_v4_key_hex,
        parse_bpftool_net_attached,
        parse_bpftool_stats_dump,
        split_ipv4_targets,
    )

    # 1. Immutable allowlist parity (33 packages incl. eBPF/XDP toolchain)
    pkg_names = {p["name"] for p in FIREWALL_PACKAGES}
    assert ALLOWED_PACKAGES == pkg_names
    assert {"clang", "llvm", "bpftool", "libbpf-dev"}.issubset(ALLOWED_PACKAGES)

    # 2. BPF key encoders & IPv4/CIDR splitter
    assert encode_lpm_v4_key_hex("198.51.100.0/24") == ["18", "00", "00", "00", "c6", "33", "64", "00"]
    assert encode_ipv4_hash_key_hex("203.0.113.10/32") == ["cb", "00", "71", "0a"]
    exact, cidrs = split_ipv4_targets(["203.0.113.10", "203.0.113.10/32", "198.51.100.0/24", "2001:db8::1", "bad-ip"])
    assert exact == ["203.0.113.10"]
    assert cidrs == ["198.51.100.0/24"]

    # 3. bpftool stats dump parser (raw hex + BTF formatted formats)
    raw_dump = _json.dumps([
        {
            "key": ["01", "00", "00", "00"],
            "values": [
                {"cpu": 0, "value": [f"{b:02x}" for b in _struct.pack("<QQ", 120, 9600)]},
                {"cpu": 1, "value": [f"{b:02x}" for b in _struct.pack("<QQ", 80, 6400)]},
            ],
        },
        {
            "formatted": {
                "key": 2,
                "values": [{"cpu": 0, "value": {"packets": 55, "bytes": 4400}}],
            }
        },
        {
            "formatted": {
                "key": 0,
                "values": [{"cpu": 0, "value": {"packets": 1000, "bytes": 640000}}],
            }
        },
    ])
    parsed_stats = parse_bpftool_stats_dump(raw_dump)
    assert parsed_stats["available"] is True
    assert parsed_stats["counters"]["drop_hash"] == {"packets": 200, "bytes": 16000}
    assert parsed_stats["counters"]["drop_lpm"] == {"packets": 55, "bytes": 4400}
    assert parsed_stats["total_drops"] == 255
    assert parsed_stats["drop_bytes"] == 20400

    # 4. bpftool net list parser
    net_json = _json.dumps([
        {"xdp": [{"devname": "ens4", "mode": "driver", "id": 42, "name": "fw_xdp_edge_filter"}]},
        {"xdp": [{"devname": "ens5", "mode": "generic", "id": 42, "name": "fw_xdp_edge_filter"}]},
    ])
    attached = parse_bpftool_net_attached(net_json)
    assert attached["ens4"]["mode"] == "drv"
    assert attached["ens5"]["mode"] == "generic"

    # 5. Strict Pydantic RPC validation for xdp_* actions
    req, params = validate_rpc_request({
        "id": "x1",
        "action": "xdp_apply",
        "params": {"enabled": True, "mode": "auto", "interfaces": ["ens4", "ens5"], "syn_guard_enabled": True, "syn_pps_limit": 2500},
    })
    assert req.action == "xdp_apply" and params.syn_pps_limit == 2500
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "x2", "action": "xdp_apply", "params": {"interfaces": ["eth0;id"]}})
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "x3", "action": "xdp_update_entry", "params": {"op": "add", "target": "not-an-ip"}})
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "x4", "action": "xdp_status", "params": {"extra": 1}})

    # 6. Prometheus exporter renders fw_xdp_* metrics
    prom = render_prometheus_metrics({
        "health": {"cpu_pct": 12.5, "memory": {"pct": 33.0}, "conntrack": {"count": 10, "max": 1000}},
        "xdp": {
            "attached": attached,
            "drop_pps": 140,
            "total_drops": 255,
            "counters": parsed_stats["counters"],
            "map_entries": {"whitelist_lpm": 3, "blacklist_hash": 120, "blacklist_lpm": 450},
        },
    })
    assert "fw_xdp_enabled 1" in prom
    assert "fw_xdp_attached_interfaces 2" in prom
    assert "fw_xdp_drop_pps 140" in prom
    assert "fw_xdp_drops_total 255" in prom
    assert 'fw_xdp_packets_total{action="drop_hash"} 200' in prom
    assert 'fw_xdp_map_entries{map="blacklist_lpm"} 450' in prom

    # 7. REST API, Control Center, and /metrics integration
    client, _app, settings, _fw = _make_v3_client(tmp_path)
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    st = client.get("/api/xdp", headers=headers)
    assert st.status_code == 200
    assert "toolchain" in st.json() and "stats" in st.json()

    upd = client.put("/api/xdp/settings", json={"enabled": False, "mode": "auto", "dry_run": True, "syn_guard_enabled": True, "syn_pps_limit": 3000}, headers=headers)
    assert upd.status_code == 200
    assert upd.json()["status"]["config"]["syn_pps_limit"] == 3000

    assert client.put("/api/xdp/settings", json={"interfaces": ["ens4;rm"]}, headers=headers).status_code == 422

    cc = client.get("/api/control-center", headers=headers).json()
    assert "xdp" in cc and "edge_xdp" in cc["ngfw_layers"]

    metrics = client.get("/metrics", headers=headers)
    assert metrics.status_code == 200
    assert "fw_xdp_enabled" in metrics.text

    # 8. Suricata 9000007 / 9000008 have flow:to_server; (zero warnings)
    for sid in (9000007, 9000008):
        sig = next(s for s in BUILTIN_SIGNATURES if s["sid"] == sid)
        assert "flow:to_server;" in sig["rule"]

    # 9. Phase 3 systemd hardening directives (fw-web SAFE + fw-engine CAP_BPF)
    root = Path(__file__).resolve().parent.parent
    eng_unit = (root / "systemd" / "fw-engine.service").read_text(encoding="utf-8")
    web_unit = (root / "systemd" / "fw-web.service").read_text(encoding="utf-8")
    for cap in ("CAP_BPF", "CAP_PERFMON", "CAP_SYS_RESOURCE"):
        assert cap in eng_unit
    for d in (
        "PrivateDevices=yes",
        "ProtectHostname=yes",
        "ProtectClock=yes",
        "ProtectProc=invisible",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "LockPersonality=yes",
        "SystemCallArchitectures=native",
        "UMask=0077",
    ):
        assert d in web_unit, f"Missing {d} in fw-web.service"
    assert (root / "web" / "app" / "ebpf" / "fw_xdp.c").exists()


def test_v8_phase4_soar_ndpi_rpc_metrics_and_api(tmp_path: Path):
    import json as _json
    from datetime import datetime as _dt, timezone as _tz
    from app.engine_protocol import ALLOWED_NFT_SETS, ALLOWED_PACKAGES, validate_rpc_request
    from app.metrics_exporter import render_prometheus_metrics
    from app.ndpi_manager import parse_ndpi_reader_output
    from app.nftables_manager import BASE_FILTER_SETS
    from app.packages_manager import FIREWALL_PACKAGES
    from app.soar_engine import (
        SoarEngine,
        is_business_hours,
        progressive_ttl_minutes,
        shannon_entropy,
    )

    # 1. Package & nft set allowlist parity (35 packages incl. libndpi-bin, ldap-utils + ndpi_blocked_v4)
    assert ALLOWED_PACKAGES == {p["name"] for p in FIREWALL_PACKAGES}
    assert len(ALLOWED_PACKAGES) == 35
    assert "libndpi-bin" in ALLOWED_PACKAGES
    assert "ldap-utils" in ALLOWED_PACKAGES
    assert "ndpi_blocked_v4" in ALLOWED_NFT_SETS
    assert any(s["name"] == "ndpi_blocked_v4" for s in BASE_FILTER_SETS)

    # 2. Pure SOAR helper math
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4") > 3.6
    assert progressive_ttl_minutes(1) == (30, "30m")
    assert progressive_ttl_minutes(2) == (120, "2h")
    assert progressive_ttl_minutes(3) == (1440, "24h")
    assert progressive_ttl_minutes(4) == (10080, "7d")
    assert is_business_hours(_dt(2027, 1, 4, 10, 0, tzinfo=_tz.utc), "08:00-19:00") is True  # Monday
    assert is_business_hours(_dt(2027, 1, 4, 22, 0, tzinfo=_tz.utc), "08:00-19:00") is False
    assert is_business_hours(_dt(2027, 1, 2, 10, 0, tzinfo=_tz.utc), "08:00-19:00") is False  # Saturday

    # 3. SOAR Engine real correlation playbooks (DNS Tunnel, C2 Beacon, SSH/Exploit, Off-hours Exfil)
    client, app, settings, fw = _make_v3_client(tmp_path)
    soar = SoarEngine(settings, fw)
    cfg = soar.load_config()
    cfg["enabled"] = True
    cfg["dry_run"] = False
    cfg["dns_hits_threshold"] = 2
    cfg["beacon_min_hits"] = 6
    cfg["ssh_bruteforce_hits"] = 2
    cfg["exfil_mb_threshold"] = 200
    cfg["exfil_offhours_multiplier"] = 0.5  # 100 MB off-hours
    soar.save_config(cfg)

    # DNS Tunneling -> quarantine_v4
    dns_ev = {"source": "zeek", "event_type": "dns", "src_ip": "10.10.20.42", "dst_ip": "8.8.8.8", "dst_port": 53, "query": "a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908f7e6d5c.evil.example"}
    assert soar.process_event(dns_ev, cfg=cfg, now_ts=1000.0) == []
    res_dns = soar.process_event(dns_ev, cfg=cfg, now_ts=1005.0)
    assert len(res_dns) == 1 and res_dns[0]["playbook"] == "dns_tunneling" and res_dns[0]["action"] == "quarantine_v4"
    assert "10.10.20.42" in soar.get_status()["quarantined"][0]["ip"]

    # C2 Beaconing (every 10s exactly -> CV = 0.0 <= 0.18) -> quarantine_v4
    c2_hits = []
    for i in range(6):
        c2_hits.extend(soar.process_event(
            {"source": "zeek", "event_type": "conn", "src_ip": "10.10.20.55", "dst_ip": "203.0.113.88", "dst_port": 443, "ts": 2000.0 + i * 10.0},
            cfg=cfg, now_ts=2000.0 + i * 10.0,
        ))
    assert any(h["playbook"] == "c2_beaconing" for h in c2_hits)

    # Suricata SSH Brute-Force -> progressive TTL ban (30m -> 2h)
    ssh_ev = {"source": "suricata", "event_type": "alert", "src_ip": "198.51.100.44", "dst_ip": "10.10.20.1", "dst_port": 22, "severity": 2, "sid": 9000002, "signature": "SSH Brute Force"}
    soar.process_event(ssh_ev, cfg=cfg, now_ts=3000.0)
    b1 = soar.process_event(ssh_ev, cfg=cfg, now_ts=3010.0)
    assert len(b1) == 1 and b1[0]["ttl"] == "30m"
    soar.process_event(ssh_ev, cfg=cfg, now_ts=3020.0)
    b2 = soar.process_event(ssh_ev, cfg=cfg, now_ts=3030.0)
    assert len(b2) == 1 and b2[0]["ttl"] == "2h"

    # Off-hours Exfiltration (120 MB >= 100 MB off-hours threshold)
    exfil_dt = _dt(2027, 1, 4, 23, 0, tzinfo=_tz.utc)
    ex = soar.process_event(
        {"source": "zeek", "event_type": "conn", "src_ip": "10.10.20.66", "dst_ip": "203.0.113.10", "dst_port": 443, "orig_bytes": 120 * 1024 * 1024},
        cfg=cfg, now_ts=4000.0, now_dt=exfil_dt,
    )
    assert len(ex) == 1 and ex[0]["playbook"] == "exfiltration_anomaly"

    # Release quarantine & ban
    assert soar.release_quarantine("10.10.20.42", "admin")["ok"] is True
    assert soar.release_xdp_ban("198.51.100.44", "admin")["ok"] is True

    # 4. nDPI JSON + text fallback parser
    ndpi_json = "\n".join([
        _json.dumps({"ndpi": {"proto": "QUIC.YouTube", "category": "Streaming", "encrypted": True}, "src_ip": "10.10.20.10", "dest_ip": "142.250.0.1", "dest_port": 443, "src2dst_packets": 10, "dst2src_packets": 50, "src2dst_bytes": 1200, "dst2src_bytes": 64000}),
        _json.dumps({"ndpi": {"proto": "AnyDesk", "category": "RemoteAccess", "encrypted": True}, "src_ip": "10.10.20.12", "dest_ip": "198.51.100.9", "dest_port": 443, "src2dst_packets": 20, "dst2src_packets": 20, "src2dst_bytes": 5000, "dst2src_bytes": 5000}),
    ])
    parsed = parse_ndpi_reader_output("", ndpi_json)
    assert parsed["total_flows"] == 2 and parsed["detected_count"] == 2
    assert {p["protocol"] for p in parsed["protocols"]} == {"YouTube", "AnyDesk"}

    parsed_txt = parse_ndpi_reader_output("    QUIC                 packets: 120 bytes: 98000 flows: 4\n")
    assert parsed_txt["detected_count"] == 1 and parsed_txt["protocols"][0]["protocol"] == "QUIC"

    # 5. Strict Pydantic RPC validation for Phase 4 actions
    r1, p1 = validate_rpc_request({"id": "s1", "action": "soar_simulate", "params": {"playbook": "dns_tunneling", "target_ip": "10.10.20.99"}})
    assert r1.action == "soar_simulate" and p1.target_ip == "10.10.20.99"
    r2, p2 = validate_rpc_request({"id": "n1", "action": "ndpi_scan", "params": {"interface": "ens6", "duration_sec": 5}})
    assert r2.action == "ndpi_scan" and p2.duration_sec == 5
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "n2", "action": "ndpi_scan", "params": {"interface": "ens6;id"}})
    with pytest.raises(ValueError):
        validate_rpc_request({"id": "s2", "action": "soar_release_quarantine", "params": {"ip": "bad"}})

    # 6. Prometheus metrics include fw_soar_* and fw_ndpi_*
    prom = render_prometheus_metrics({
        "health": {"cpu_pct": 5.0, "memory": {"pct": 25.0}, "conntrack": {"count": 12, "max": 1000}},
        "soar": {"enabled": True, "events_processed": 42, "incidents_total": 3, "quarantined_count": 1, "xdp_bans_total": 2},
        "ndpi": {"enabled": True, "total_flows": 18, "detected_count": 6},
    })
    assert "fw_soar_enabled 1" in prom
    assert "fw_soar_incidents_total 3" in prom
    assert "fw_soar_quarantined_hosts 1" in prom
    assert "fw_soar_xdp_bans_total 2" in prom
    assert "fw_ndpi_enabled 1" in prom
    assert "fw_ndpi_detected_protocols 6" in prom

    # 7. REST APIs, Control Center, and /metrics integration
    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/soar", headers=headers).status_code == 200
    assert client.put("/api/soar/settings", json={"enabled": True, "dry_run": True, "business_hours": "08:00-18:00"}, headers=headers).status_code == 200
    sim = client.post("/api/soar/simulate", json={"playbook": "exploit_ssh_xdp", "target_ip": "198.51.100.77"}, headers=headers)
    assert sim.status_code == 200 and len(sim.json()["result"]["triggered"]) == 1

    assert client.get("/api/ndpi", headers=headers).status_code == 200
    nupd = client.put("/api/ndpi/settings", json={"enabled": True, "interface": "ens6", "scan_seconds": 5, "policies": [{"protocol": "QUIC", "action": "drop", "enabled": True}]}, headers=headers)
    assert nupd.status_code == 200 and len(nupd.json()["status"]["config"]["policies"]) == 1

    cc = client.get("/api/control-center", headers=headers).json()
    assert "soar" in cc and "ndpi" in cc
    assert "soar" in cc["ngfw_layers"] and "ndpi_dpi" in cc["ngfw_layers"]

    metrics = client.get("/metrics", headers=headers)
    assert metrics.status_code == 200
    assert "fw_soar_enabled" in metrics.text and "fw_ndpi_enabled" in metrics.text


def test_v8_pilar6_ztna_sslbump_and_ca_gpo(tmp_path):
    """Pilar 6: ZTNA LDAP/AD + Device Posture + Selective SSL Bump & Internal CA/GPO."""
    from app.engine_protocol import ALLOWED_NFT_SETS, ALLOWED_PACKAGES, validate_rpc_request
    from app.metrics_exporter import render_prometheus_metrics
    from app.nftables_manager import BASE_FILTER_SETS
    from app.ztna_manager import (
        ZtnaManager,
        generate_internal_ca_direct,
        render_ldap_auth_lines,
        render_selective_ssl_bump_directives,
        write_ldap_secret_direct,
    )

    # 1. Package & nftables set parity
    assert "ldap-utils" in ALLOWED_PACKAGES
    assert len(ALLOWED_PACKAGES) == 35
    assert "ztna_authorized_v4" in ALLOWED_NFT_SETS
    assert any(s["name"] == "ztna_authorized_v4" for s in BASE_FILTER_SETS)

    # 2. Strict RPC validation & injection rejection
    r_ok, p_ok = validate_rpc_request({
        "id": "z1",
        "action": "ztna_ldap_test",
        "params": {
            "server_uri": "ldaps://dc01.corp.local:636",
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "test_username": "maria.silva",
        },
    })
    assert r_ok.action == "ztna_ldap_test" and p_ok.server_uri == "ldaps://dc01.corp.local:636"
    with pytest.raises(ValueError):
        validate_rpc_request({
            "id": "z2",
            "action": "ztna_ldap_test",
            "params": {"server_uri": "http://bad;id", "base_dn": "DC=corp,DC=local"},
        })
    with pytest.raises(ValueError):
        validate_rpc_request({
            "id": "z3",
            "action": "ztna_ldap_test",
            "params": {"server_uri": "ldap://dc01", "base_dn": "-flag-inject"},
        })
    with pytest.raises(ValueError):
        validate_rpc_request({
            "id": "z4",
            "action": "ssl_ca_generate",
            "params": {"common_name": "bad;cn\nname"},
        })

    # 3. Secret storage & Internal CA (4096-bit v3 CA + DER export)
    sec_dir = tmp_path / "ztna_sec"
    ca_dir = tmp_path / "fw_ca"
    ssl_db = tmp_path / "ssl_db"
    sec_res = write_ldap_secret_direct("S3cretBindPw!", secret_dir=sec_dir)
    assert sec_res["has_secret"] is True
    assert (sec_dir / "ldap_bind.secret").read_text(encoding="utf-8").strip() == "S3cretBindPw!"

    import shutil as _shutil
    if _shutil.which("openssl"):
        ca_info = generate_internal_ca_direct(
            common_name="FW Test Root CA",
            organization="FW Test Org",
            days=365,
            ca_dir=ca_dir,
        )
        assert ca_info["exists"] is True and ca_info["der_exists"] is True
        assert "FW Test Root CA" in ca_info["subject"]
        assert ca_info["sha256_fingerprint"]
    else:
        with pytest.raises(ValueError, match="openssl"):
            generate_internal_ca_direct(common_name="FW Test Root CA", ca_dir=ca_dir)
        ca_dir.mkdir(parents=True, exist_ok=True)
        (ca_dir / "fw-ca.crt").write_text("-----BEGIN CERTIFICATE-----\n" + ("MIIB" * 40) + "\n-----END CERTIFICATE-----\n", encoding="utf-8")
        (ca_dir / "fw-ca.key").write_text("SYNTHETIC-TEST-KEY\n", encoding="utf-8")
        (ca_dir / "fw-ca.pem").write_text((ca_dir / "fw-ca.crt").read_text(encoding="utf-8") + "\nSYNTHETIC-TEST-KEY\n", encoding="utf-8")
        (ca_dir / "fw-ca.der").write_bytes(b"\x30\x82\x01\x20" + b"\x00" * 240)

    # 4. Pure Squid rendering (LDAP + group mapping + selective SSL Bump)
    ldap_lines, mapped = render_ldap_auth_lines(
        {
            "server_uri": "ldaps://dc01.corp.local:636",
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "user_attr": "sAMAccountName",
            "group_attr": "memberOf",
            "group_mappings": [{"ldap_group_dn": "CN=TI,DC=corp,DC=local", "fw_group": "administradores"}],
        },
        secret_file=sec_dir / "ldap_bind.secret",
        has_secret=True,
    )
    joined_ldap = "\n".join(ldap_lines)
    assert "basic_ldap_auth" in joined_ldap
    assert "-W " in joined_ldap
    assert "S3cretBindPw!" not in joined_ldap
    assert "ext_ldap_group_acl" in joined_ldap
    assert len(mapped) == 1 and mapped[0]["fw_group"] == "administradores"

    g_lines, a_lines, b_rules = render_selective_ssl_bump_directives(
        {"ssl_db_mb": 16, "sslproxy_cert_error_deny": True},
        ca_pem_path=ca_dir / "fw-ca.pem",
        ssl_db_dir=ssl_db,
        bypass_list_path=tmp_path / "bypass.txt",
        bump_list_path=tmp_path / "bump.txt",
    )
    assert any("sslcrtd_program" in ln for ln in g_lines)
    assert "ssl_bump splice sni_ssl_bypass" in b_rules
    assert "ssl_bump bump sni_ssl_bump_targets" in b_rules
    assert "sslproxy_cert_error deny all" in b_rules

    # 5. Integrated ProxyManager + ZtnaManager rendering & posture checks
    client, app, settings, fw = _make_v3_client(tmp_path)
    ztna = app.state.ztna
    ztna.ca_dir = ca_dir
    ztna.secret_dir = sec_dir
    ztna.ssl_db_dir = ssl_db

    token = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Save LDAP config + password (must NOT leak bind password back via GET /api/ztna)
    r_ldap = client.put(
        "/api/ztna/ldap",
        json={
            "enabled": True,
            "server_uri": "ldaps://dc01.corp.local:636",
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "bind_password": "NeverReturnedPassword!",
            "require_group_membership": True,
            "group_mappings": [{"ldap_group_dn": "CN=TI,DC=corp,DC=local", "fw_group": "administradores"}],
            "device_bindings": [{"username": "maria", "mac": "AA-BB-CC-DD-EE-01", "group": "padrao", "hostname": "NB-MARIA"}],
        },
        headers=headers,
    )
    assert r_ldap.status_code == 200
    st = client.get("/api/ztna", headers=headers).json()
    assert st["ldap"]["has_bind_password"] is True
    assert "NeverReturnedPassword!" not in str(st)

    # Device posture verification
    assert ztna.check_device_posture("maria", "aa:bb:cc:dd:ee:01") == "verified"
    assert ztna.check_device_posture("maria", "aa:bb:cc:dd:ee:99") == "mismatch"
    assert ztna.check_device_posture("outro", "aa:bb:cc:dd:ee:99") == "unrestricted"

    # Save Selective SSL Bump config (CA already exists)
    r_sb = client.put(
        "/api/ssl-bump",
        json={
            "enabled": True,
            "bump_categories": ["redes_sociais"],
            "bump_domains": ["exemplo-inspec.com"],
            "splice_bypass_domains": ["gov.br", "itau.com.br"],
        },
        headers=headers,
    )
    assert r_sb.status_code == 200

    # Render full Squid config and verify ordering: splice bypass BEFORE bump, LDAP active, no NCSA clash
    px_cfg = app.state.proxy.load_config()
    px_cfg["transparent_mode"] = True
    px_cfg["require_auth"] = True
    rendered = app.state.proxy.render_squid_config(px_cfg)
    assert "basic_ldap_auth" in rendered
    assert "basic_ncsa_auth" not in rendered
    assert "generate-host-certificates=on" in rendered
    assert "http_access deny all" in rendered
    assert rendered.index("ssl_bump splice sni_ssl_bypass") < rendered.index("ssl_bump bump sni_ssl_bump_targets")

    # Public CA download endpoints (PEM + DER for GPO)
    pem_dl = client.get("/api/ssl-bump/ca.crt", headers=headers)
    der_dl = client.get("/api/ssl-bump/ca.cer", headers=headers)
    assert pem_dl.status_code == 200 and b"BEGIN CERTIFICATE" in pem_dl.content
    assert der_dl.status_code == 200 and len(der_dl.content) > 200
    assert b"PRIVATE KEY" not in pem_dl.content

    # Control Center & Prometheus metrics
    cc = client.get("/api/control-center", headers=headers).json()
    assert cc["ztna"]["ldap_enabled"] is True and cc["ztna"]["ssl_bump_enabled"] is True and cc["ztna"]["ca_ready"] is True
    assert "ztna_sslbump" in cc["ngfw_layers"]

    metrics = client.get("/metrics", headers=headers)
    assert metrics.status_code == 200
    assert "fw_ztna_ldap_enabled 1" in metrics.text
    assert "fw_sslbump_enabled 1" in metrics.text
    assert "fw_sslbump_ca_ready 1" in metrics.text


