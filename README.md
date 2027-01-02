# FW v8.0 — NGFW Enterprise de Alta Performance (nftables + Split-Privilege + eBPF/XDP + SOAR + nDPI + ZTNA)

Appliance web open-source para gerenciamento de firewall **NGFW** em **Debian Linux 12/13** (servidor físico ou máquina virtual), consolidando os pilares arquiteturais v8.0:
1. **Plano de dados 100% nativo em `nftables`** (`inet` IPv4/IPv6, sets `O(1)`, carregamento atômico `nft -f`, rollback anti-lockout 60s).
2. **Separação estrita de privilégios (`fw-engine` root via Unix Socket `SO_PEERCRED` + `fw-web` sem privilégios `fw-ui`, rating `3.0 OK`)**.
3. **Camada de borda ultra-rápida eBPF / XDP** (`XDP_DROP` antes do `sk_buff` com `LPM_TRIE` + `HASH O(1)`, fallback automático `xdpdrv` → `xdpgeneric` e proteção SYN-Flood).
4. **Motor SOAR local assíncrono (`asyncio`) + DPI Camada 7 real (`nDPI` / `ndpiReader`)** fechando o ciclo entre detecção (`Suricata` + `Zeek`) e bloqueio autônomo (`XDP` / `quarantine_v4`).
5. **ZTNA (LDAP / Active Directory + postura Usuário ↔ MAC) e SSL Bump seletivo** com CA raiz interna 4096-bit, download `.crt`/`.cer` para GPO e bypass de bancos/gov em `splice`.

---

## Requisitos de Placas de Rede no Servidor

| Papel no Painel | Função | Modo Padrão | Exemplo de IP / Métrica |
| :--- | :--- | :--- | :--- |
| **`WAN1`** | Link de Internet Principal | DHCP ou Estático | Métrica `100` (prioritário) |
| **`WAN2`** | Link de Internet Secundário (Failover) | DHCP ou Estático | Métrica `200` (contingência) |
| **`LAN`** | Rede Interna Principal | Estático | `10.10.20.1/24` |
| **`LAN_BACKUP`** | Rede Interna de Backup / Gerência | Estático | `10.10.30.1/24` |

Para verificar quais placas o Debian reconheceu: `ip -br link`.

---

## Instalação Rápida (Debian 12 / 13)

```bash
apt-get update && apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) configura automaticamente:
1. Instala pacotes base, `nftables`, `dnsmasq`, `squid-openssl`, `wireguard-tools`, `suricata`/`suricata-update` (quando a CPU suporta `SSE4.2`), toolchain eBPF/XDP (`clang`, `llvm`, `bpftool`, `libbpf-dev`), DPI (`libndpi-bin`) e LDAP (`ldap-utils`).
2. Desativa `ufw`/`firewalld`, habilita `ip_forward`, `nf_tables`, `8021q` e tuning TCP/BBR.
3. Instala o app em `/opt/fw` (`.venv` isolado) e compila `/opt/fw/app/ebpf/fw_xdp.c` → `fw_xdp.o`.
4. Cria o usuário **`fw-ui`**, provisiona `/etc/fw/ca` (`755 root:root`) e `/etc/fw/ztna` (`750 root:proxy`), migra `FIREWALL_PASSWORD` para hash **PBKDF2-SHA256** em `/etc/fw/admin_auth.json` (`0640 root:fw-ui`) e remove a senha em texto plano de `/etc/fw/fw.env`.
5. Regenera `/etc/fw/ids/suricata-fw.yaml` + `fw-custom.rules`, move CrowdSec LAPI para `127.0.0.1:8088` (registrando o bouncer `nftables`) e habilita **`fw-engine.service`** + **`fw-web.service`**.

---

## Arquitetura Completa FW v8.0 (Fases 1–4 + ZTNA / SSL Bump)

```text
  [Internet / WAN1 & WAN2]
             │
             ▼  eBPF/XDP (xdpdrv -> fallback xdpgeneric)
     fw_xdp.o (WL LPM -> Hash /32 O(1) -> CIDR LPM -> SYN-Guard)
             │ XDP_DROP (pré-sk_buff)         │ XDP_PASS
             ▼                                ▼
      fw_xdp_stats (per-CPU)        nftables inet + Suricata + Squid + Zeek + nDPI
                                              ▲
  [Motor SOAR asyncio — fw-engine] ───────────┼──► Quarentena LAN (quarantine_v4)
   (eve.json + Zeek notice/conn/dns/ssl)      └──► Ban XDP TTL progressivo (30m->7d)
                                              ▲
  [Navegador / Prometheus]                    │ /run/fw/engine.sock (SO_PEERCRED)
             │ HTTP/HTTPS (:8080)             │ JSON-RPC tipado (extra="forbid")
             ▼                                │
   fw-web.service (fw-ui, 0 caps, 3.0 OK) ────┘ fw-engine.service (root)
```

- **SOAR Local (`soar_engine.py`)**:
  - **Playbook DNS Tunneling / Zeek Notice**: entropia de Shannon/comprimento/alertas C2 → isola host em `quarantine_v4`.
  - **Playbook C2 Beaconing**: detecção estatística de periodicidade em `conn.log` (`CV <= 0.18`) → `quarantine_v4`.
  - **Playbook Exploit / SSH Brute-Force**: correlaciona alertas `eve.json` → injeta IP atacante em `fw_xdp_bl_exact_v4` + `ips_banlist` com TTL progressivo (`30m` → `2h` → `24h` → `7d`).
  - **Playbook Exfiltração**: detecta picos de upload por host com multiplicador mais rígido fora do horário comercial.
  - Modo **Dry-Run** padrão + botões de simulação controlada e liberação manual no painel.
- **DPI Real Camada 7 (`ndpi_manager.py`)**: varredura ao vivo via `ndpiReader -K json` (QUIC/HTTP3, AnyDesk, TeamViewer, Tor, BitTorrent, DoH/DoT, WireGuard, OpenVPN, Teams, Zoom, Telegram, WhatsApp, Discord, etc.) com políticas **DROP**, **QoS DSCP (EF/CS1)** e **Monitorar** aplicadas no `nftables` (`ndpi_blocked_v4` / `mangle`).
- **ZTNA (LDAP / Active Directory) & SSL Bump Seletivo (`ztna_manager.py`)**:
  - Autenticação LDAP/AD (`basic_ldap_auth` + `ext_ldap_group_acl`) com credencial de bind isolada em `/etc/fw/ztna/ldap_bind.secret` (`0640 root:proxy`, ilegível por `fw-ui`) e mapeamento de grupos AD → grupos FW + postura Usuário ↔ MAC.
  - CA raiz interna 4096-bit (`/etc/fw/ca/fw-ca.{crt,der}`, chave `0640 root:proxy`), endpoints `/api/ssl-bump/ca.{crt,cer}` para distribuição via GPO/PowerShell, e bypass obrigatório em `splice` para bancos, `.gov.br` e updates (padrão desligado — mantém Peek & Splice sem CA).
- **Allowlist Imutável (35 pacotes)**: verificada independentemente dentro do `fw-engine` (inclui `ldap-utils`).
- **Exporter Nativo Prometheus (`GET /metrics`)**: métricas `fw_engine_up`, `fw_interface_*`, `fw_nft_set_elements`, `fw_conntrack_*`, `fw_service_up`, `fw_xdp_*`, `fw_soar_*`, `fw_ndpi_*`, `fw_ztna_*` e `fw_sslbump_*`.

---

## Administração no Terminal Debian

```bash
# Status e logs dos dois serviços
systemctl status fw-engine fw-web
journalctl -u fw-engine -u fw-web -f

# Inspecionar socket RPC, nftables, eBPF/XDP, nDPI e LDAP
ls -la /run/fw/engine.sock
nft list tables
/usr/sbin/bpftool net list
which ndpiReader ldapsearch

# Testar exporter Prometheus (local)
curl -s http://127.0.0.1:8080/metrics | grep -E "fw_engine_up|fw_xdp_|fw_soar_|fw_ndpi_|fw_ztna_|fw_sslbump_"

# Instalar camadas NGFW opcionais
/usr/local/bin/fw-install-crowdsec.sh   # CrowdSec 1.8.x (LAPI :8088) + bouncer nftables
/usr/local/bin/fw-install-zeek.sh       # Zeek LTS (openSUSE OBS)

# Atualizar preservando credenciais PBKDF2, interfaces e regras salvas
cd /home/fw/fw && git pull origin main && bash install.sh
```

| Variável (`/etc/fw/fw.env` — `0640 root:fw-ui`) | Padrão | Descrição |
| :--- | :--- | :--- |
| `FIREWALL_HOST` | `0.0.0.0` | Endereço de escuta do `fw-web` |
| `FIREWALL_PORT` | `8080` | Porta HTTP/HTTPS do painel web |
| `FIREWALL_USER` | `admin` | Usuário administrador inicial |
| `FIREWALL_TLS` | `0` | Defina `1` para HTTPS com `/etc/fw/panel-tls.{crt,key}` |
| `FIREWALL_DATA_DIR` | `/etc/fw` | Configs JSON (`rules.nft`, `xdp.json`, `soar.json`, `ndpi.json`, `ztna.json`, `admin_auth.json`) |
| `FW_ENGINE_SOCKET` | `/run/fw/engine.sock` | Caminho do Unix Domain Socket do `fw-engine` |
| `FIREWALL_METRICS_TOKEN` | *(vazio)* | Token Bearer opcional exigido em `GET /metrics` |
| `FIREWALL_METRICS_ALLOWED_CIDRS` | loopback + RFC1918 | Redes de gerência liberadas em `GET /metrics` |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback atômico automático no Modo Seguro |

---

## Estrutura do Projeto

```text
├── install.sh                 # Instalador Debian 12/13 (fw-ui, PBKDF2, XDP, nDPI, LDAP/CA, split units)
├── systemd/
│   ├── fw-engine.service      # Daemon privilegiado (root, caps restritas + CAP_BPF, SOAR, RPC)
│   ├── fw-web.service         # API/UI sem privilégios (fw-ui, ProtectSystem=strict, 3.0 OK)
│   └── fw-tmpfiles.conf       # Provisionamento de /run/fw e /var/log/fw
├── web/
│   ├── app/
│   │   ├── ebpf/fw_xdp.c      # Filtro eBPF/XDP em C (LPM Trie + Hash O(1) + SYN-Guard)
│   │   ├── xdp_manager.py     # Encoders BPF, sync batch, build e RPC client XDP
│   │   ├── soar_engine.py     # Correlação assíncrona Suricata+Zeek -> XDP/Quarentena
│   │   ├── ndpi_manager.py    # DPI L7 via ndpiReader e políticas nftables/DSCP
│   │   ├── ztna_manager.py    # ZTNA LDAP/AD, postura de dispositivo e SSL Bump seletivo (CA/GPO)
│   │   └── ...                # engine_daemon, engine_protocol, metrics_exporter, nftables_manager, ...
│   └── static/                # Interface SPA (HTML/CSS/JS)
└── tests/
    └── test_firewall_api.py   # Suíte pytest (RPC, SO_PEERCRED, nftables, XDP, SOAR, nDPI, ZTNA, SSL Bump, /metrics)
```
