# FW v8.0 — NGFW Enterprise de Alta Performance (nftables + Split-Privilege)

Appliance web open-source para gerenciamento de firewall **NGFW** em **Debian Linux 12/13** (servidor físico ou máquina virtual), com plano de dados **100% nativo em `nftables` (`inet` IPv4/IPv6 + sets `O(1)` + carregamento atômico `nft -f`)**, **separação estrita de privilégios (`fw-engine` root via Unix Socket + `fw-web` sem privilégios `fw-ui`)**, telemetria em **Ring-Buffer em memória (2s / 30 min)**, **Exporter Prometheus (`/metrics`)**, suporte a **4 placas de rede (2 WANs + LAN + LAN Backup)** e persistência automática no boot.

---

## Requisitos de Placas de Rede no Servidor

Antes de instalar, garanta que o servidor Debian possua **4 interfaces de rede** (ou ajuste no painel para usar apenas as placas disponíveis):

| Papel no Painel | Função | Modo Padrão | Exemplo de IP / Métrica |
| :--- | :--- | :--- | :--- |
| **`WAN1`** | Link de Internet Principal | DHCP ou Estático | Métrica `100` (prioritário) |
| **`WAN2`** | Link de Internet Secundário (Failover) | DHCP ou Estático | Métrica `200` (contingência) |
| **`LAN`** | Rede Interna Principal | Estático | `10.10.20.1/24` |
| **`LAN_BACKUP`** | Rede Interna de Backup / Gerência | Estático | `10.10.30.1/24` |

Para verificar quais placas de rede o Debian reconheceu: `ip -br link`.

---

## Instalação Rápida (Debian 12 / 13)

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) configura automaticamente:
1. Instala `nftables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `ethtool`, `dnsmasq`, `squid-openssl`, `wireguard-tools`, `qrencode`, `python3-venv`, `curl` e `git` (além de `suricata`/`suricata-update` quando a CPU suporta `SSE4.2`).
2. Desativa `ufw` ou `firewalld` para evitar conflito com `nftables`.
3. Habilita `net.ipv4.ip_forward = 1`, `nf_tables`, `8021q` e tuning TCP/BBR em `/etc/sysctl.d/99-fw.conf`.
4. Instala a aplicação em `/opt/fw` com ambiente virtual Python isolado (`.venv`).
5. Cria o usuário de sistema sem privilégios **`fw-ui`** (`/usr/sbin/nologin`), configura `/etc/fw` (`0750`), `/var/log/fw` (`0750`) e `/run/fw` (`0750 root:fw-ui` via `tmpfiles.d`), gera o hash **PBKDF2-SHA256** em `/etc/fw/admin_auth.json` (`0640 root:fw-ui`) e **remove `FIREWALL_PASSWORD` em texto plano de `/etc/fw/fw.env`** (`0640 root:fw-ui`).
6. Migra/desativa eventual `fw.service` legado e habilita/inicia as duas units endurecidas: **`fw-engine.service`** (`root`) e **`fw-web.service`** (`fw-ui`).

---

## Arquitetura Split-Privilege (FW v8.0 · Fase 2)

```text
  [Navegador / Prometheus]
             │ HTTP/HTTPS (:8080)
             ▼
   fw-web.service (User=fw-ui, 0 capabilities, ProtectSystem=strict)
             │ JSON-RPC NDJSON (sem shell arbitrário, extra="forbid")
             ▼  /run/fw/engine.sock (0660 root:fw-ui + SO_PEERCRED)
   fw-engine.service (User=root, caps restritas, Ring-Buffer 2s/30min)
             │
             ├── nftables inet (atômico)   ├── ip / VLAN / PBR / tc QoS
             ├── WireGuard / systemctl     ├── apt-get (allowlist fixa 29 pkgs)
             └── Telemetria em memória -> SQLite (flush em lote a cada 60s)
```

- **Protocolo RPC Blindado** ([`engine_protocol.py`](./web/app/engine_protocol.py)): zero execução de shell arbitrário; todas as ações são validadas por schemas Pydantic estritos (`extra="forbid"`), incluindo **allowlist imutável dos 29 pacotes** no próprio `fw-engine`.
- **Autenticação de Kernel `SO_PEERCRED`**: o socket `/run/fw/engine.sock` aceita exclusivamente `uid == 0` ou `(uid == fw-ui e gid == fw-ui)`.
- **Hardening `systemd`**:
  - `fw-web.service`: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `CapabilityBoundingSet=` (vazio), `ReadWritePaths=/etc/fw /var/log/fw`.
  - `fw-engine.service`: `NoNewPrivileges=yes`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_KILL CAP_DAC_OVERRIDE`.
- **Exporter Nativo Prometheus (`GET /metrics`)**: expõe `fw_interface_*`, `fw_nft_set_elements`, `fw_conntrack_entries`/`limit`, `fw_service_up`, `fw_cpu_percent`, `fw_memory_percent` e `fw_engine_up` (protegido por `FIREWALL_METRICS_TOKEN`, sessão autenticada ou `FIREWALL_METRICS_ALLOWED_CIDRS`).
- **Próximas fases**: Fase 3 (eBPF/XDP Fast-Path & Anti-DDoS), Fase 4 (SOAR local + nDPI DPI).

---

## Administração no Terminal Debian

```bash
# Status e logs dos dois serviços
sudo systemctl status fw-engine fw-web
sudo journalctl -u fw-engine -u fw-web -f

# Inspecionar socket RPC e tabelas nativas nftables
ls -la /run/fw/engine.sock
sudo nft list tables
sudo nft list table inet fw_filter

# Testar exporter Prometheus (local)
curl -s http://127.0.0.1:8080/metrics | head -n 30

# Instalar camadas NGFW opcionais (repositórios oficiais)
sudo /usr/local/bin/fw-install-crowdsec.sh   # CrowdSec 1.8.x + bouncer nftables
sudo /usr/local/bin/fw-install-zeek.sh       # Zeek LTS (openSUSE OBS)

# Atualizar preservando credenciais PBKDF2, interfaces e regras salvas
cd ~/fw && git pull origin main && sudo bash install.sh
```

| Variável (`/etc/fw/fw.env` — `0640 root:fw-ui`) | Padrão | Descrição |
| :--- | :--- | :--- |
| `FIREWALL_HOST` | `0.0.0.0` | Endereço de escuta do `fw-web` |
| `FIREWALL_PORT` | `8080` | Porta HTTP/HTTPS do painel web |
| `FIREWALL_USER` | `admin` | Usuário administrador inicial |
| `FIREWALL_TLS` | `0` | Defina `1` para HTTPS com `/etc/fw/panel-tls.{crt,key}` |
| `FIREWALL_DATA_DIR` | `/etc/fw` | Configs JSON, `rules.nft`, `admin_auth.json`, `metrics.db` |
| `FW_ENGINE_SOCKET` | `/run/fw/engine.sock` | Caminho do Unix Domain Socket do `fw-engine` |
| `FIREWALL_METRICS_TOKEN` | *(vazio)* | Token Bearer opcional exigido em `GET /metrics` |
| `FIREWALL_METRICS_ALLOWED_CIDRS` | loopback + RFC1918 | Redes de gerência liberadas em `GET /metrics` (sem token) |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback atômico automático no Modo Seguro |

> A senha inicial (`FIREWALL_PASSWORD`) é convertida automaticamente para hash **PBKDF2-SHA256** em `/etc/fw/admin_auth.json` (`0640 root:fw-ui`) e removida de `/etc/fw/fw.env` durante a instalação.

---

## Estrutura do Projeto

```text
├── install.sh                 # Instalador Debian 12/13 (fw-ui, PBKDF2, split units)
├── systemd/
│   ├── fw-engine.service      # Daemon privilegiado (root, caps restritas, RPC)
│   ├── fw-web.service         # API/UI sem privilégios (fw-ui, ProtectSystem=strict)
│   └── fw-tmpfiles.conf       # Provisionamento de /run/fw e /var/log/fw
├── web/
│   ├── requirements.txt       # FastAPI, Uvicorn, Pydantic v2, pytest, httpx
│   ├── app/                   # engine_daemon, engine_client, engine_protocol, metrics_exporter, nftables_manager, ...
│   └── static/                # Interface SPA (HTML/CSS/JS)
└── tests/
    └── test_firewall_api.py   # Suíte pytest (RPC, SO_PEERCRED, nftables, NGFW, /metrics)
```
