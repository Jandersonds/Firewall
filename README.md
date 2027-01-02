# FW v8.0 — NGFW Enterprise de Alta Performance (nftables + Split-Privilege + eBPF/XDP)

Appliance web open-source para gerenciamento de firewall **NGFW** em **Debian Linux 12/13** (servidor físico ou máquina virtual), com plano de dados **100% nativo em `nftables` (`inet` IPv4/IPv6 + sets `O(1)` + carregamento atômico `nft -f`)**, **camada de borda ultra-rápida eBPF / XDP (`XDP_DROP` antes do `sk_buff` com `LPM Trie` + `Hash O(1)`)**, **separação estrita de privilégios (`fw-engine` root via Unix Socket + `fw-web` sem privilégios `fw-ui`)**, telemetria em **Ring-Buffer em memória (2s / 30 min)**, **Exporter Prometheus (`/metrics`)**, suporte a **4 placas de rede (2 WANs + LAN + LAN Backup)** e persistência automática no boot.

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
apt-get update && apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) configura automaticamente:
1. Instala `nftables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `ethtool`, `dnsmasq`, `squid-openssl`, `wireguard-tools`, `qrencode`, `python3-venv`, `curl`, `git`, `suricata`/`suricata-update` (quando a CPU suporta `SSE4.2`) e o toolchain eBPF/XDP (`clang`, `llvm`, `bpftool`, `libbpf-dev`).
2. Desativa `ufw` ou `firewalld` para evitar conflito com `nftables`.
3. Habilita `net.ipv4.ip_forward = 1`, `nf_tables`, `8021q` e tuning TCP/BBR em `/etc/sysctl.d/99-fw.conf`.
4. Instala a aplicação em `/opt/fw` (compilando automaticamente `/opt/fw/app/ebpf/fw_xdp.c` → `fw_xdp.o` quando `clang` e `libbpf-dev` estão presentes) com ambiente virtual Python isolado (`.venv`).
5. Cria o usuário de sistema sem privilégios **`fw-ui`** (`/usr/sbin/nologin`), configura `/etc/fw` (`0750`), `/var/log/fw` (`0750`) e `/run/fw` (`0750 root:fw-ui` via `tmpfiles.d`), gera o hash **PBKDF2-SHA256** em `/etc/fw/admin_auth.json` (`0640 root:fw-ui`) e **remove `FIREWALL_PASSWORD` em texto plano de `/etc/fw/fw.env`** (`0640 root:fw-ui`).
6. Migra/desativa eventual `fw.service` legado, regenera `/etc/fw/ids/suricata-fw.yaml` + `fw-custom.rules`, move CrowdSec LAPI para `127.0.0.1:8088` (registrando o bouncer `nftables`) e habilita/inicia **`fw-engine.service`** (`root`) + **`fw-web.service`** (`fw-ui`).

---

## Arquitetura Split-Privilege & eBPF/XDP (FW v8.0 · Fases 1–3)

```text
  [Internet / WAN1 & WAN2]
             │
             ▼  Driver NIC (xdpdrv -> fallback automatico xdpgeneric)
     fw_xdp.o (eBPF/XDP: WL LPM -> Hash /32 O(1) -> CIDR LPM -> SYN-Guard)
             │ XDP_DROP (antes do sk_buff!)   │ XDP_PASS
             ▼                                ▼
      fw_xdp_stats (per-CPU)        nftables inet + Suricata + Squid + Zeek
                                              ▲
  [Navegador / Prometheus]                    │ /run/fw/engine.sock (SO_PEERCRED)
             │ HTTP/HTTPS (:8080)             │ JSON-RPC tipado (extra="forbid")
             ▼                                │
   fw-web.service (fw-ui, 0 caps) ────────────┘ fw-engine.service (root)
```

- **Filtro de Borda eBPF / XDP** ([`fw_xdp.c`](./web/app/ebpf/fw_xdp.c) + [`xdp_manager.py`](./web/app/xdp_manager.py)):
  - Mapas fixados em `/sys/fs/bpf/fw_xdp/`: `fw_xdp_wl_v4` (`LPM_TRIE`), `fw_xdp_bl_exact_v4` (`HASH O(1)`), `fw_xdp_bl_v4` (`LPM_TRIE`), `fw_xdp_stats` (`PERCPU_ARRAY`), `fw_xdp_config` (`ARRAY`) e `fw_xdp_syn_state`.
  - Sincronização automática (batch via `bpftool`) de **CrowdSec**, **Auto-Ban do Suricata**, **Threat Intel Feeds**, **GeoIP** e **Whitelist**.
  - Fallback automático `xdpdrv` → `xdpgeneric` para compatibilidade com VMs `virtio_net` / `veth`, mais **Modo Monitor (Dry-Run)** e **Anti SYN-Flood de borda**.
- **Protocolo RPC Blindado** ([`engine_protocol.py`](./web/app/engine_protocol.py)): zero execução de shell arbitrário; todas as ações (incluindo `xdp_*`) são validadas por Pydantic estrito (`extra="forbid"`), com **allowlist imutável de 33 pacotes** no próprio `fw-engine`.
- **Hardening `systemd`**:
  - `fw-web.service`: `User=fw-ui`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectHostname=yes`, `ProtectClock=yes`, `ProtectProc=invisible`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `LockPersonality=yes`, `SystemCallArchitectures=native`, `CapabilityBoundingSet=`, `UMask=0077`.
  - `fw-engine.service`: `NoNewPrivileges=yes`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE CAP_KILL CAP_DAC_OVERRIDE`.
- **Exporter Nativo Prometheus (`GET /metrics`)**: expõe `fw_interface_*`, `fw_nft_set_elements`, `fw_conntrack_entries`/`limit`, `fw_service_up`, `fw_cpu_percent`, `fw_memory_percent`, `fw_engine_up` e métricas XDP (`fw_xdp_enabled`, `fw_xdp_attached_interfaces`, `fw_xdp_drop_pps`, `fw_xdp_drops_total`, `fw_xdp_packets_total`, `fw_xdp_bytes_total`, `fw_xdp_map_entries`).
- **Próxima fase**: Fase 4 (Motor de correlação autônoma SOAR Zeek+Suricata → XDP/Quarentena + `nDPI` DPI Camada 7).

---

## Administração no Terminal Debian

```bash
# Status e logs dos dois serviços
systemctl status fw-engine fw-web
journalctl -u fw-engine -u fw-web -f

# Inspecionar socket RPC, nftables e eBPF/XDP
ls -la /run/fw/engine.sock
nft list tables
bpftool net list
bpftool map show

# Testar exporter Prometheus (local)
curl -s http://127.0.0.1:8080/metrics | grep -E "fw_engine_up|fw_xdp_"

# Instalar camadas NGFW opcionais (repositórios oficiais)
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
| `FIREWALL_DATA_DIR` | `/etc/fw` | Configs JSON, `rules.nft`, `xdp.json`, `admin_auth.json`, `metrics.db` |
| `FW_ENGINE_SOCKET` | `/run/fw/engine.sock` | Caminho do Unix Domain Socket do `fw-engine` |
| `FIREWALL_METRICS_TOKEN` | *(vazio)* | Token Bearer opcional exigido em `GET /metrics` |
| `FIREWALL_METRICS_ALLOWED_CIDRS` | loopback + RFC1918 | Redes de gerência liberadas em `GET /metrics` (sem token) |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback atômico automático no Modo Seguro |

> A senha inicial (`FIREWALL_PASSWORD`) é convertida automaticamente para hash **PBKDF2-SHA256** em `/etc/fw/admin_auth.json` (`0640 root:fw-ui`) e removida de `/etc/fw/fw.env` durante a instalação.

---

## Estrutura do Projeto

```text
├── install.sh                 # Instalador Debian 12/13 (fw-ui, PBKDF2, eBPF/XDP, split units)
├── systemd/
│   ├── fw-engine.service      # Daemon privilegiado (root, caps restritas + CAP_BPF, RPC)
│   ├── fw-web.service         # API/UI sem privilégios (fw-ui, ProtectSystem=strict, SAFE)
│   └── fw-tmpfiles.conf       # Provisionamento de /run/fw e /var/log/fw
├── web/
│   ├── requirements.txt       # FastAPI, Uvicorn, Pydantic v2, pytest, httpx
│   ├── app/
│   │   ├── ebpf/fw_xdp.c      # Filtro eBPF/XDP em C (LPM Trie + Hash O(1) + SYN-Guard)
│   │   ├── xdp_manager.py     # Encoders BPF, sync batch, build e RPC client XDP
│   │   └── ...                # engine_daemon, engine_client, engine_protocol, metrics_exporter, ...
│   └── static/                # Interface SPA (HTML/CSS/JS)
└── tests/
    └── test_firewall_api.py   # Suíte pytest (RPC, SO_PEERCRED, nftables, XDP, NGFW, /metrics)
```
