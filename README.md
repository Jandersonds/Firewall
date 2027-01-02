# FW v8.0 — NGFW Enterprise de Alta Performance (nftables) para Debian

Appliance web open-source para gerenciamento de firewall **NGFW** em **Debian Linux 12/13** (servidor físico ou máquina virtual), com plano de dados **100% nativo em `nftables` (`inet` IPv4/IPv6 + sets `O(1)` + carregamento atômico `nft -f`)**, suporte a **4 placas de rede (2 WANs com failover automático + LAN + LAN Backup)**, serviço `systemd` e persistência automática no boot.

---

## Requisitos de Placas de Rede no Servidor

Antes de instalar, garanta que o servidor Debian possua **4 interfaces de rede** (ou ajuste no painel para usar apenas as placas disponíveis):

| Papel no Painel | Função | Modo Padrão | Exemplo de IP / Métrica |
| :--- | :--- | :--- | :--- |
| **`WAN1`** | Link de Internet Principal | DHCP ou Estático | Métrica `100` (prioritário) |
| **`WAN2`** | Link de Internet Secundário (Failover) | DHCP ou Estático | Métrica `200` (contingência) |
| **`LAN`** | Rede Interna Principal | Estático | `10.10.20.1/24` |
| **`LAN_BACKUP`** | Rede Interna de Backup / Gerência | Estático | `10.10.30.1/24` |

Para verificar quais placas de rede o Debian reconheceu antes ou depois da instalação:

```bash
ip -br link
```

> Não importa se o seu servidor chama as placas de `eth0..eth3`, `ens3..ens6`, `enp1s0..enp4s0` ou `eno1..eno4`: o painel web permite **auto-detectar** ou **escolher manualmente** qual placa corresponde a cada papel.

---

## Instalação Rápida (Debian 12 / 13)

Em um servidor **Debian** com acesso temporário à internet em uma das interfaces:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) configura tudo automaticamente:
1. Instala `nftables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `ethtool`, `dnsmasq`, `squid-openssl`, `wireguard-tools`, `qrencode`, `python3-venv`, `curl` e `git` (além de `suricata`/`suricata-update` quando a CPU suporta `SSE4.2`).
2. Desativa `ufw` ou `firewalld` (se presentes) para evitar conflito com `nftables`.
3. Habilita `net.ipv4.ip_forward = 1`, `nf_tables`, `8021q` e tuning TCP/BBR em `/etc/sysctl.d/99-fw.conf`.
4. Instala o servidor web em `/opt/fw` com ambiente virtual Python isolado (`.venv`).
5. Cria `/etc/fw/fw.env`, inicializa as tabelas base `inet` (`fw_filter`, `fw_nat`, `fw_mangle`) com sets `O(1)` e gera o mapeamento inicial em `/etc/fw/interfaces.json`.
6. Habilita e inicia o serviço `systemd` **`fw.service`** com carregamento atômico de `/etc/fw/rules.nft` no boot (`nft -f`).

---

## Configurando as 4 Placas pelo Painel Web

Abra no navegador:

```text
http://<IP_DO_SERVIDOR>:8080
```

1. Faça login com o usuário e senha definidos na instalação (`admin` / padrão `firewall123`).
2. Acesse **Portas & Zonas** no menu lateral.
3. Clique em **Auto-Detectar Portas** ou atribua manualmente cada placa de rede a **`WAN1`**, **`WAN2`**, **`LAN`** e **`LAN_BACKUP`**.
4. Defina **DHCP** ou **IP Estático (CIDR)** + Gateway e Métrica para cada interface.
5. Mantenha marcadas as opções para:
   - Persistir em `/etc/network/interfaces.d/99-fw-zones` e aplicar os IPs/rotas imediatamente;
   - Gerar automaticamente **NAT (`masquerade`) em `WAN1` e `WAN2`** e regras stateful **`FORWARD`** em `inet fw_filter` para `LAN` e `LAN_BACKUP`.
6. (Opcional) Ative **Failover Automático Dual-WAN (`WAN1 → WAN2`)** para alternar o link automaticamente em caso de queda.
7. Clique em **Salvar e Aplicar Portas** e depois em **Salvar Regras** no topo para persistir atomicamente em `/etc/fw/rules.nft`.

---

## Roadmap & Funcionalidades (FW v8.0 — Fase 1 Concluída)

- **FW v8.0 · Fase 1 — Plano de Dados `nftables` Nativo (CONCLUÍDA)**:
  - Eliminação total de `iptables`, `ip6tables` e `ipset` do plano de dados (`web/app/nftables_manager.py`).
  - Carregamento **100% atômico** via `nft -f -` (zero janela de vulnerabilidade em reloads/presets/rollbacks) e dry-run nativo com `nft -c -f -`.
  - Unificação **IPv4 e IPv6** na família **`inet`** (`table inet fw_filter`, `table inet fw_nat`, `table inet fw_mangle`).
  - **Sets nativos `O(1)`**: `ips_whitelist`, `ips_banlist` (com `timeout`), `ips_feeds`, `ips_geoip`, `crowdsec_ban_v4`, `crowdsec_ban_v6`, `quarantine_v4`, `net_objects_v4`, além de sets dinâmicos para rate-limit Anti SYN/ICMP Flood (`fw_syn_*`, `fw_icmp_*`).
  - Inspeção estruturada em JSON via `nft -j list table inet ...`, remoção atômica por `handle`, API **`/api/firewall/sets`**, snapshots `.nft`, backup `fw-backup/v8` (`rules_nft` + fallback legado `rules_v4`) e **bouncer `crowdsec-firewall-bouncer-nftables`**.
  - **Próximas fases**: Fase 2 (`fw-engine` privilegiado via Unix Socket + `fw-web` unprivileged), Fase 3 (eBPF/XDP Fast-Path & Anti-DDoS), Fase 4 (SOAR local + nDPI DPI).
- **Arquitetura NGFW em 4 Camadas (v7.0)**: pipeline clicável na aba `NGFW 4 Camadas` com `Suricata 7` (WAN), `App-ID L7 & DNSBL Nativo` via `dnsmasq` (LAN — 12 categorias, 5 feeds DNSBL, whitelist), `CrowdSec + Bouncer nftables`, `Zeek NSM` (logs JSON passivos) e **forwarder SIEM nativo** (Graylog GELF 1.1 & Wazuh RFC 5424 Syslog JSON).
- **Suricata 7 IDS/IPS & EVE JSON SIEM (v6.0)**: modos IDS (`af-packet`) e IPS (`queue num bypass` nativo no `nftables`), 3 perfis de desempenho, 15 assinaturas nativas, 6 feeds `suricata-update`, explorador EVE (`DNS/HTTP/TLS/JA3`), exportação CSV/JSON, Hot Reload, `ethtool` offloads e auto-ban em sets `O(1)`.
- **Central de Pacotes & Módulos**: **29 pacotes** monitorados via `dpkg-query`/`apt-cache` (`nftables`, `crowdsec`, `crowdsec-firewall-bouncer-nftables`, `zeek-lts`, `wazuh-agent`, `suricata`, etc.), guarda `SSE4.2`, reparo `dpkg` e console ao vivo.
- **Control Center Enterprise**, **Tráfego PRTG (2s)**, **Dual-WAN Failover / Load Balance ECMP / PBR (`meta mark`)**, **QoS `tc HTB` + `CAKE`/`fq_codel`**, **VPN WireGuard + QR Code**, **VLANs 802.1Q**, **DHCP `dnsmasq`**, **Proxy Transparente SNI (`squid-openssl`) + Portal Cativo + MAC Whitelist (`ether saddr`)**, **Captura `tcpdump`**, **Objetos de Rede (`net_objects_v4`)**, **Hardening PBKDF2/CSRF/TLS**, **Snapshots `.nft` e Backup `fw-backup/v8`**.

---

## Administração no Terminal Debian

```bash
# Status e logs do serviço
sudo systemctl status fw
sudo journalctl -u fw -f

# Inspecionar tabelas e sets nativos nftables
sudo nft list tables
sudo nft list table inet fw_filter

# Instalar camadas NGFW opcionais (repositórios oficiais)
sudo /usr/local/bin/fw-install-crowdsec.sh   # CrowdSec 1.8.x + bouncer nftables
sudo /usr/local/bin/fw-install-zeek.sh       # Zeek LTS (openSUSE OBS)

# Editar porta, usuário, senha ou TLS e reiniciar
sudo nano /etc/fw/fw.env
sudo systemctl restart fw

# Atualizar preservando senha, interfaces e regras salvas
cd ~/fw && git pull origin main && sudo bash install.sh
```

| Variável (`/etc/fw/fw.env`) | Padrão | Descrição |
| :--- | :--- | :--- |
| `FIREWALL_HOST` | `0.0.0.0` | Endereço de escuta do servidor web |
| `FIREWALL_PORT` | `8080` | Porta HTTP/HTTPS do painel web |
| `FIREWALL_USER` | `admin` | Usuário administrador inicial |
| `FIREWALL_PASSWORD` | `firewall123` | Senha inicial (salva em `admin_auth.json` com PBKDF2) |
| `FIREWALL_TLS` | `0` | Defina `1` para ativar HTTPS com `/etc/fw/panel-tls.{crt,key}` |
| `FIREWALL_DATA_DIR` | `/etc/fw` | Diretório de configs, `rules.nft`, `telemetry.db`, snapshots e auditoria |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback atômico automático no Modo Seguro |

---

## Estrutura do Projeto

```text
fw/
├── install.sh                 # Instalador Debian 12/13 (nftables nativo + helpers CrowdSec/Zeek)
├── systemd/
│   └── fw.service             # Serviço systemd (fw-restore.sh nft -f + fw-start.sh)
├── web/
│   ├── requirements.txt
│   ├── app/                   # FastAPI, NftablesManager (inet + sets O(1)), Suricata, NGFW, Pacotes, Dual-WAN/PBR, QoS, VPN, Proxy/SNI
│   └── static/                # Interface Web v8.0 (HTML/CSS/JS, Enterprise Light/SOC Dark, Ctrl+K)
└── tests/
    └── test_firewall_api.py   # Testes automatizados (pytest)
```
