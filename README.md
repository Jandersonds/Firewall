# FW — Servidor Web IPTables (Debian · GNS3)

Servidor web completo e aberto para gerenciamento de firewall **IPTables** em **Debian Linux**, projetado para rodar em **VM no GNS3 (QEMU)** e atuar como **host de firewall/gateway real da rede** (Proxmox, VirtualBox, VMware ou bare-metal) com serviço `systemd` e persistência automática no boot.

---

## Funcionalidades

- **Gerenciamento de 4 Portas & Zonas (`WAN1`, `WAN2`, `LAN`, `LAN_BACKUP`)**:
  - **Auto-detecção** das 4 placas de rede da VM ou atribuição manual de qual interface será **WAN 1**, **WAN 2**, **LAN** e **LAN Backup** direto no painel web.
  - Configuração de **DHCP** ou **IP Estático (CIDR)** + Gateway e Métrica persistida em `/etc/network/interfaces.d/99-fw-zones` e `/etc/fw/interfaces.json`.
  - Geração automática de **NAT (`MASQUERADE`) nas 2 WANs** e regras stateful `FORWARD` para **LAN** e **LAN Backup** (com controle de comunicação entre LAN e Backup LAN).
  - **Failover Automático Dual-WAN (`WAN1 → WAN2`)**: monitora a conectividade dos links via `ping` e alterna a rota padrão automaticamente em caso de queda (com opção de retorno automático / failback).
- **Tabelas completas do IPTables**: gerenciamento completo de `filter`, `nat` e `mangle`, políticas padrão (`ACCEPT`/`DROP`), chains customizadas, reordenação de regras e contadores de pacotes/bytes em tempo real.
- **Assistente de NAT & Port Forwarding**:
  - **DNAT (Port Forwarding)** em `nat/PREROUTING` com criação automática da regra correspondente em `filter/FORWARD`.
  - **MASQUERADE (WAN ↔ LAN)** com ativação automática de `net.ipv4.ip_forward` e regras stateful de saída/retorno.
- **Proteção Anti-Lockout e Modo Seguro (Auto-Rollback)**:
  - Ao alterar `INPUT` para `DROP`, protege automaticamente `lo`, `ESTABLISHED,RELATED` e a porta do painel web.
  - No **Modo Seguro**, alterações críticas iniciam um contador regressivo (padrão 60s): se você perder acesso e não confirmar, o firewall reverte automaticamente para o estado anterior.
- **Templates de Segurança (1 clique)**:
  - Hardening Base (`INPUT=DROP` + anti-lockout), Anti-SYN Flood, Anti-Port Scan, Roteador NAT de Borda (`WAN ↔ LAN`) e Reset Aberto.
- **Rede, Rotas e Diagnóstico**:
  - Interfaces de rede (`ip addr`), tabela de rotas IPv4 com criação/remoção de rotas estáticas, controle de `net.ipv4.ip_forward`, tabela de conexões ativas (`conntrack`) e logs de pacotes do kernel (`-j LOG` via `journalctl -k` / `dmesg`).
- **Persistência, Snapshots e Editor Raw**:
  - Regras salvas em `/etc/fw/rules.v4` e restauradas automaticamente no boot via `systemd`.
  - Snapshots nomeados, download `.v4` e validação prévia com `iptables-restore --test`.
- **Autenticação e Auditoria**:
  - Login com cookie HMAC-SHA256 / Bearer token e histórico completo de alterações em `/etc/fw/audit.jsonl`.

---

## Instalação Rápida na VM Debian (GNS3 QEMU ou Servidor Real)

Dentro da VM **Debian 12/13** (ou Ubuntu) com **4 placas de rede**, execute:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) realiza toda a configuração automaticamente:
1. Instala `iptables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `python3-venv`, `curl` e `git`.
2. Desativa `ufw` ou `firewalld` (caso instalados) para evitar conflitos.
3. Habilita `net.ipv4.ip_forward = 1` persistentemente em `/etc/sysctl.d/99-fw.conf`.
4. Instala o servidor web em `/opt/fw` com ambiente virtual Python isolado (`.venv`).
5. Cria `/etc/fw/fw.env` e auto-detecta o mapeamento inicial das 4 portas em `/etc/fw/interfaces.json`.
6. Configura, habilita e inicia o serviço `systemd` **`fw.service`** com restauração automática de `/etc/fw/rules.v4` no boot.

Acesse o console web pelo navegador em:
```text
http://<IP_DA_VM>:8080
```

---

## Guia Completo para GNS3 (VM QEMU com 4 Portas: 2 WAN · LAN · Backup LAN)

Consulte [`gns3/GNS3_VM_SETUP.md`](./gns3/GNS3_VM_SETUP.md) para:
- Criar a VM Debian no GNS3 QEMU com 4 interfaces VirtIO (`ens3` WAN1, `ens4` WAN2, `ens5` LAN, `ens6` LAN Backup).
- Configurar as 4 portas (DHCP/Estático) e o **Failover Dual-WAN** diretamente pelo painel web.
- Usar provisionamento automático via `cloud-init` com [`gns3/user-data.yaml`](./gns3/user-data.yaml).

---

## Configuração (`/etc/fw/fw.env`)

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `FIREWALL_HOST` | `0.0.0.0` | Endereço de escuta do servidor web |
| `FIREWALL_PORT` | `8080` | Porta HTTP do painel web |
| `FIREWALL_USER` | `admin` | Usuário administrador |
| `FIREWALL_PASSWORD` | `firewall123` | Senha do administrador (altere na instalação) |
| `FIREWALL_DATA_DIR` | `/etc/fw` | Diretório de `rules.v4`, snapshots e auditoria |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback automático no Modo Seguro |

Após editar `/etc/fw/fw.env`, reinicie o serviço:
```bash
sudo systemctl restart fw
```

---

## Estrutura do Projeto

```text
fw/
├── install.sh                 # Instalador completo para VM Debian
├── systemd/
│   └── fw.service             # Serviço systemd + restore no boot
├── gns3/
│   ├── GNS3_VM_SETUP.md       # Guia passo a passo VM Debian no GNS3 QEMU
│   └── user-data.yaml         # Provisionamento cloud-init opcional
├── web/
│   ├── requirements.txt
│   ├── app/                   # Backend FastAPI + motor IPTables
│   └── static/                # Interface Web (HTML/CSS/JS)
└── tests/
    └── test_firewall_api.py   # Testes automatizados (pytest)
```
