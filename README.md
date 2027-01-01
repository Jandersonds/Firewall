# Janderson Firewall Web (Debian · IPTables · GNS3)

Servidor web completo para gerenciamento de firewall **IPTables** em **Debian Linux**, projetado para rodar em **VM no GNS3 (QEMU)** e atuar como **host de firewall/gateway real da rede** (Proxmox, VirtualBox, VMware ou bare-metal) com serviço `systemd` e persistência automática no boot.

---

## Funcionalidades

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
  - Regras salvas em `/etc/janderson-firewall/rules.v4` e restauradas automaticamente no boot via `systemd`.
  - Snapshots nomeados, download `.v4` e validação prévia com `iptables-restore --test`.
- **Autenticação e Auditoria**:
  - Login com cookie HMAC-SHA256 / Bearer token e histórico completo de alterações em `/etc/janderson-firewall/audit.jsonl`.

---

## Instalação Rápida na VM Debian (GNS3 QEMU ou Servidor Real)

Dentro da VM **Debian 12/13** (ou Ubuntu), execute:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git
cd Firewall
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O instalador [`install.sh`](./install.sh) realiza toda a configuração automaticamente:
1. Instala `iptables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `python3-venv`, `curl` e `git`.
2. Desativa `ufw` ou `firewalld` (caso instalados) para evitar conflitos.
3. Habilita `net.ipv4.ip_forward = 1` persistentemente em `/etc/sysctl.d/99-janderson-firewall.conf`.
4. Instala o servidor web em `/opt/janderson-firewall` com ambiente virtual Python isolado (`.venv`).
5. Cria `/etc/janderson-firewall/firewall.env` (preservando suas credenciais em atualizações futuras).
6. Configura, habilita e inicia o serviço `systemd` **`janderson-firewall.service`** com restauração automática de `/etc/janderson-firewall/rules.v4` no boot.

Acesse o console web pelo navegador em:
```text
http://<IP_DA_VM>:8080
```

---

## Guia Completo para GNS3 (VM QEMU + Interfaces WAN/LAN/DMZ)

Consulte [`gns3/GNS3_VM_SETUP.md`](./gns3/GNS3_VM_SETUP.md) para:
- Criar a VM Debian no GNS3 QEMU com 4 interfaces VirtIO (`ens3` WAN, `ens4` LAN, `ens5` DMZ, `ens6` MGMT).
- Configurar `/etc/network/interfaces` para múltiplas zonas de rede.
- Usar provisionamento automático via `cloud-init` com [`gns3/user-data.yaml`](./gns3/user-data.yaml).

---

## Configuração (`/etc/janderson-firewall/firewall.env`)

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `FIREWALL_HOST` | `0.0.0.0` | Endereço de escuta do servidor web |
| `FIREWALL_PORT` | `8080` | Porta HTTP do painel web |
| `FIREWALL_USER` | `admin` | Usuário administrador |
| `FIREWALL_PASSWORD` | `firewall123` | Senha do administrador (altere na instalação) |
| `FIREWALL_DATA_DIR` | `/etc/janderson-firewall` | Diretório de `rules.v4`, snapshots e auditoria |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback automático no Modo Seguro |

Após editar `/etc/janderson-firewall/firewall.env`, reinicie o serviço:
```bash
sudo systemctl restart janderson-firewall
```

---

## Estrutura do Projeto

```text
Firewall/
├── install.sh                         # Instalador completo para VM Debian
├── systemd/
│   └── janderson-firewall.service     # Serviço systemd + restore no boot
├── gns3/
│   ├── GNS3_VM_SETUP.md               # Guia passo a passo VM Debian no GNS3 QEMU
│   └── user-data.yaml                 # Provisionamento cloud-init opcional
├── web/
│   ├── requirements.txt
│   ├── app/                           # Backend FastAPI + motor IPTables
│   └── static/                        # Interface Web (HTML/CSS/JS)
└── tests/
    └── test_firewall_api.py           # Testes automatizados (pytest)
```
