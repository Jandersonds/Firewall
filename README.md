# FW — Firewall Web IPTables para Debian

Servidor web completo e aberto para gerenciamento de firewall **IPTables** em **Debian Linux** (servidor físico ou máquina virtual), com suporte nativo a **4 placas de rede (2 WANs com failover automático + LAN + LAN Backup)**, serviço `systemd` e persistência automática no boot.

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
1. Instala `iptables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `python3-venv`, `curl` e `git`.
2. Desativa `ufw` ou `firewalld` (se presentes) para evitar conflito com `iptables`.
3. Habilita `net.ipv4.ip_forward = 1` persistentemente em `/etc/sysctl.d/99-fw.conf`.
4. Instala o servidor web em `/opt/fw` com ambiente virtual Python isolado (`.venv`).
5. Cria `/etc/fw/fw.env` e gera o mapeamento inicial das placas em `/etc/fw/interfaces.json` (sem derrubar sua conexão atual).
6. Habilita e inicia o serviço `systemd` **`fw.service`** com restauração automática de `/etc/fw/rules.v4` no boot.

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
   - Gerar automaticamente **NAT (`MASQUERADE`) em `WAN1` e `WAN2`** e regras stateful **`FORWARD`** para `LAN` e `LAN_BACKUP`.
6. (Opcional) Ative **Failover Automático Dual-WAN (`WAN1 → WAN2`)** para alternar o link automaticamente em caso de queda.
7. Clique em **Salvar e Aplicar Portas** e depois em **Salvar Regras** no topo para persistir em `/etc/fw/rules.v4`.

---

## Funcionalidades Completas (FW v7.0)

- **Arquitetura NGFW em 4 Camadas (v7.0)**: defesa em profundidade sem pontos cegos em uma aba dedicada (`NGFW 4 Camadas`), com pipeline visual clicável e resumo ao vivo no faceplate do Control Center (`NGFW: X/4`):
  1. **Camada 1 — WAN (`Suricata 7 IDS/IPS`)**: bloqueio de exploits, ataques diretos e varreduras de borda.
  2. **Camada 2 — LAN (`App-ID L7 & DNSBL Nativo`)**: equivalente 100% open-source estilo **pfBlockerNG** via `dnsmasq` — **12 categorias de aplicação** (Redes Sociais, Streaming, Mensageria, Jogos, Acesso Remoto, P2P/Tor/Proxies, IA, Apostas/Bets, Crypto-Mining, Ads/Telemetria, Conteúdo Adulto e Compras), **5 feeds DNSBL públicos** (StevenBlack, OISD Small, URLHaus, Phishing Army, HaGeZi Light), domínios customizados e **Whitelist** que sobrepõe categorias e feeds — sem exigir proxy no Windows. Também detecta passivamente o **Zenarmor** (`eastpect`, produto proprietário/opcional) caso seja instalado à parte.
  3. **Camada 3 — Reputação (`CrowdSec + Firewall Bouncer`)**: leitura de logs do Suricata (`eve.json`), SSH (`journalctl`) e Squid (`access.log`), atualização do Hub (`cscli`), tabela de decisões ativas, banimento/desbanimento manual de IP/CIDR e preview de `acquis.d/fw-ngfw.yaml`. Inclui helper opcional [`/usr/local/bin/fw-install-crowdsec.sh`] para instalar CrowdSec 1.8.x + bouncer via repositório oficial (`packagecloud`) no Debian 12/13.
  4. **Camada 4 — Visibilidade & Forense (`Zeek NSM + SIEM`)**: monitoramento passivo em logs JSON (`conn`, `dns`, `ssl`, `http`, `notice`) com explorador integrado e top origens, detecção de **`wazuh-agent`**, e **forwarder SIEM nativo** em **Graylog (GELF 1.1 UDP/TCP)** ou **Wazuh / Rsyslog (RFC 5424 Syslog JSON)** com botão **Testar Envio SIEM** e preview de payload. Inclui helper opcional [`/usr/local/bin/fw-install-zeek.sh`] para instalar `zeek-lts` via repositório oficial openSUSE OBS (`security:zeek`).
- **Suricata 7 IDS/IPS & EVE JSON SIEM (v6.0)**: arquitetura 100% focada no **Suricata** (sem Snort/fwsnort) com modos **IDS Passivo (`af-packet`)** e **IPS Inline (`NFQUEUE --queue-bypass`)**, **3 perfis de desempenho** (`low-mem`, `balanced`, `high-throughput`), **15 assinaturas nativas** (`SID 9000001–9000015` — SQLi, XSS, Log4Shell, Shellshock, Crypto-Mining Stratum, Tor, Command Injection, DNS Tunneling, SMB/RDP/SSH), promoção automática de Sev 1 para `DROP` em IPS, 6 templates de regras customizadas, **6 feeds oficiais `suricata-update`**, **explorador de eventos EVE JSON (`DNS`, `HTTP`, `TLS/SNI/JA3`)**, busca avançada e exportação **CSV/JSON**, **Top Assinaturas / Atacantes / Alvos**, **Hot Reload**, estatísticas do motor (`kernel_drops`, `flow memuse`), inspeção de **NIC Offloads (`ethtool`)**, validação `suricata -T` e **auto-ban direto no `ipset` IPS**.
- **Central de Pacotes & Módulos**: tela dedicada com barra de progresso da instalação, verificação real via `dpkg-query`/`apt-cache` de todos os **30 pacotes** do firewall agrupados por módulo (`Núcleo`, `DHCP & Rede`, `Proxy & Web`, `VPN WireGuard`, `IDS/IPS`, `NGFW & SIEM` com `crowdsec`, `crowdsec-firewall-bouncer-iptables`, `zeek-lts` e `wazuh-agent`, e `Base Web`), detecção de compatibilidade **`SSE4.2`**, alerta e botão **Reparar dpkg**, instalação em lote, instalação/remoção individual (com proteção de essenciais e allowlist restrita) e console de logs ao vivo.
- **Control Center Enterprise**: dashboard unificado com **5 medidores circulares SVG** (**Nota de Postura de Segurança A–F**, CPU, RAM, Disco e Conntrack), **faceplate virtual das 4 portas físicas** (`WAN1`, `WAN2`, `LAN`, `LAN_BACKUP` com LEDs de status e pills de VLAN/IPS/Suricata/NGFW/VPN/QoS/Pacotes) e matriz de cards (Serviços, Ameaças IPS/Suricata SIEM, Usuários/Portal/SNI, VPN WireGuard, Top 5 Hosts e Checklist de Hardening com botão `Corrigir →`).
- **Tema Enterprise Claro (padrão) + Modo SOC Escuro + Menu Lateral Recolhível**: rail lateral azul-marinho executivo com opção de recolher para ícones e alternador instantâneo de tema.
- **Captura de Pacotes ao Vivo (`tcpdump` Web Analyzer)**: capture tráfego filtrado por interface, protocolo (`TCP/UDP/ICMP/DNS/HTTP/HTTPS/ARP`), host ou porta com resumo de protocolos, *top talkers*, download `.txt` e **bloqueio de IP em 1 clique no IPS**.
- **Objetos de Rede & Aliases de Serviço**: cadastre Hosts, Sub-redes, Grupos de IPs e Serviços reutilizáveis e carregue-os diretamente na criação de regras.
- **Regras & Políticas Avançadas**: filtros rápidos por ação (`Todos`, `ACCEPT`, `DROP`, `REJECT`, `NAT`), **barra visual de intensidade de pacotes (hits)** em cada regra e botão de bloqueio rápido de IP.
- **Tráfego WAN & Placas (Estilo PRTG)**: dashboard em tempo real (amostragem a cada 2s via `/proc/net/dev` e `/sys/class/net`) com gráfico interativo de **Download e Upload** para **WAN Agregado (`WAN1 + WAN2`)** e cada interface física/VLAN, janelas de `2m / 5m / 15m / 30m`, tooltip detalhado no gráfico, cards de sensores com status **UP / ALERTA / QUEDA**, sparklines ao vivo, pico, média, taxa de pacotes (`pkt/s`), erros e drops.
- **Portas, Dual-WAN (Failover & Load Balance ECMP) & PBR**: auto-detecção ou seleção manual de placas, DHCP/Estático, `interfaces.d`, NAT Dual-WAN automático, Failover `WAN1 → WAN2` com failback, **Load Balance ECMP com pesos proporcionais** e **Roteamento por Política (PBR)** via `fwmark` / tabelas `101`/`102`.
- **Segurança & IPS (Threat Defense)**: motor baseado em `ipset` + `iptables` com descarte de `INVALID`, Anti Port-Scan (`NULL/XMAS/FIN/SYN+FIN`), Anti SYN/ICMP Flood (`hashlimit`), **Threat Intelligence Feeds** (Spamhaus DROP, Feodo Tracker, Emerging Threats, FireHOL L1 + URLs customizadas), **Bloqueio GeoIP por país** (IPDeny), **whitelist protegida** e **Auto-Ban** com TTL (integrado à proteção contra força bruta no login e ao Suricata).
- **QoS & Controle de Banda (`tc HTB`)**: controle real de banda de Upload (WAN) e Download (LAN) com **`fq_codel`** e **`CAKE`** (anti-bufferbloat), prioridade automática para **VoIP** (DSCP EF / SIP `5060`) e regras por IP/CIDR com taxa garantida, teto e prioridade (1 a 4).
- **VPN WireGuard**: servidor `wg0` completo com geração de chaves Curve25519, gestão de Peers (Full Tunnel ou Split Tunnel), regras `iptables` automáticas, exportação `.conf`, **QR Code SVG** (`qrencode`) e telemetria ao vivo (`handshake`, `endpoint`, `RX/TX`).
- **Sistema, SQLite, Watchdog, Alertas & Diagnóstico**: painel de saúde (CPU, RAM, Disco, Conntrack, temperatura, serviços), histórico persistente em **SQLite (7 dias)**, **Watchdog** auto-cura para `squid`, `dnsmasq` e `suricata`, central de alertas via **Webhook**, **Telegram** e **SMTP** (com teste instantâneo e cooldown), além de caixa de diagnóstico segura (`ping`, `traceroute`, `dig`, teste TCP).
- **Hardening do Painel**: troca de senha/usuário direto na interface (hash PBKDF2-HMAC-SHA256 com revogação imediata de sessões antigas), rate limiting / lockout contra força bruta (HTTP `429`), validação CSRF de origem, cabeçalhos de segurança HTTP e **HTTPS opcional (`FIREWALL_TLS=1`)**.
- **Backup Completo do Appliance & Histórico de Revisões**: exporte/importe um único bundle `.json` (`fw-backup/v7`, incluindo `objects.json`, `ids_engines.json`, `ngfw_l7.json`, `crowdsec.json`, `zeek_siem.json` e `rules.v4`) e mantenha até **20 revisões completas** com restauração em 1 clique e snapshot pré-restore automático.
- **UX Moderna (`Ctrl+K`)**: **Command Palette global (`Ctrl+K`)** para navegação e ações rápidas em qualquer tela (incluindo L7/DNSBL, CrowdSec, Zeek, SIEM, Hot Reload, Alertas Suricata e Pacotes).
- **VLANs (802.1Q)**: crie múltiplas subinterfaces VLAN sobre a mesma porta Trunk (ex.: `ens5.10`, `ens5.20`, `ens5.30`) direto pelo painel web — sem precisar de novas placas físicas — com persistência em `/etc/network/interfaces.d/99-fw-vlans`, módulo `8021q` no boot, liberação automática de Internet e opção de isolamento entre redes internas (Visitantes/IoT/DMZ).
- **Servidor DHCP (`dnsmasq`)**: pools DHCP independentes para `LAN`, `LAN_BACKUP` e cada **VLAN** (com faixa sugerida automaticamente, DNS, gateway, lease time e reservas estáticas MAC → IP fixo), validado com `dnsmasq --test` e bloqueado automaticamente nas portas WAN.
- **Monitoramento de Hosts & Ranking de Consumo**: inventário unificado em tempo real combinando leases DHCP, tabela ARP do kernel e reservas estáticas — com consumo individual de Download e Upload, Ranking Top 10, Ping, fixação de IP em 1 clique, liberação rápida de MAC e bloqueio/desbloqueio instantâneo.
- **Controle de Acesso Sem Proxy no Windows (MAC com Grupo + Portal Cativo + Filtro DNS)** e **Inspeção Transparente HTTP/HTTPS SNI (`squid-openssl`)**: filtragem por pessoa e por grupo sem configurar proxy no Windows e sem instalar CA nos dispositivos.
- **Regras IPTables (`filter`, `nat`, `mangle`)**, **NAT & Port Forwarding**, **Proteção Anti-Lockout & Modo Seguro (Auto-Rollback)**, **Templates de Segurança**, **Rede & Conexões (`conntrack`)** e **Auditoria**.

---

## Administração no Terminal Debian

```bash
# Status e logs do serviço
sudo systemctl status fw
sudo journalctl -u fw -f

# Instalar camadas NGFW opcionais (repositórios oficiais)
sudo /usr/local/bin/fw-install-crowdsec.sh   # CrowdSec 1.8.x + bouncer IPTables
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
| `FIREWALL_PASSWORD` | `firewall123` | Senha inicial (pode ser alterada pelo painel; salva em `admin_auth.json` com PBKDF2) |
| `FIREWALL_TLS` | `0` | Defina `1` para ativar HTTPS com `/etc/fw/panel-tls.{crt,key}` |
| `FIREWALL_DATA_DIR` | `/etc/fw` | Diretório de configs, `rules.v4`, `telemetry.db`, snapshots e auditoria |
| `FIREWALL_ROLLBACK_TIMEOUT` | `60` | Segundos até rollback automático no Modo Seguro |

---

## Estrutura do Projeto

```text
fw/
├── install.sh                 # Instalador completo para Debian 12/13 (guarda SSE4.2 + helpers CrowdSec/Zeek)
├── systemd/
│   └── fw.service             # Serviço systemd (fw-restore.sh + fw-start.sh)
├── web/
│   ├── requirements.txt
│   ├── app/                   # FastAPI, IPTables, Suricata, NGFW (L7/DNSBL, CrowdSec, Zeek, SIEM), Pacotes, Dual-WAN/PBR, IPS, QoS, VPN, Proxy/SNI
│   └── static/                # Interface Web v7.0 (HTML/CSS/JS, Enterprise Light/SOC Dark, Ctrl+K)
└── tests/
    └── test_firewall_api.py   # Testes automatizados (pytest)
```
