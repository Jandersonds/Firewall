# Instalando o FW em uma VM Debian no GNS3 (QEMU)

Usar uma **VM Debian (12 Bookworm ou 13 Trixie)** no GNS3 QEMU entrega um appliance leve (~512 MB RAM), com kernel Linux próprio completo (`conntrack`, logs `-j LOG` no `journalctl -k`, VLANs 802.1Q, `dnsmasq`, WireGuard e `systemd`), pronto para ser o **host de firewall real da sua rede**.

---

## 1. Criar a VM Debian no GNS3 (QEMU)

1. Baixe a ISO **Debian Netinst** (ex.: `debian-12-amd64-netinst.iso`) ou a imagem **Debian GenericCloud `.qcow2`**.
2. No GNS3: **Edit → Preferences → QEMU → QEMU VMs → New**.
   - **Name**: `FW-Debian`
   - **RAM**: `512 MB` a `1024 MB`
   - **Network adapters**: `4` (tipo `VirtIO-net-pci`):
     - `ens3` → **WAN1** (Link Principal)
     - `ens4` → **WAN2** (Link Secundário / Failover)
     - `ens5` → **LAN** (Rede Interna Principal — padrão `10.10.20.1/24`)
     - `ens6` → **LAN_BACKUP** (Rede Interna Backup / Gerência — padrão `10.10.30.1/24`)
   - **Console type**: `vnc` (durante a instalação pela ISO) ou `telnet` (serial)
3. Conecte a primeira interface (`ens3` / WAN1) em um nó **NAT** ou **Cloud** do GNS3 para ter acesso à internet durante a instalação.
4. Na instalação do Debian Netinst, selecione apenas **SSH server** e **Standard system utilities** (sem ambiente gráfico, deixando a VM bem enxuta).

---

## 2. Baixar e instalar tudo automaticamente

Dentro da VM Debian, execute:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git fw
cd fw
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O script [`install.sh`](../install.sh) configura automaticamente:
- Pacotes: `iptables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `python3-venv`, `curl`, `git`.
- Desativa `ufw` ou `firewalld` se estiverem instalados para evitar conflito.
- Habilita `net.ipv4.ip_forward = 1` persistentemente em `/etc/sysctl.d/99-fw.conf`.
- Instala o servidor web em `/opt/fw` com ambiente virtual Python isolado (`.venv`).
- Faz a **auto-detecção inicial das 4 portas** (`WAN1`, `WAN2`, `LAN`, `LAN_BACKUP`) em `/etc/fw/interfaces.json`.
- Cria e habilita o serviço `systemd` **`fw.service`** com restauração automática de `/etc/fw/rules.v4` no boot.

---

## 3. Configurar as 4 Portas (2 WAN · LAN · Backup LAN) direto pelo Painel Web

Não precisa editar arquivos na mão! Abra no navegador:

```text
http://<IP_DA_VM_DEBIAN>:8080
```

1. Faça login (`admin` / sua senha) e vá em **Portas & Zonas**.
2. Clique em **Auto-Detectar Portas** ou escolha manualmente qual placa (`ens3`, `ens4`, `ens5`, `ens6`) será **WAN1**, **WAN2**, **LAN** e **LAN_BACKUP**.
3. Escolha para cada porta **DHCP (Automático)** ou **Estático (IP/CIDR)** + Gateway e Métrica (`WAN1 = 100`, `WAN2 = 200`).
4. Mantenha marcadas as opções de persistir em `/etc/network/interfaces.d/99-fw-zones` e aplicar automaticamente **NAT (`MASQUERADE`) nas 2 WANs + regras `FORWARD` para LAN e Backup LAN**.
5. Se quiser redundância automática entre os 2 links, ative **Failover Automático Dual-WAN (WAN1 → WAN2)** e clique em **Salvar e Aplicar Portas**.
6. Por fim, clique em **Salvar Regras** no topo para gravar tudo em `/etc/fw/rules.v4`.

---

## 5. Comandos úteis na VM Debian

```bash
# Status e logs do serviço web
sudo systemctl status fw
sudo journalctl -u fw -f

# Ver regras ativas no terminal
sudo iptables -L -n -v --line-numbers
sudo iptables -t nat -L -n -v --line-numbers

# Ver conexões NAT / stateful em tempo real
sudo conntrack -L

# Alterar porta ou senha do painel
sudo nano /etc/fw/fw.env
sudo systemctl restart fw

# Atualizar preservando sua senha e suas regras salvas
cd ~/fw && git pull && sudo bash install.sh
```

> **Dica (`cloud-init`):** Se preferir usar a imagem **Debian GenericCloud `.qcow2`** com provisionamento automático no primeiro boot, use [`gns3/user-data.yaml`](./user-data.yaml) com `cloud-localds seed.iso gns3/user-data.yaml meta-data`.
