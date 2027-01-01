# Instalando o Janderson Firewall em uma VM Debian no GNS3 (QEMU)

Usar uma **VM Debian (12 Bookworm ou 13 Trixie)** no GNS3 QEMU entrega um appliance leve (~512 MB RAM), com kernel Linux próprio completo (`conntrack`, logs `-j LOG` no `journalctl -k`, VLANs 802.1Q, `dnsmasq`, WireGuard e `systemd`), pronto para ser o **host de firewall real da sua rede**.

---

## 1. Criar a VM Debian no GNS3 (QEMU)

1. Baixe a ISO **Debian Netinst** (ex.: `debian-12-amd64-netinst.iso`) ou a imagem **Debian GenericCloud `.qcow2`**.
2. No GNS3: **Edit → Preferences → QEMU → QEMU VMs → New**.
   - **Name**: `Janderson-Firewall-Debian`
   - **RAM**: `512 MB` a `1024 MB`
   - **Network adapters**: `4` (tipo `VirtIO-net-pci` — `ens3` = WAN, `ens4` = LAN, `ens5` = DMZ, `ens6` = MGMT)
   - **Console type**: `vnc` (durante a instalação pela ISO) ou `telnet` (serial)
3. Conecte a primeira interface (`ens3` / WAN) em um nó **NAT** ou **Cloud** do GNS3 para ter acesso à internet durante a instalação.
4. Na instalação do Debian Netinst, selecione apenas **SSH server** e **Standard system utilities** (sem ambiente gráfico, deixando a VM bem enxuta).

---

## 2. Configurar as interfaces de rede no Debian (WAN / LAN / DMZ)

Edite `/etc/network/interfaces` na VM Debian conforme a sua topologia no GNS3:

```text
auto lo
iface lo inet loopback

# WAN (conectada ao NAT/Cloud do GNS3 ou roteador de borda)
auto ens3
iface ens3 inet dhcp

# LAN Interna
auto ens4
iface ens4 inet static
    address 10.10.20.1/24

# DMZ (opcional)
auto ens5
iface ens5 inet static
    address 10.10.30.1/24
```

Aplique a rede:
```bash
sudo systemctl restart networking
ip -br addr
```

---

## 3. Baixar do GitHub e instalar tudo automaticamente

Dentro da VM Debian, execute:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Jandersonds/Firewall.git
cd Firewall
sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte bash install.sh
```

O script [`install.sh`](../install.sh) configura automaticamente:
- Pacotes: `iptables`, `conntrack`, `iproute2`, `procps`, `tcpdump`, `dnsutils`, `python3-venv`, `curl`, `git`.
- Desativa `ufw` ou `firewalld` se estiverem instalados para evitar conflito.
- Habilita `net.ipv4.ip_forward = 1` persistentemente em `/etc/sysctl.d/99-janderson-firewall.conf`.
- Instala o servidor web em `/opt/janderson-firewall` com ambiente virtual Python isolado (`.venv`).
- Cria e habilita o serviço `systemd` **`janderson-firewall.service`** com restauração automática de `/etc/janderson-firewall/rules.v4` no boot.

---

## 4. Acessar o painel web e configurar a rede

Abra no navegador (de uma máquina na LAN, ou do seu host se a VM estiver conectada na Cloud/Host-Only do GNS3):

```text
http://<IP_DA_VM_DEBIAN>:8080
```

- **Usuário padrão**: `admin`
- **Senha padrão**: a que você definiu em `FIREWALL_PASSWORD` (ou `firewall123` se omitida).

No painel, você já pode:
1. Ir em **Templates** → **Roteador / Firewall de Borda (WAN ↔ LAN)**, selecionar `ens3` (WAN) e `ens4` (LAN `10.10.20.0/24`) e aplicar com 1 clique.
2. Ir em **NAT & Port Forward** para publicar servidores internos da LAN/DMZ.
3. Ir em **Auditoria** para acompanhar ao vivo os pacotes registrados por regras `-j LOG` direto do kernel da VM Debian.
4. Clicar em **Salvar Regras** para persistir tudo em `/etc/janderson-firewall/rules.v4` entre reinicializações.

---

## 5. Comandos úteis na VM Debian

```bash
# Status e logs do serviço web
sudo systemctl status janderson-firewall
sudo journalctl -u janderson-firewall -f

# Ver regras ativas no terminal
sudo iptables -L -n -v --line-numbers
sudo iptables -t nat -L -n -v --line-numbers

# Ver conexões NAT / stateful em tempo real
sudo conntrack -L

# Alterar porta ou senha do painel
sudo nano /etc/janderson-firewall/firewall.env
sudo systemctl restart janderson-firewall

# Atualizar do GitHub preservando sua senha e suas regras salvas
cd ~/Firewall && git pull && sudo bash install.sh
```

> **Dica (`cloud-init`):** Se preferir usar a imagem **Debian GenericCloud `.qcow2`** com provisionamento automático no primeiro boot, use [`gns3/user-data.yaml`](./user-data.yaml) com `cloud-localds seed.iso gns3/user-data.yaml meta-data`.
