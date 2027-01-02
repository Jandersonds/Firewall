#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# Instalador completo do FW v8.0 (NGFW Enterprise — nftables) para Debian 12/13
# (servidor físico bare-metal ou máquina virtual)
#
# Uso:
#   sudo bash install.sh
#   sudo FIREWALL_USER=admin FIREWALL_PASSWORD=sua-senha-forte FIREWALL_PORT=8080 bash install.sh

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERRO] Execute este instalador como root (ex.: sudo bash install.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/fw"
DATA_DIR="/etc/fw"
ENV_FILE="${DATA_DIR}/fw.env"
SYSCTL_FILE="/etc/sysctl.d/99-fw.conf"
RESTORE_HELPER="/usr/local/bin/fw-restore.sh"
SERVICE_DEST="/etc/systemd/system/fw.service"

FW_HOST="${FIREWALL_HOST:-0.0.0.0}"
FW_PORT="${FIREWALL_PORT:-8080}"
FW_USER="${FIREWALL_USER:-admin}"
FW_PASS="${FIREWALL_PASSWORD:-firewall123}"

export DEBIAN_FRONTEND=noninteractive

echo "============================================================"
echo "  FW v8.0 — Instalador Debian (NGFW nftables Nativo)"
echo "============================================================"

# 1. Instalar pacotes necessários via apt
echo "[1/6] Atualizando índices e instalando pacotes via apt-get..."

ARCH="$(uname -m)"
HAS_SSE42=1
if [ "${ARCH}" = "x86_64" ] && ! grep -qw sse4_2 /proc/cpuinfo 2>/dev/null; then
  HAS_SSE42=0
  # Recupera automaticamente caso uma execução anterior tenha sido abortada por sse4.2-support (inclui suricata, libhyperscan5 e DPDK librte-*)
  SSE42_DEPS="$(dpkg-query -W -f='${Package} ${Pre-Depends} ${Depends}\n' 2>/dev/null | awk '/sse4\.2-support/{print $1}' | sort -u || true)"
  for broken_pkg in suricata libhyperscan5 ${SSE42_DEPS} sse4.2-support; do
    if dpkg-query -W -f='${Status}\n' "${broken_pkg}" 2>/dev/null | grep -vq "not-installed"; then
      echo "      [AVISO] Removendo pacote incompatível sem SSE4.2: ${broken_pkg}..."
      dpkg --purge --force-depends --force-remove-reinstreq "${broken_pkg}" >/dev/null 2>&1 || true
    fi
  done
  dpkg --configure -a >/dev/null 2>&1 || true
  apt-get -f install -y --no-install-recommends >/dev/null 2>&1 || true
fi

apt-get update -qq
apt-get install -y --no-install-recommends \
  nftables \
  conntrack \
  iproute2 \
  iputils-ping \
  traceroute \
  vlan \
  dnsmasq \
  squid-openssl \
  wireguard-tools \
  qrencode \
  ethtool \
  openssl \
  apache2-utils \
  procps \
  tcpdump \
  net-tools \
  dnsutils \
  curl \
  ca-certificates \
  git \
  python3 \
  python3-venv \
  python3-pip

# Suricata no Debian 13 (amd64) exige libhyperscan5 (instrução de CPU SSE4.2)
if [ "${HAS_SSE42}" -eq 1 ]; then
  if ! apt-get install -y --no-install-recommends suricata suricata-update; then
    echo "      [AVISO] Falha ao instalar 'suricata'; limpando estado parcial e prosseguindo sem Suricata..."
    SSE42_DEPS="$(dpkg-query -W -f='${Package} ${Pre-Depends} ${Depends}\n' 2>/dev/null | awk '/sse4\.2-support/{print $1}' | sort -u || true)"
    for broken_pkg in suricata libhyperscan5 ${SSE42_DEPS} sse4.2-support; do
      dpkg --purge --force-depends --force-remove-reinstreq "${broken_pkg}" >/dev/null 2>&1 || true
    done
    dpkg --configure -a >/dev/null 2>&1 || true
  fi
else
  echo "      [AVISO] CPU sem instrução SSE4.2 detectada (${ARCH})."
  echo "              No Debian 13, 'suricata' depende de libhyperscan5 (SSE4.2)."
  echo "              Pulando 'suricata' para não interromper a instalação."
  echo "              Dica KVM/QEMU: mude o tipo de CPU da VM para 'host' (host-passthrough), reinicie e rode install.sh novamente."
fi

# 2. Desativar gerenciadores de firewall conflitantes (ufw / firewalld) e preparar dnsmasq/squid/wireguard/suricata
echo "[2/6] Verificando conflitos com outros serviços de firewall e preparando dnsmasq/squid/nftables/wireguard/suricata..."
if [ -d /run/systemd/system ]; then
  for svc in ufw firewalld; do
    if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1; then
      systemctl stop "${svc}" >/dev/null 2>&1 || true
      systemctl disable "${svc}" >/dev/null 2>&1 || true
      echo "      Serviço '${svc}' desativado para evitar conflito com nftables."
    fi
  done
  if [ ! -f /etc/dnsmasq.d/99-fw-dhcp.conf ]; then
    systemctl stop dnsmasq >/dev/null 2>&1 || true
    systemctl disable dnsmasq >/dev/null 2>&1 || true
    echo "      dnsmasq instalado (será ativado ao configurar pools DHCP no painel)."
  fi
  if [ ! -f /etc/fw/proxy.json ]; then
    systemctl stop squid >/dev/null 2>&1 || true
    systemctl disable squid >/dev/null 2>&1 || true
    echo "      squid-openssl instalado (será ativado ao habilitar o Proxy/Inspeção no painel)."
  fi
  if [ ! -f /etc/fw/ids_engines.json ] && systemctl list-unit-files suricata.service >/dev/null 2>&1; then
    systemctl stop suricata >/dev/null 2>&1 || true
    systemctl disable suricata >/dev/null 2>&1 || true
    echo "      suricata instalado (será ativado ao habilitar o motor IDS/IPS no painel)."
  fi
fi
mkdir -p /etc/dnsmasq.d /var/lib/misc /etc/fw/proxy_lists /etc/fw/ips_feeds /etc/fw/ids /etc/wireguard /var/log/suricata
chmod 755 /etc/fw /etc/fw/proxy_lists /etc/fw/ips_feeds /etc/fw/ids /var/log/suricata
chmod 700 /etc/wireguard

# Certificado local descartável exigido pelo squid-openssl para inspecionar SNI (peek/splice) sem precisar instalar CA nos clientes
if [ ! -f /etc/fw/squid-sni.pem ]; then
  openssl req -new -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout /etc/fw/squid-sni.pem -out /etc/fw/squid-sni.pem \
    -subj "/CN=fw-sni-inspector" >/dev/null 2>&1 || true
fi
if [ -f /etc/fw/squid-sni.pem ]; then
  chown root:proxy /etc/fw/squid-sni.pem 2>/dev/null || true
  chmod 640 /etc/fw/squid-sni.pem 2>/dev/null || true
fi

# Certificado TLS autoassinado opcional para HTTPS no painel web (ativado com FIREWALL_TLS=1 em /etc/fw/fw.env)
if [ ! -f /etc/fw/panel-tls.crt ] || [ ! -f /etc/fw/panel-tls.key ]; then
  openssl req -new -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout /etc/fw/panel-tls.key -out /etc/fw/panel-tls.crt \
    -subj "/CN=fw-appliance" >/dev/null 2>&1 || true
  chmod 600 /etc/fw/panel-tls.key 2>/dev/null || true
  chmod 644 /etc/fw/panel-tls.crt 2>/dev/null || true
fi

if [ -f /etc/dnsmasq.conf ] && ! grep -Eq '^\s*conf-dir=/etc/dnsmasq\.d' /etc/dnsmasq.conf; then
  echo "conf-dir=/etc/dnsmasq.d/,*.conf" >> /etc/dnsmasq.conf
fi

# 3. Habilitar roteamento IPv4/IPv6, suporte a VLAN 802.1Q e otimizações de alta vazão no kernel
echo "[3/6] Configurando kernel (ip_forward = 1, módulo 8021q e tuning TCP/BBR)..."
mkdir -p /etc/sysctl.d /etc/modules-load.d
echo "8021q" > /etc/modules-load.d/fw-vlan.conf
modprobe 8021q >/dev/null 2>&1 || true
modprobe nf_tables >/dev/null 2>&1 || true
modprobe tcp_bbr >/dev/null 2>&1 || true
cat > "${SYSCTL_FILE}" <<'EOF'
# FW — Roteamento IPv4/IPv6, proteção TCP e alta vazão (Gigabit+)
net.ipv4.ip_forward = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 16384
net.netfilter.nf_conntrack_max = 262144
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p "${SYSCTL_FILE}" >/dev/null 2>&1 || true

# 4. Instalar aplicação e ambiente virtual Python isolado (compatível com PEP 668 no Debian 12+)
echo "[4/6] Instalando aplicação em ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}" "${DATA_DIR}/snapshots"
rm -rf "${INSTALL_DIR}/app" "${INSTALL_DIR}/static"
cp -r "${SCRIPT_DIR}/web/app" "${INSTALL_DIR}/app"
cp -r "${SCRIPT_DIR}/web/static" "${INSTALL_DIR}/static"
cp "${SCRIPT_DIR}/web/requirements.txt" "${INSTALL_DIR}/requirements.txt"

if [ ! -d "${INSTALL_DIR}/.venv" ]; then
  python3 -m venv "${INSTALL_DIR}/.venv"
fi
"${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"

# 5. Criar arquivo de configuração (preserva credenciais existentes em atualizações)
echo "[5/6] Configurando variáveis em ${ENV_FILE}..."
if [ ! -f "${ENV_FILE}" ]; then
  cat > "${ENV_FILE}" <<EOF
FIREWALL_HOST=${FW_HOST}
FIREWALL_PORT=${FW_PORT}
FIREWALL_USER=${FW_USER}
FIREWALL_PASSWORD=${FW_PASS}
FIREWALL_DATA_DIR=${DATA_DIR}
FIREWALL_ROLLBACK_TIMEOUT=60
FIREWALL_TLS=0
EOF
  chmod 600 "${ENV_FILE}"
  echo "      Arquivo criado com usuário '${FW_USER}' na porta ${FW_PORT}."
else
  echo "      ${ENV_FILE} já existe — credenciais preservadas."
fi

# Script auxiliar executado no boot antes do servidor web para carregar atomicamente rules.nft
cat > "${RESTORE_HELPER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
RULES_FILE="${FIREWALL_DATA_DIR:-/etc/fw}/rules.nft"
if [ -s "${RULES_FILE}" ]; then
  echo "[fw] Carregando regras nftables atomicamente de ${RULES_FILE}..."
  nft -f "${RULES_FILE}"
else
  echo "[fw] Inicializando tabelas base inet (fw_filter, fw_nat, fw_mangle) e sets O(1)..."
  /opt/fw/.venv/bin/python -c "import sys; sys.path.insert(0, '/opt/fw'); from app.config import load_settings; from app.network_manager import NetworkManager; from app.nftables_manager import NftablesManager; cfg = load_settings(); NftablesManager(cfg, NetworkManager(cfg)).ensure_base_tables()" || true
fi
EOF
chmod +x "${RESTORE_HELPER}"

# Launcher que suporta HTTPS opcional (FIREWALL_TLS=1 em /etc/fw/fw.env)
cat > /usr/local/bin/fw-start.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HOST="${FIREWALL_HOST:-0.0.0.0}"
PORT="${FIREWALL_PORT:-8080}"
DATA_DIR="${FIREWALL_DATA_DIR:-/etc/fw}"
TLS_ENABLED="${FIREWALL_TLS:-0}"
TLS_CERT="${FIREWALL_TLS_CERT:-${DATA_DIR}/panel-tls.crt}"
TLS_KEY="${FIREWALL_TLS_KEY:-${DATA_DIR}/panel-tls.key}"
EXTRA_ARGS=()
if [ "${TLS_ENABLED}" = "1" ] || [ "${TLS_ENABLED}" = "true" ]; then
  if [ -f "${TLS_CERT}" ] && [ -f "${TLS_KEY}" ]; then
    EXTRA_ARGS+=(--ssl-certfile "${TLS_CERT}" --ssl-keyfile "${TLS_KEY}")
  fi
fi
exec /opt/fw/.venv/bin/uvicorn app.main:app --host "${HOST}" --port "${PORT}" "${EXTRA_ARGS[@]}"
EOF
chmod +x /usr/local/bin/fw-start.sh
rm -f /usr/local/bin/fw-install-snort3.sh

# Diretórios NGFW (App-ID/DNSBL, CrowdSec, Zeek)
mkdir -p /etc/fw/dnsbl /etc/fw/crowdsec /etc/fw/zeek
chmod 755 /etc/fw/dnsbl /etc/fw/crowdsec /etc/fw/zeek

# Helper opcional para instalar CrowdSec 1.8.x + bouncer NATIVO nftables (Debian 12/13)
cat > /usr/local/bin/fw-install-crowdsec.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "[FW] Instalando repositório oficial CrowdSec (1.8.x) + bouncer nftables..."
apt-get update -qq
apt-get install -y --no-install-recommends curl gnupg ca-certificates nftables
curl -fsSL https://install.crowdsec.net | sh
apt-get install -y --no-install-recommends crowdsec crowdsec-firewall-bouncer-nftables
systemctl enable --now crowdsec crowdsec-firewall-bouncer || true
echo "[FW] CrowdSec (bouncer nftables) pronto! Abra 'NGFW 4 Camadas -> CrowdSec' no painel."
EOF
chmod +x /usr/local/bin/fw-install-crowdsec.sh

# Helper opcional para instalar Zeek LTS (repositório oficial OBS Debian 12/13)
cat > /usr/local/bin/fw-install-zeek.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
DEBIAN_VER="$(. /etc/os-release && echo "${VERSION_ID:-13}")"
REPO_VER="Debian_${DEBIAN_VER}"
echo "[FW] Adicionando repositório oficial OBS security:zeek (${REPO_VER})..."
apt-get update -qq
apt-get install -y --no-install-recommends curl gnupg ca-certificates
curl -fsSL "https://download.opensuse.org/repositories/security:/zeek/${REPO_VER}/Release.key" | gpg --dearmor -o /usr/share/keyrings/zeek-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/zeek-archive-keyring.gpg] https://download.opensuse.org/repositories/security:/zeek/${REPO_VER}/ /" > /etc/apt/sources.list.d/security-zeek.list
apt-get update -qq
apt-get install -y --no-install-recommends zeek-lts
echo "[FW] Zeek instalado em /opt/zeek! Configure a interface passiva em 'NGFW 4 Camadas -> Zeek Forense'."
EOF
chmod +x /usr/local/bin/fw-install-zeek.sh

# Auto-detectar mapeamento inicial das 4 portas (WAN1, WAN2, LAN, LAN_BACKUP) e inicializar tabelas base nftables
"${INSTALL_DIR}/.venv/bin/python" - <<'PYEOF' || true
import sys
sys.path.insert(0, "/opt/fw")
from app.config import load_settings
from app.network_manager import NetworkManager
from app.nftables_manager import NftablesManager
from app.zones_manager import ZonesManager

cfg = load_settings()
net = NetworkManager(cfg)
fw = NftablesManager(cfg, net)
try:
    fw.ensure_base_tables()
except Exception:
    pass
zm = ZonesManager(cfg, net, fw)
data = zm.ensure_initial_config()
print("      Mapeamento inicial de portas (/etc/fw/interfaces.json):")
for p in data.get("ports", []):
    print(f"        - {p['role']:10s} -> {p.get('interface') or 'não atribuída'} ({p.get('mode')})")
PYEOF

# 6. Instalar e iniciar serviço systemd
echo "[6/6] Instalando serviço systemd (fw.service)..."
mkdir -p /etc/systemd/system
cp "${SCRIPT_DIR}/systemd/fw.service" "${SERVICE_DEST}"

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable fw.service
  systemctl restart fw.service
  sleep 2
  systemctl --no-pager --lines=5 status fw.service || true
else
  echo "      [AVISO] systemd não detectado neste ambiente."
  echo "      Para iniciar manualmente: ${INSTALL_DIR}/.venv/bin/uvicorn app.main:app --app-dir ${INSTALL_DIR} --host ${FW_HOST} --port ${FW_PORT}"
fi

echo ""
echo "============================================================"
echo "  Instalação FW v8.0 (nftables) concluída com sucesso!"
echo "============================================================"
echo "  Serviço : systemctl status fw"
echo "  Logs    : journalctl -u fw -f"
echo "  Config  : ${ENV_FILE}"
echo "  Regras  : ${DATA_DIR}/rules.nft"
echo "  Versão  : $(nft --version 2>&1 || true)"
echo ""
echo "  Acesse o painel web em um dos IPs desta VM:"
ip -4 -o addr show scope global 2>/dev/null | awk -v port="${FW_PORT}" '{split($4,a,"/"); printf "    -> http://%s:%s\n", a[1], port}' || echo "    -> http://<IP_DA_VM>:${FW_PORT}"
echo ""
if [ "${FW_PASS}" = "firewall123" ]; then
  echo "  [AVISO] Altere a senha padrão editando ${ENV_FILE} e rodando:"
  echo "          sudo systemctl restart fw"
fi
