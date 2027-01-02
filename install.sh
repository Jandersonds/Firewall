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
LOG_DIR="/var/log/fw"
RUN_DIR="/run/fw"
ENV_FILE="${DATA_DIR}/fw.env"
SYSCTL_FILE="/etc/sysctl.d/99-fw.conf"
RESTORE_HELPER="/usr/local/bin/fw-restore.sh"
ENGINE_SERVICE_DEST="/etc/systemd/system/fw-engine.service"
WEB_SERVICE_DEST="/etc/systemd/system/fw-web.service"
TMPFILES_DEST="/etc/tmpfiles.d/fw.conf"

FW_HOST="${FIREWALL_HOST:-0.0.0.0}"
FW_PORT="${FIREWALL_PORT:-8080}"
FW_USER="${FIREWALL_USER:-admin}"
FW_PASS="${FIREWALL_PASSWORD:-firewall123}"

export DEBIAN_FRONTEND=noninteractive

echo "============================================================"
echo "  FW v8.0 — Instalador Debian (nftables + Split-Privilege)"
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

# Toolchain eBPF / XDP (Fase 3) + DPI nDPI (Fase 4) + ZTNA LDAP Utils (Pilar 6)
if ! apt-get install -y --no-install-recommends clang llvm bpftool libbpf-dev libndpi-bin ldap-utils; then
  echo "      [AVISO] Pacotes eBPF/XDP/nDPI/LDAP não disponíveis neste espelho — ficarão opcionais via painel."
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

# Compilar programa eBPF / XDP (fw_xdp.c -> fw_xdp.o) se toolchain estiver instalado
if [ -d /sys/fs/bpf ] && ! grep -q " /sys/fs/bpf bpf " /proc/mounts 2>/dev/null; then
  mount -t bpf bpf /sys/fs/bpf >/dev/null 2>&1 || true
fi
if command -v clang >/dev/null 2>&1 && [ -f /usr/include/bpf/bpf_helpers.h ] && [ -f "${INSTALL_DIR}/app/ebpf/fw_xdp.c" ]; then
  if "${INSTALL_DIR}/.venv/bin/python" -c "import sys; sys.path.insert(0, '/opt/fw'); from app.xdp_manager import build_xdp_object; r = build_xdp_object(); print('      eBPF/XDP compilado:', r.get('object_path'), r.get('size_bytes'), 'bytes') if r.get('ok') else print('      [AVISO] Falha ao compilar fw_xdp.c:', r.get('error', '')[:200])"; then
    true
  fi
fi

# 5. Criar usuário de sistema sem privilégios (fw-ui), configurar permissões e migrar senha para PBKDF2
echo "[5/6] Configurando usuário fw-ui, permissões e ${ENV_FILE}..."
if ! getent group fw-ui >/dev/null 2>&1; then
  groupadd --system fw-ui
fi
if ! id -u fw-ui >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin -g fw-ui fw-ui
fi

mkdir -p "${LOG_DIR}" "${RUN_DIR}" "${DATA_DIR}/snapshots" "${DATA_DIR}/proxy_lists" "${DATA_DIR}/ips_feeds" "${DATA_DIR}/ids" "${DATA_DIR}/dnsbl" "${DATA_DIR}/crowdsec" "${DATA_DIR}/zeek" "${DATA_DIR}/ca" "${DATA_DIR}/ztna"
chown root:root "${DATA_DIR}/ca" 2>/dev/null || true
chmod 755 "${DATA_DIR}/ca" 2>/dev/null || true
chown root:proxy "${DATA_DIR}/ztna" 2>/dev/null || true
chmod 750 "${DATA_DIR}/ztna" 2>/dev/null || true
chown fw-ui:fw-ui "${LOG_DIR}"
chmod 750 "${LOG_DIR}"
chown root:fw-ui "${RUN_DIR}"
chmod 750 "${RUN_DIR}"

if [ ! -f "${ENV_FILE}" ]; then
  cat > "${ENV_FILE}" <<EOF
FIREWALL_HOST=${FW_HOST}
FIREWALL_PORT=${FW_PORT}
FIREWALL_USER=${FW_USER}
FIREWALL_PASSWORD=${FW_PASS}
FIREWALL_DATA_DIR=${DATA_DIR}
FIREWALL_ROLLBACK_TIMEOUT=60
FIREWALL_TLS=0
FW_ENGINE_SOCKET=${RUN_DIR}/engine.sock
EOF
  echo "      Arquivo criado com usuário '${FW_USER}' na porta ${FW_PORT} (senha será migrada para PBKDF2)."
else
  echo "      ${ENV_FILE} já existe — configurações preservadas."
  if ! grep -q '^FW_ENGINE_SOCKET=' "${ENV_FILE}"; then
    echo "FW_ENGINE_SOCKET=${RUN_DIR}/engine.sock" >> "${ENV_FILE}"
  fi
fi

# Migra FIREWALL_PASSWORD -> hash PBKDF2 em /etc/fw/admin_auth.json (0640 root:fw-ui) e remove senha em texto plano do fw.env
"${INSTALL_DIR}/.venv/bin/python" - <<'PYEOF'
import sys
from pathlib import Path
sys.path.insert(0, "/opt/fw")
from app.config import load_settings
from app.auth import bootstrap_admin_auth_from_env

cfg = load_settings()
migrated = bootstrap_admin_auth_from_env(cfg, Path("/etc/fw/fw.env"))
if migrated:
    print("      Hash PBKDF2 inicial gerado em /etc/fw/admin_auth.json (0640 root:fw-ui) e FIREWALL_PASSWORD removido de fw.env.")
else:
    print("      Credencial PBKDF2 existente preservada em /etc/fw/admin_auth.json (FIREWALL_PASSWORD limpo de fw.env).")
PYEOF

# Script auxiliar executado no boot pelo fw-engine (root) antes de abrir o socket RPC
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
chmod 750 "${RESTORE_HELPER}"

# Launcher da camada web (fw-web roda como fw-ui com suporte a HTTPS opcional)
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
chmod 755 /usr/local/bin/fw-start.sh
rm -f /usr/local/bin/fw-install-snort3.sh

# Helper reutilizável para mover a LAPI do CrowdSec da porta 8080 (conflita com o painel FW) para 127.0.0.1:8088
CROWDSEC_FIX_PORT_SCRIPT="/usr/local/bin/fw-fix-crowdsec-port.sh"
cat > "${CROWDSEC_FIX_PORT_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CS_PORT="${CROWDSEC_LAPI_PORT:-8088}"
CHANGED=0
if [ -f /etc/crowdsec/config.yaml ] && grep -Eq 'listen_uri:[[:space:]]*["'\'']?(127\.0\.0\.1|0\.0\.0\.0|localhost):8080["'\'']?' /etc/crowdsec/config.yaml; then
  sed -i -E "s#(listen_uri:[[:space:]]*[\"']?)(127\.0\.0\.1|0\.0\.0\.0|localhost):8080([\"']?)#\1localhost:${CS_PORT}\3#" /etc/crowdsec/config.yaml
  CHANGED=1
fi
if [ -f /etc/crowdsec/local_api_credentials.yaml ] && grep -Eq 'url:[[:space:]]*["'\'']?https?://(127\.0\.0\.1|0\.0\.0\.0|localhost):8080/?["'\'']?' /etc/crowdsec/local_api_credentials.yaml; then
  sed -i -E "s#(url:[[:space:]]*[\"']?https?://)(127\.0\.0\.1|0\.0\.0\.0|localhost):8080/?([\"']?)#\1localhost:${CS_PORT}\3#" /etc/crowdsec/local_api_credentials.yaml
  CHANGED=1
fi
BOUNCER_CFG="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
if [ -f "${BOUNCER_CFG}" ] && grep -Eq 'api_url:[[:space:]]*["'\'']?https?://(127\.0\.0\.1|0\.0\.0\.0|localhost):8080/?["'\'']?' "${BOUNCER_CFG}"; then
  sed -i -E "s#(api_url:[[:space:]]*[\"']?https?://)(127\.0\.0\.1|0\.0\.0\.0|localhost):8080/?([\"']?)#\1localhost:${CS_PORT}/\3#" "${BOUNCER_CFG}"
  CHANGED=1
fi
# Substitui localhost por 127.0.0.1 de forma segura sem backreference adjacente a dígito
if [ "${CHANGED}" -eq 1 ]; then
  sed -i -E "s#localhost:${CS_PORT}#127.0.0.1:${CS_PORT}#g" /etc/crowdsec/config.yaml /etc/crowdsec/local_api_credentials.yaml "${BOUNCER_CFG}" 2>/dev/null || true
  echo "      [FW] CrowdSec LAPI movida de :8080 para 127.0.0.1:${CS_PORT} (evita conflito com o painel FW)."
  if [ -d /run/systemd/system ]; then
    systemctl restart crowdsec >/dev/null 2>&1 || true
    sleep 2
  fi
fi

# Registra automaticamente o bouncer nftables na LAPI caso nenhum bouncer exista (corrige erro 'access forbidden')
KEY_UPDATED=0
if command -v cscli >/dev/null 2>&1 && [ -f "${BOUNCER_CFG}" ]; then
  BOUNCER_COUNT="$(cscli bouncers list -o json 2>/dev/null | grep -c '"name"' || true)"
  if [ "${BOUNCER_COUNT}" -eq 0 ]; then
    NEW_KEY="$(cscli bouncers add fw-nftables-bouncer -o raw 2>/dev/null || true)"
    if [ -n "${NEW_KEY}" ]; then
      python3 - "${BOUNCER_CFG}" "${NEW_KEY}" <<'PYKEY'
import sys
from pathlib import Path
cfg = Path(sys.argv[1])
key = sys.argv[2].strip()
lines = cfg.read_text(encoding="utf-8").splitlines()
replaced = False
out = []
for ln in lines:
    if ln.lstrip().startswith("api_key:"):
        out.append(f"api_key: {key}")
        replaced = True
    else:
        out.append(ln)
if not replaced:
    out.append(f"api_key: {key}")
cfg.write_text("\n".join(out) + "\n", encoding="utf-8")
PYKEY
      chmod 600 "${BOUNCER_CFG}"
      echo "      [FW] Bouncer 'fw-nftables-bouncer' registrado na LAPI e api_key atualizada."
      KEY_UPDATED=1
    fi
  fi
fi

if { [ "${CHANGED}" -eq 1 ] || [ "${KEY_UPDATED}" -eq 1 ]; } && [ -d /run/systemd/system ]; then
  if systemctl list-unit-files crowdsec-firewall-bouncer.service >/dev/null 2>&1; then
    systemctl enable --now crowdsec-firewall-bouncer >/dev/null 2>&1 || systemctl restart crowdsec-firewall-bouncer >/dev/null 2>&1 || true
  fi
fi
EOF
chmod 750 "${CROWDSEC_FIX_PORT_SCRIPT}"
if [ -f /etc/crowdsec/config.yaml ] || [ -f /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml ]; then
  bash "${CROWDSEC_FIX_PORT_SCRIPT}" || true
fi

# Helper opcional para instalar CrowdSec 1.8.x + bouncer NATIVO nftables (Debian 12/13)
cat > /usr/local/bin/fw-install-crowdsec.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "[FW] Instalando repositório oficial CrowdSec (1.8.x) + bouncer nftables..."
apt-get update -qq
apt-get install -y --no-install-recommends curl gnupg ca-certificates nftables
curl -fsSL https://install.crowdsec.net | sh
apt-get install -y --no-install-recommends crowdsec crowdsec-firewall-bouncer-nftables
bash /usr/local/bin/fw-fix-crowdsec-port.sh
systemctl enable --now crowdsec || true
sleep 2
systemctl enable --now crowdsec-firewall-bouncer || true
echo "[FW] CrowdSec (LAPI 127.0.0.1:8088 + bouncer nftables) pronto! Abra 'NGFW 4 Camadas -> CrowdSec' no painel."
EOF
chmod 750 /usr/local/bin/fw-install-crowdsec.sh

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
chmod 750 /usr/local/bin/fw-install-zeek.sh

# Auto-detectar mapeamento inicial das 4 portas e inicializar tabelas base nftables (executa como root)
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

# Regenera suricata-fw.yaml e fw-custom.rules em upgrades (evita YAML antigo sem variáveis ET Open)
try:
    from pathlib import Path
    from app.ids_engine_manager import IdsEngineManager
    if (
        Path("/etc/fw/ids/suricata-fw.yaml").exists()
        or Path("/etc/fw/ids_engines.json").exists()
        or Path("/etc/suricata").exists()
    ):
        ids_mgr = IdsEngineManager(cfg, fw, zones_manager=zm)
        ids_mgr._write_configs(ids_mgr.load_config())
        print("      Configuração Suricata regenerada (/etc/fw/ids/suricata-fw.yaml e /etc/suricata/suricata-fw.yaml).")
except Exception as exc:
    print(f"      [AVISO] Não foi possível regenerar suricata-fw.yaml: {exc}")
PYEOF

# Ajustar permissões finais de /etc/fw para fw-ui (preservando chaves privadas sensíveis)
chown -R fw-ui:fw-ui "${DATA_DIR}"
chmod 750 "${DATA_DIR}"
find "${DATA_DIR}" -maxdepth 1 -type d -exec chmod 750 {} +
[ -f "${ENV_FILE}" ] && chown root:fw-ui "${ENV_FILE}" && chmod 640 "${ENV_FILE}"
[ -f "${DATA_DIR}/admin_auth.json" ] && chown root:fw-ui "${DATA_DIR}/admin_auth.json" && chmod 640 "${DATA_DIR}/admin_auth.json"
[ -f "${DATA_DIR}/.secret" ] && chown fw-ui:fw-ui "${DATA_DIR}/.secret" && chmod 640 "${DATA_DIR}/.secret"
[ -f "${DATA_DIR}/panel-tls.key" ] && chown root:fw-ui "${DATA_DIR}/panel-tls.key" && chmod 640 "${DATA_DIR}/panel-tls.key"
[ -f "${DATA_DIR}/squid-sni.pem" ] && chown root:proxy "${DATA_DIR}/squid-sni.pem" 2>/dev/null || true
[ -f "${DATA_DIR}/squid-sni.pem" ] && chmod 640 "${DATA_DIR}/squid-sni.pem" 2>/dev/null || true
[ -d "${DATA_DIR}/ca" ] && chown root:root "${DATA_DIR}/ca" && chmod 755 "${DATA_DIR}/ca" 2>/dev/null || true
[ -f "${DATA_DIR}/ca/fw-ca.key" ] && chown root:proxy "${DATA_DIR}/ca/fw-ca.key" && chmod 640 "${DATA_DIR}/ca/fw-ca.key" 2>/dev/null || true
[ -f "${DATA_DIR}/ca/fw-ca.pem" ] && chown root:proxy "${DATA_DIR}/ca/fw-ca.pem" && chmod 640 "${DATA_DIR}/ca/fw-ca.pem" 2>/dev/null || true
[ -d "${DATA_DIR}/ztna" ] && chown root:proxy "${DATA_DIR}/ztna" && chmod 750 "${DATA_DIR}/ztna" 2>/dev/null || true
[ -f "${DATA_DIR}/ztna/ldap_bind.secret" ] && chown root:proxy "${DATA_DIR}/ztna/ldap_bind.secret" && chmod 640 "${DATA_DIR}/ztna/ldap_bind.secret" 2>/dev/null || true
chown -R root:fw-ui "${INSTALL_DIR}" 2>/dev/null || true
find "${INSTALL_DIR}" -type d -exec chmod 755 {} + 2>/dev/null || true

# Leitura somente dos logs necessários pelo fw-ui (sem adicioná-lo ao grupo proxy que acessa squid-sni.pem)
if command -v setfacl >/dev/null 2>&1; then
  [ -d /var/log/suricata ] && setfacl -m u:fw-ui:rx /var/log/suricata 2>/dev/null || true
  [ -f /var/log/suricata/eve.json ] && setfacl -m u:fw-ui:r /var/log/suricata/eve.json 2>/dev/null || true
  [ -d /var/log/squid ] && setfacl -m u:fw-ui:rx /var/log/squid 2>/dev/null || true
  [ -f /var/log/squid/access.log ] && setfacl -m u:fw-ui:r /var/log/squid/access.log 2>/dev/null || true
  [ -d /opt/zeek/logs/current ] && setfacl -R -m u:fw-ui:rX /opt/zeek/logs/current 2>/dev/null || true
else
  [ -d /var/log/suricata ] && chmod 755 /var/log/suricata 2>/dev/null || true
  [ -f /var/log/suricata/eve.json ] && chmod 644 /var/log/suricata/eve.json 2>/dev/null || true
fi

# 6. Instalar tmpfiles.d e ambos os serviços systemd endurecidos (fw-engine + fw-web)
echo "[6/6] Instalando serviços systemd endurecidos (fw-engine.service + fw-web.service)..."
mkdir -p /etc/systemd/system /etc/tmpfiles.d
cp "${SCRIPT_DIR}/systemd/fw-tmpfiles.conf" "${TMPFILES_DEST}"
cp "${SCRIPT_DIR}/systemd/fw-engine.service" "${ENGINE_SERVICE_DEST}"
cp "${SCRIPT_DIR}/systemd/fw-web.service" "${WEB_SERVICE_DEST}"

if [ -d /run/systemd/system ]; then
  systemd-tmpfiles --create "${TMPFILES_DEST}" >/dev/null 2>&1 || true
  # Migração segura: desativa o serviço monolítico legado fw.service caso exista
  if systemctl list-unit-files fw.service >/dev/null 2>&1; then
    systemctl stop fw.service >/dev/null 2>&1 || true
    systemctl disable fw.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/fw.service
    echo "      Serviço legado fw.service removido em favor de fw-engine + fw-web."
  fi
  systemctl daemon-reload
  systemctl enable fw-engine.service fw-web.service
  systemctl restart fw-engine.service
  sleep 2
  systemctl restart fw-web.service
  sleep 2
  systemctl --no-pager --lines=4 status fw-engine.service || true
  systemctl --no-pager --lines=4 status fw-web.service || true
else
  echo "      [AVISO] systemd não detectado neste ambiente."
  echo "      Engine: ${INSTALL_DIR}/.venv/bin/python -m app.engine_daemon"
  echo "      Web   : FW_ENGINE_MODE=rpc ${INSTALL_DIR}/.venv/bin/uvicorn app.main:app --app-dir ${INSTALL_DIR} --host ${FW_HOST} --port ${FW_PORT}"
fi

echo ""
echo "============================================================"
echo "  Instalação FW v8.0 (Fases 1–4 + ZTNA/SSL Bump) concluída!"
echo "============================================================"
echo "  Engine  : systemctl status fw-engine     (root, SOAR, eBPF/XDP, RPC)"
echo "  Web UI  : systemctl status fw-web        (fw-ui, ProtectSystem=strict)"
echo "  XDP     : /usr/sbin/bpftool net list     (NGFW -> eBPF / XDP)"
echo "  DPI L7  : which ndpiReader               (NGFW -> DPI L7 nDPI)"
echo "  ZTNA/CA : which ldapsearch               (NGFW -> ZTNA / SSL Bump)"
echo "  Logs    : journalctl -u fw-engine -u fw-web -f"
echo "  Config  : ${ENV_FILE} (0640 root:fw-ui, sem senha em texto plano)"
echo "  Auth    : ${DATA_DIR}/admin_auth.json (PBKDF2-SHA256, 0640 root:fw-ui)"
echo "  Regras  : ${DATA_DIR}/rules.nft"
echo "  Métricas: http://<IP_DA_VM>:${FW_PORT}/metrics (Prometheus)"
echo "  Versão  : $(nft --version 2>&1 || true)"
echo ""
echo "  Acesse o painel web em um dos IPs desta VM:"
ip -4 -o addr show scope global 2>/dev/null | awk -v port="${FW_PORT}" '{split($4,a,"/"); printf "    -> http://%s:%s\n", a[1], port}' || echo "    -> http://<IP_DA_VM>:${FW_PORT}"
echo ""
if [ "${FW_PASS}" = "firewall123" ]; then
  echo "  [AVISO] Se ainda estiver usando a senha inicial 'firewall123', altere-a em:"
  echo "          Painel Web -> Segurança & Senha (grava PBKDF2 em /etc/fw/admin_auth.json)."
fi
