#!/usr/bin/env bash
# installer-proxy-wg.sh - Ubuntu 24.04 LTS
# Configura WireGuard (VPN) + Dante (SOCKS5 com user/senha) e utilitários
# Uso:
#   bash installer-proxy-wg.sh instalar
#   bash installer-proxy-wg.sh criar
#   bash installer-proxy-wg.sh adicionar-peer NOME
#   bash installer-proxy-wg.sh status|iniciar|parar|reiniciar|info

set -euo pipefail

### ====== CONFIGURAÇÕES ======
WG_IF="wg0"
WG_PORT=51820
SERVER_IP="${SERVER_IP:-167.172.69.210}"        # pode sobrescrever via env SERVER_IP=...
VPN_NET="10.200.200.0/24"
SERVER_VPN_ADDR="10.200.200.1/24"
CLIENTS_DIR="/root/clients"
BASE_CLIENT_IP="10.200.200."                    # clientes recebem .2, .3, ...

# Proxy SOCKS5 (Dante)
SOCKS_PORT=1080
SOCKS_USER_NOTPRIV="sockd"                      # usuário não-privilegiado do dante

### ====== FUNÇÕES AUXILIARES ======
msg() { echo -e "\033[1;32m==>\033[0m $*"; }
err() { echo -e "\033[1;31m[ERRO]\033[0m $*" >&2; }
die() { err "$*"; exit 1; }

detect_iface() {
  local ifc
  ifc=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i=="dev") print $(i+1)}' | head -n1 || true)
  [[ -z "${ifc}" ]] && ifc="eth0"
  echo "$ifc"
}

ensure_pkg() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >/dev/null
}

wg_next_ip() {
  # acha próximo IP disponível no /24 começando em .2
  local used ips n ip
  used=$(wg show "${WG_IF}" allowed-ips 2>/dev/null | awk '{print $2}' | cut -d/ -f1 || true)
  for n in $(seq 2 254); do
    ip="${BASE_CLIENT_IP}${n}"
    if ! grep -q -w "$ip" <<< "$used"; then
      echo "$ip"
      return 0
    fi
  done
  return 1
}

ensure_dirs() {
  mkdir -p /etc/wireguard "$CLIENTS_DIR"
  chmod 700 "$CLIENTS_DIR"
}

### ====== INSTALAÇÃO ======
instalar() {
  msg "Atualizando pacotes…"
  apt-get update -y >/dev/null

  msg "Instalando dependências (WireGuard, iptables, qrencode, Dante)…"
  ensure_pkg wireguard iproute2 iptables resolvconf qrencode
  ensure_pkg dante-server || true   # tenta instalar dante; presente no Ubuntu

  ensure_dirs

  local MAIN_IF
  MAIN_IF=$(detect_iface)
  msg "Interface de saída detectada: ${MAIN_IF}"

  # Gera chaves do servidor se não existirem
  if [[ ! -f /etc/wireguard/server_private.key ]]; then
    msg "Gerando chaves WireGuard (servidor)…"
    umask 077
    wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
  fi
  local SERVER_PRIV SERVER_PUB
  SERVER_PRIV=$(cat /etc/wireguard/server_private.key)
  SERVER_PUB=$(cat /etc/wireguard/server_public.key)

  msg "Escrevendo /etc/wireguard/${WG_IF}.conf…"
  cat > "/etc/wireguard/${WG_IF}.conf" <<WGCONF
[Interface]
Address = ${SERVER_VPN_ADDR}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV}
SaveConfig = true
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s ${VPN_NET} -o ${MAIN_IF} -j MASQUERADE; iptables -A FORWARD -i ${MAIN_IF} -o ${WG_IF} -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -A FORWARD -i ${WG_IF} -o ${MAIN_IF} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s ${VPN_NET} -o ${MAIN_IF} -j MASQUERADE; iptables -D FORWARD -i ${MAIN_IF} -o ${WG_IF} -m state --state RELATED,ESTABLISHED -j ACCEPT || true; iptables -D FORWARD -i ${WG_IF} -o ${MAIN_IF} -j ACCEPT || true
WGCONF
  chmod 600 "/etc/wireguard/${WG_IF}.conf"

  msg "Ativando forwarding de IP…"
  echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-wg.conf
  sysctl --system >/dev/null

  # UFW (se presente)
  if command -v ufw >/dev/null 2>&1; then
    msg "Ajustando UFW…"
    ufw allow ${WG_PORT}/udp || true
    ufw allow ${SOCKS_PORT}/tcp || true
    sed -i 's/DEFAULT_FORWARD_POLICY.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw || true
    grep -q "net.ipv4.ip_forward=1" /etc/ufw/sysctl.conf 2>/dev/null || echo "net.ipv4.ip_forward=1" >> /etc/ufw/sysctl.conf
    ufw status | grep -q "Status: active" && ufw reload || true
  fi

  msg "Habilitando e iniciando WireGuard…"
  systemctl enable --now "wg-quick@${WG_IF}"

  ### ====== Dante (SOCKS5) ======
  if dpkg -s dante-server >/dev/null 2>&1; then
    msg "Configurando Dante (SOCKS5)…"
    # garante usuário não-privilegiado
    id -u "${SOCKS_USER_NOTPRIV}" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "${SOCKS_USER_NOTPRIV}"

    local MAIN_IF
    MAIN_IF=$(detect_iface)

    cat > /etc/danted.conf <<DANTECONF
# Dante SOCKS5 - auth por usuario/senha (PAM: contas do sistema)
logoutput: syslog
internal: 0.0.0.0 port = ${SOCKS_PORT}
external: ${MAIN_IF}

clientmethod: none
socksmethod: username # exige usuario/senha

user.notprivileged: ${SOCKS_USER_NOTPRIV}

# Permissões de clientes
client pass {
  from: 0.0.0.0/0 to: 0.0.0.0/0
  log: connect disconnect error
}

# Bloqueios básicos de loopback
block {
  from: 0.0.0.0/0 to: 127.0.0.0/8
  log: error
}

# Permitir TCP
socks pass {
  from: 0.0.0.0/0 to: 0.0.0.0/0
  protocol: tcp udp
  log: connect disconnect error
}

# Permitir UDP ASSOCIATE (jogos/voip)
udp pass {
  from: 0.0.0.0/0 to: 0.0.0.0/0
  log: error
}
DANTECONF

    # PAM (autentica em usuários do sistema)
    if [[ ! -f /etc/pam.d/sockd ]]; then
      cat > /etc/pam.d/sockd <<'PAM'
auth    required pam_unix.so
account required pam_unix.so
session required pam_unix.so
PAM
    fi

    systemctl enable --now danted
  else
    msg "Pacote 'dante-server' não disponível. Pulei a configuração do SOCKS5."
    msg "Se quiser SOCKS5 com user/senha via 'gost' ou '3proxy', posso te passar variante."
  fi

  msg "Instalação finalizada."
  info
}

### ====== CRIAR USUÁRIO/SENHA PARA O PROXY ======
criar_usuario_proxy() {
  if ! dpkg -s dante-server >/dev/null 2>&1; then
    die "Dante não está instalado. Rode:  bash $(basename "$0") instalar"
  fi
  msg "Criar usuário para o proxy SOCKS5 (Dante)."
  read -rp "Nome de usuário: " USERNAME
  [[ -z "${USERNAME}" ]] && die "Usuário inválido."
  if id -u "$USERNAME" >/dev/null 2>&1; then
    msg "Usuário já existe. Atualizando senha…"
  else
    adduser --disabled-login --gecos "" "$USERNAME"
  fi
  passwd "$USERNAME"
  msg "Usuário '$USERNAME' pronto para autenticar no SOCKS5 (porta ${SOCKS_PORT})."
  systemctl reload danted || systemctl restart danted
  info
}

### ====== ADICIONAR PEER WIREGUARD ======
add_peer() {
  local NAME="${1:-}"
  [[ -z "${NAME}" ]] && die "Uso: $(basename "$0") adicionar-peer <nome>"

  [[ -f "/etc/wireguard/${WG_IF}.conf" ]] || die "WireGuard não configurado. Rode 'instalar' primeiro."
  ensure_dirs

  local NEXT_IP
  NEXT_IP=$(wg_next_ip) || die "Sem IP disponível no range ${VPN_NET}."

  local PRIV PUB
  umask 077
  wg genkey | tee "/tmp/${NAME}_priv.key" | wg pubkey > "/tmp/${NAME}_pub.key"
  PRIV=$(cat "/tmp/${NAME}_priv.key")
  PUB=$(cat "/tmp/${NAME}_pub.key")

  msg "Registrando peer no servidor…"
  cat >> "/etc/wireguard/${WG_IF}.conf" <<PEER
[Peer]
# ${NAME}
PublicKey = ${PUB}
AllowedIPs = ${NEXT_IP}/32
PEER

  # Aplica sem reiniciar
  wg addconf "${WG_IF}" <(wg-quick strip "${WG_IF}") || systemctl restart "wg-quick@${WG_IF}"

  local SERVER_PUB
  SERVER_PUB=$(cat /etc/wireguard/server_public.key)

  local CLIENT_CONF="${CLIENTS_DIR}/${NAME}.conf"
  cat > "${CLIENT_CONF}" <<CLIENTCONF
[Interface]
PrivateKey = ${PRIV}
Address = ${NEXT_IP}/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = ${SERVER_PUB}
Endpoint = ${SERVER_IP}:${WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CLIENTCONF

  chmod 600 "${CLIENT_CONF}"
  rm -f "/tmp/${NAME}_priv.key" "/tmp/${NAME}_pub.key"

  msg "Cliente criado: ${CLIENT_CONF}"
  if command -v qrencode >/dev/null 2>&1; then
    echo "QR code (para WireGuard mobile):"
    qrencode -t ansiutf8 < "${CLIENT_CONF}"
  fi
  info
}

### ====== STATUS / CONTROLES ======
status_services() {
  echo "---- WireGuard (${WG_IF}) ----"
  (wg show || true) | sed 's/^/  /'
  systemctl --no-pager -l status "wg-quick@${WG_IF}" 2>/dev/null | sed -n '1,12p'
  echo
  echo "---- Dante (SOCKS5) ----"
  systemctl --no-pager -l status danted 2>/dev/null | sed -n '1,12p'
  echo
  ss -ltun | awk 'NR==1||/:(51820|'"${SOCKS_PORT}"')\s/'
}

control_services() {
  local action="${1:-}"
  case "$action" in
    iniciar)
      systemctl start "wg-quick@${WG_IF}" || true
      systemctl start danted || true
      ;;
    parar)
      systemctl stop "wg-quick@${WG_IF}" || true
      systemctl stop danted || true
      ;;
    reiniciar)
      systemctl restart "wg-quick@${WG_IF}" || true
      systemctl restart danted || true
      ;;
    *)
      die "Uso: $(basename "$0") {iniciar|parar|reiniciar}"
      ;;
  esac
  status_services
}

info() {
  echo
  echo "================= INFO ================="
  echo "IP do servidor:        ${SERVER_IP}"
  echo "WireGuard porta:       ${WG_PORT} (UDP)"
  echo "WireGuard if:          ${WG_IF}"
  echo "Range VPN:             ${VPN_NET} (server ${SERVER_VPN_ADDR})"
  echo "Clientes WireGuard:    ${CLIENTS_DIR}/NOME.conf"
  echo "SOCKS5 (Dante):        porta ${SOCKS_PORT}/TCP (auth usuario/senha via PAM)"
  echo "Comandos:"
  echo "  bash $(basename "$0") instalar"
  echo "  bash $(basename "$0") criar              # cria usuario/senha p/ proxy SOCKS5"
  echo "  bash $(basename "$0") adicionar-peer NOME"
  echo "  bash $(basename "$0") status|iniciar|parar|reiniciar|info"
  echo "========================================"
}

### ====== DISPATCH ======
main() {
  local cmd="${1:-}"
  case "$cmd" in
    instalar) instalar ;;
    criar) criar_usuario_proxy ;;
    adicionar-peer) shift; add_peer "${1:-}" ;;
    status) status_services ;;
    iniciar|parar|reiniciar) control_services "$cmd" ;;
    info|"") info ;;
    *) die "Comando desconhecido: '$cmd' (use instalar|criar|adicionar-peer|status|iniciar|parar|reiniciar|info)" ;;
  esac
}

main "${@}"
