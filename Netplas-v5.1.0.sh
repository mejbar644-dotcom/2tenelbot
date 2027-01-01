#!/usr/bin/env bash
# ============================================================
#  GitHub: Netplas
#  AmneziaWG Anti-Filter Tunnel v4.11.0 (Iran <-> Foreign)
#  - Auto-detect SSH port on the Iran server (never lock yourself out)
#  - Token v4.3 (S3/S4/MTU at the end) + backward compat with v4 / v4.2
#  - S3/S4 only written when the installed amneziawg supports them
#  - UDP buffer tuning, MTU in token (default 1380), auto UFW rule
#  - Iran watchdog, richer diagnostics, zero-downtime peer update
#  - Daily port rotation (10-port pool, switch 06:00 Iran time, both sides)
#  - Emergency port switch, show token/pubkey, selective forwarding (Iran)
#  - Multi-tunnel: awg0, awg1, ... each with its own subnet/services/locks/chain
#  - Overview table of ALL tunnels (option 8 / option 4 -> all)
#  - Per-tunnel LABEL
#  - Edit FWD_PORTS / KEEP_TCP_PORTS live, no reinstall (option 9)
#  - Automatic RPS tuning on both servers (option 10 / at install)
#  - Quick-Add (option 11): add another Iran server in one step, paste its key right there
#  - Colored NETPLAS banner, status bar and a static, categorized menu (fixed option numbers)
#  - Persistent traffic stats with vnstat (option 12): main NIC + every tunnel, survives port rotation
#  - v4.10: AUTO PARALLEL TUNNELS (option 16)
#  - NEW v4.11: Real Stateful TCP transport (option 17): native C bridge (no FakeTCP, no GitHub download)
# ============================================================

set -uo pipefail

CFG_DIR="/etc/amnezia/amneziawg"
CIDR="30"
KEEP_TCP_PORTS="22,80,443,10052"   # ports that must stay on the Iran server
DEFAULT_MTU=1380
TOKEN_VER="v4.5"

WATCHDOG_BIN="/usr/local/bin/awg-watchdog.sh"
WATCHDOG_UNIT="/etc/systemd/system/awg-watchdog@.service"
ROTATE_BIN="/usr/local/bin/awg-rotate.sh"
ROTATE_UNIT="/etc/systemd/system/awg-rotate@.service"
RPS_BIN="/usr/local/bin/awg-rps.sh"
RPS_UNIT="/etc/systemd/system/awg-rps.service"
RPS_CRON="/etc/cron.d/awg-rps"
PORTS=""
UFW_PORTS=""
LABEL=""

USERSPACE=0
USE_S34=0
ROT_OFFSET=0
FWD_MODE="all"
FWD_PORTS=""
AUTO=0          # 1 inside options 1/2: no questions, best defaults

# ---------- per-interface state (multi-tunnel) ----------
set_iface() { # NAME -> every per-tunnel resource is derived from the name
  IFACE=$1
  CFG="${CFG_DIR}/${IFACE}.conf"
  META="${CFG_DIR}/${IFACE}.meta"
  LOCK="/run/awg-rotate-${IFACE}.lock"
  LAST="/run/awg-rotate-${IFACE}.last"
  DNAT_CHAIN="AWG_DNAT_${IFACE}"
  WATCHDOG_CRON="/etc/cron.d/awg-watchdog-${IFACE}"
  ROTATE_CRON="/etc/cron.d/awg-rotate-${IFACE}"
}
set_subnet() { # IDX -> 10.0.IDX.0/30  (.1 foreign, .2 Iran)
  IDX=$1
  IR_ADDR="10.0.${IDX}.2"
  FR_ADDR="10.0.${IDX}.1"
}
set_iface awg0
set_subnet 0

# ---------- colors (safe when TERM is unset / not a terminal) ----------
if [[ -t 1 ]] && command -v tput >/dev/null 2>&1 && tput setaf 1 >/dev/null 2>&1; then
  CYAN=$(tput setaf 6); YELLOW=$(tput setaf 3); GREEN=$(tput setaf 2)
  RED=$(tput setaf 1); BLUE=$(tput setaf 4); BOLD=$(tput bold); RESET=$(tput sgr0)
  DIM=$(tput dim 2>/dev/null || true); GRAY=$DIM
  if (( $(tput colors 2>/dev/null || echo 0) >= 16 )); then GRAY=$(tput setaf 8); fi
else
  CYAN=""; YELLOW=""; GREEN=""; RED=""; BLUE=""; BOLD=""; RESET=""; DIM=""; GRAY=""
fi
# thin rules / separators: Unicode only when the locale is UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) HL="─"; VL="│" ;;
  *)                                HL="-"; VL="|" ;;
esac
info()  { echo "${CYAN}[*]${RESET} $*"; }
ok()    { echo "${GREEN}[+]${RESET} $*"; }
warn()  { echo "${YELLOW}[!]${RESET} $*"; }
err()   { echo "${RED}[x]${RESET} $*" >&2; }
die()   { err "$*"; exit 1; }

banner() {
  local -a art
  local -a grad=("${BOLD}${CYAN}" "${BOLD}${CYAN}" "${CYAN}" "${BLUE}" "${BOLD}${BLUE}")
  local i
  mapfile -t art <<'NETPLAS_ART'
 _   _ _____ _____ ____  _        _    ____  
| \ | | ____|_   _|  _ \| |      / \  / ___| 
|  \| |  _|   | | | |_) | |     / _ \ \___ \ 
| |\  | |___  | | |  __/| |___ / ___ \ ___) |
|_| \_|_____| |_| |_|   |_____/_/   \_\____/ 
NETPLAS_ART
  echo
  for i in "${!art[@]}"; do
    printf '  %s%s%s\n' "${grad[i % ${#grad[@]}]}" "${art[i]}" "$RESET"
  done
  echo "  ${BOLD}AmneziaWG Anti-Filter Tunnel${RESET} ${CYAN}v4.11.0${RESET}   ${GRAY}GitHub: Netplas${RESET}"
}

[[ $EUID -eq 0 ]] || die "Run this script as root."

# ---------- helpers ----------
rnd() { # rnd MIN MAX  -> uniform-ish random integer
  local min=$1 max=$2 span=$(( $2 - $1 + 1 ))
  echo $(( min + ( $(od -An -N4 -tu4 /dev/urandom | tr -d ' ') % span ) ))
}

main_iface() {
  ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}'
}

pub_ip() { curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null || true; }

is_num() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }

valid_mtu() { is_num "${1:-}" && (( $1 >= 576 && $1 <= 1500 )); }

ask_mtu() { # sets MTU
  local in
  info "Higher MTU (1360-1380) = fewer packets and less CPU; 1280 is the safest. Same value on both sides."
  if (( AUTO )); then in=""; else read -rp "Tunnel MTU [${DEFAULT_MTU}]: " in; fi
  MTU=${in:-$DEFAULT_MTU}
  valid_mtu "$MTU" || die "Invalid MTU '${MTU}' (allowed: 576-1500)."
}

ask_label() { # sets LABEL (optional, shown in the overview table)
  local in
  if (( AUTO )); then in=""; else read -rp "Label for this tunnel (optional, e.g. tehran-main) [none]: " in; fi
  in=${in//[^A-Za-z0-9_.-]/_}
  LABEL=${in:0:14}
}

# ---------- daily port rotation ----------
# Both servers derive the SAME port from (PSK + day number); nothing is sent
# over the network. The "day" flips at 06:00 Iran time (UTC+3:30 = 02:30 UTC).
# Every cycle of N days is a full shuffle of the pool, so no port repeats
# inside a cycle.
rot_port() { # rot_port [DAY_OFFSET] -> port for that day
  local off=${1:-0} day n cycle pos p
  local -a pool
  read -ra pool <<< "${PORTS//,/ }"
  n=${#pool[@]}; (( n > 0 )) || return 1
  day=$(( ( $(date -u +%s) - 9000 ) / 86400 + off + ${ROT_OFFSET:-0} ))
  cycle=$(( day / n )); pos=$(( day % n ))
  for p in "${pool[@]}"; do
    printf '%s %s\n' "$(printf '%s:%s:%s' "$PSK" "$cycle" "$p" | sha256sum | cut -c1-16)" "$p"
  done | LC_ALL=C sort | sed -n "$((pos + 1))p" | cut -d' ' -f2
}

# Every UDP port already claimed by ANOTHER tunnel on this server: the current
# PORT plus all entries of the rotation pool PORTS, read from each *.meta file.
used_ports() {
  local f v
  for f in "${CFG_DIR}"/*.meta; do
    [[ -e "$f" && "$f" != "$META" ]] || continue
    for v in PORT PORTS; do
      sed -n "s/^${v}=//p" "$f" | head -n1 | tr ',' '\n'
    done
  done | grep -E '^[0-9]+$' | sort -un
}

port_in_use() { used_ports | grep -qx "${1:-x}"; } # PORT -> 0 if another tunnel uses it

gen_ports() { # 10 unique random ports (not used by other tunnels) -> PORTS
  local -a arr=(); local p x dup used
  used=$(used_ports)
  while (( ${#arr[@]} < 10 )); do
    p=$(rnd 20000 60000); dup=0
    for x in "${arr[@]:-}"; do [[ "$x" == "$p" ]] && dup=1; done
    grep -qx "$p" <<< "$used" && dup=1
    (( dup )) || arr+=("$p")
  done
  PORTS=$(IFS=,; echo "${arr[*]}")
}

ensure_time_sync() {
  command -v timedatectl >/dev/null 2>&1 || { warn "timedatectl not found - make sure the clock is accurate (NTP)."; return 0; }
  timedatectl set-ntp true >/dev/null 2>&1 || true
  sleep 1
  if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == "yes" ]]; then
    ok "System clock is NTP-synchronized."
  else
    warn "Clock is NOT confirmed NTP-synchronized. Port rotation needs both servers' clocks within a few seconds of each other."
  fi
}

# ---------- SSH port protection (Iran) ----------
add_keep_port() {
  local p=$1
  is_num "$p" && (( p >= 1 && p <= 65535 )) || return 1
  case ",${KEEP_TCP_PORTS}," in *",${p},"*) return 0 ;; esac
  KEEP_TCP_PORTS="${KEEP_TCP_PORTS},${p}"
  ok "SSH port ${p} added to KEEP_TCP_PORTS."
}

ensure_ssh_port_kept() {
  local p found=0
  KEEP_TCP_PORTS=${KEEP_TCP_PORTS// /}

  # 1) the port of the CURRENT ssh session (4th field of SSH_CONNECTION)
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    p=$(awk '{print $4}' <<< "$SSH_CONNECTION")
    add_keep_port "$p" && found=1
  fi

  # 2) sudo usually strips SSH_CONNECTION -> ask sshd what it listens on
  if [[ $found -eq 0 ]] && command -v sshd >/dev/null 2>&1; then
    while read -r p; do
      add_keep_port "$p" && found=1
    done < <(sshd -T 2>/dev/null | awk '$1=="port"{print $2}')
  fi

  # 3) last resort: listening sockets owned by sshd
  if [[ $found -eq 0 ]] && command -v ss >/dev/null 2>&1; then
    while read -r p; do
      add_keep_port "$p" && found=1
    done < <(ss -H -tlnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}' | sort -un)
  fi

  if [[ $found -eq 0 ]]; then
    warn "Could not detect the SSH port automatically. Make sure it is in: ${KEEP_TCP_PORTS}"
  fi
  info "TCP ports kept on Iran server: ${KEEP_TCP_PORTS}"
}

# ---------- install ----------
detect_os() {
  . /etc/os-release 2>/dev/null || true
  OS_ID="${ID:-unknown}"; OS_LIKE="${ID_LIKE:-}"; OS_CODENAME="${VERSION_CODENAME:-}"
}

install_tools() {
  detect_os
  info "Installing prerequisites..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl wget git iptables iproute2 openresolv \
      software-properties-common ca-certificates build-essential \
      "linux-headers-$(uname -r)" >/dev/null 2>&1 || \
  apt-get install -y -qq curl wget git iptables iproute2 \
      software-properties-common ca-certificates build-essential >/dev/null 2>&1

  if [[ "$OS_ID" == "ubuntu" ]]; then
    add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1 || true
    apt-get update -qq
    apt-get install -y -qq amneziawg amneziawg-tools >/dev/null 2>&1 || true
  fi

  if ! command -v awg >/dev/null 2>&1; then
    warn "Package not available; building amneziawg-tools from source..."
    rm -rf /tmp/awg-tools
    git clone -q --depth 1 https://github.com/amnezia-vpn/amneziawg-tools /tmp/awg-tools \
      || die "Cannot fetch amneziawg-tools."
    make -s -C /tmp/awg-tools/src -j"$(nproc)" >/dev/null \
      && make -s -C /tmp/awg-tools/src install >/dev/null \
      || die "Build of amneziawg-tools failed."
  fi
  command -v awg >/dev/null 2>&1 || die "'awg' still not found."
  ok "amneziawg-tools ready ($(command -v awg))."
  install_vnstat || true
}

kernel_ok() {
  modprobe amneziawg >/dev/null 2>&1
  ip link add dev awgtest type amneziawg >/dev/null 2>&1 || return 1
  ip link del awgtest >/dev/null 2>&1
  return 0
}

install_userspace() {
  command -v amneziawg-go >/dev/null 2>&1 && { ok "amneziawg-go already installed."; return 0; }
  warn "Kernel module unavailable (LXC/OpenVZ detected). Installing amneziawg-go..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq golang-go >/dev/null 2>&1 || apt-get install -y -qq golang >/dev/null 2>&1
  command -v go >/dev/null 2>&1 || die "Go toolchain not available."
  rm -rf /tmp/awg-go
  git clone -q --depth 1 https://github.com/amnezia-vpn/amneziawg-go /tmp/awg-go \
    || die "Cannot fetch amneziawg-go."
  ( cd /tmp/awg-go && go build -o /usr/local/bin/amneziawg-go . ) >/dev/null 2>&1 \
    || die "Build of amneziawg-go failed."
  chmod +x /usr/local/bin/amneziawg-go
  [[ -e /dev/net/tun ]] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200 2>/dev/null; chmod 600 /dev/net/tun; }
  ok "amneziawg-go installed."
}

# Does the INSTALLED awg (tool + kernel module / userspace daemon) accept S3/S4 ?
probe_s34() {
  local dev="awgprobe" keyfile rc=1
  ip link del "$dev" >/dev/null 2>&1 || true

  if [[ $USERSPACE -eq 0 ]]; then
    ip link add dev "$dev" type amneziawg >/dev/null 2>&1 || return 1
  else
    amneziawg-go "$dev" >/dev/null 2>&1 || return 1
    sleep 1
  fi

  keyfile=$(mktemp)
  awg genkey > "$keyfile"
  if awg set "$dev" private-key "$keyfile" s3 11 s4 13 >/dev/null 2>&1 \
     && awg showconf "$dev" 2>/dev/null | grep -Eq '^S3 *= *11$' \
     && awg showconf "$dev" 2>/dev/null | grep -Eq '^S4 *= *13$'; then
    rc=0
  fi
  rm -f "$keyfile"

  ip link del "$dev" >/dev/null 2>&1 || true
  pkill -f "amneziawg-go ${dev}" >/dev/null 2>&1 || true
  return $rc
}

setup_backend() {
  if kernel_ok; then
    ok "Kernel module 'amneziawg' works."
    echo "amneziawg" > /etc/modules-load.d/amneziawg.conf
    USERSPACE=0
  else
    install_userspace
    USERSPACE=1
  fi
  mkdir -p /etc/default
  if [[ $USERSPACE -eq 1 ]]; then
    cat > /etc/default/amneziawg <<'EOF'
WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go
AWG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go
WG_SUDO=1
EOF
  else
    : > /etc/default/amneziawg
  fi

  if probe_s34; then
    USE_S34=1
    ok "Installed AmneziaWG supports S3/S4 (v2.0 padding)."
  else
    USE_S34=0
    warn "Installed AmneziaWG does NOT support S3/S4 -> they will be disabled."
  fi
}

# ---------- obfuscation profile ----------
gen_profile() {
  JC=$(rnd 3 8)
  JMIN=$(rnd 40 90)
  JMAX=$(rnd $((JMIN + 60)) 1000)

  S1=$(rnd 20 140)
  S2=$(rnd 20 140)
  while [[ $((S1 + 56)) -eq $S2 ]]; do S2=$(rnd 20 140); done

  if [[ $USE_S34 -eq 1 ]]; then
    S3=$(rnd 10 60)
    case "${S4_MODE:-normal}" in
      off) S4=0 ;;
      low) S4=$(rnd 4 8) ;;
      *)   S4=$(rnd 10 30) ;;
    esac
  else
    S3=0; S4=0
  fi

  H1=$(rnd 100000 2147483000); H2=$(rnd 100000 2147483000)
  H3=$(rnd 100000 2147483000); H4=$(rnd 100000 2147483000)
  while [[ "$H2" == "$H1" ]]; do H2=$(rnd 100000 2147483000); done
  while [[ "$H3" == "$H1" || "$H3" == "$H2" ]]; do H3=$(rnd 100000 2147483000); done
  while [[ "$H4" == "$H1" || "$H4" == "$H2" || "$H4" == "$H3" ]]; do H4=$(rnd 100000 2147483000); done
}

# v4.5 layout: new fields are always APPENDED so old fields never shift.
encode_token() {
  printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
    "$TOKEN_VER" "$FOREIGN_IP" "$AWG_PORT" "$FR_PUB" "$PSK" \
    "$JC" "$JMIN" "$JMAX" "$S1" "$S2" "$H1" "$H2" "$H3" "$H4" \
    "$S3" "$S4" "$MTU" "${PORTS:-}" "${IDX:-0}" "${ROT_OFFSET:-0}" "${PAR_MAX_T:-}" \
    | base64 -w0
}

decode_token() {
  local raw; raw=$(echo "$1" | tr -d ' \n\r' | base64 -d 2>/dev/null) || die "Invalid token."
  local V="" TOKEN_MTU=""
  FOREIGN_IP=""; AWG_PORT=""; FR_PUB=""; PSK=""; PORTS=""; TOKEN_IDX=0; ROT_OFFSET=0; PAR_MAX_T=""
  JC=""; JMIN=""; JMAX=""; S1=""; S2=""; S3=0; S4=0; H1=""; H2=""; H3=""; H4=""
  IFS='|' read -r V _ <<< "$raw"

  case "$V" in
    v4.5)  # ...|S3|S4|MTU|PORTS|IDX|ROT_OFFSET|PAR_MAX_T
      IFS='|' read -r V FOREIGN_IP AWG_PORT FR_PUB PSK JC JMIN JMAX S1 S2 H1 H2 H3 H4 S3 S4 TOKEN_MTU PORTS TOKEN_IDX ROT_OFFSET PAR_MAX_T <<< "$raw" ;;
    v4.4)  # ...|S1|S2|H1..H4|S3|S4|MTU|PORTS
      IFS='|' read -r V FOREIGN_IP AWG_PORT FR_PUB PSK JC JMIN JMAX S1 S2 H1 H2 H3 H4 S3 S4 TOKEN_MTU PORTS <<< "$raw" ;;
    v4.3)  # ...|S1|S2|H1..H4|S3|S4|MTU   (no rotation)
      IFS='|' read -r V FOREIGN_IP AWG_PORT FR_PUB PSK JC JMIN JMAX S1 S2 H1 H2 H3 H4 S3 S4 TOKEN_MTU <<< "$raw" ;;
    v4.2)  # old layout: S3/S4 sit between S2 and H1
      IFS='|' read -r V FOREIGN_IP AWG_PORT FR_PUB PSK JC JMIN JMAX S1 S2 S3 S4 H1 H2 H3 H4 <<< "$raw" ;;
    v4)    # oldest layout: no S3/S4 at all
      IFS='|' read -r V FOREIGN_IP AWG_PORT FR_PUB PSK JC JMIN JMAX S1 S2 H1 H2 H3 H4 <<< "$raw"
      S3=0; S4=0 ;;
    *) die "Token version mismatch (got '${V}')." ;;
  esac

  [[ -n "$FR_PUB" && -n "$AWG_PORT" && -n "$FOREIGN_IP" && -n "$PSK" ]] || die "Token is incomplete."
  local v pp
  for v in AWG_PORT JC JMIN JMAX S1 S2 S3 S4 H1 H2 H3 H4 TOKEN_IDX ROT_OFFSET; do
    is_num "${!v}" || die "Token field ${v} is invalid (${!v:-empty})."
  done
  (( TOKEN_IDX <= 255 )) || die "Token tunnel number is invalid."
  is_num "${PAR_MAX_T:-}" || PAR_MAX_T=""
  if [[ -n "$PORTS" ]]; then
    for pp in ${PORTS//,/ }; do
      is_num "$pp" && (( pp >= 1 && pp <= 65535 )) || die "Token port pool is invalid."
    done
  fi

  # MTU: only v4.3+ tokens carry it; otherwise ask later
  if [[ -n "$TOKEN_MTU" ]] && valid_mtu "$TOKEN_MTU"; then
    MTU="$TOKEN_MTU"; MTU_FROM_TOKEN=1
  else
    MTU=""; MTU_FROM_TOKEN=0
  fi
}

# ---------- config writers ----------
common_iface_block() {
  cat <<EOF
[Interface]
PrivateKey = ${PRIV}
Address = ${SELF_ADDR}/${CIDR}
ListenPort = ${AWG_PORT}
MTU = ${MTU}
Jc = ${JC}
Jmin = ${JMIN}
Jmax = ${JMAX}
S1 = ${S1}
S2 = ${S2}
EOF
  # S3/S4 only when supported by this install AND enabled by the token
  if [[ $USE_S34 -eq 1 ]]; then
    (( ${S3:-0} > 0 )) && echo "S3 = ${S3}"
    (( ${S4:-0} > 0 )) && echo "S4 = ${S4}"
  fi
  cat <<EOF
H1 = ${H1}
H2 = ${H2}
H3 = ${H3}
H4 = ${H4}
EOF
}

# nat-table rules that follow the pool RETURN rule inside the DNAT chain:
#   1) keep-TCP RETURN   2) DNAT of TCP+UDP (all or selective)
# Used by write_iran_cfg (as PostUp lines) AND by edit_forwarding (live apply).
iran_rule_specs() {
  local C="$DNAT_CHAIN"
  echo "-A ${C} -p tcp -m multiport --dports ${KEEP_TCP_PORTS} -j RETURN"
  if [[ "$FWD_MODE" == "selective" ]]; then
    echo "-A ${C} -p tcp -m multiport --dports ${FWD_PORTS} -j DNAT --to-destination ${FR_ADDR}"
    echo "-A ${C} -p udp -m multiport --dports ${FWD_PORTS} -j DNAT --to-destination ${FR_ADDR}"
  else
    echo "-A ${C} -p tcp -j DNAT --to-destination ${FR_ADDR}"
    echo "-A ${C} -p udp -j DNAT --to-destination ${FR_ADDR}"
  fi
}

write_iran_cfg() {
  local NIC=$1 C="$DNAT_CHAIN" fw nt
  mkdir -p "$CFG_DIR"; chmod 700 "$CFG_DIR"
  fw=$(iran_rule_specs | sed 's/^/PostUp = iptables -t nat /')
  nt=$(notrack_lines "${PORTS:-$AWG_PORT}")
  { common_iface_block
    cat <<EOF
PostUp = sysctl -qw net.ipv4.ip_forward=1
${nt}
PostUp = iptables -t nat -N ${C} 2>/dev/null || true
PostUp = iptables -t nat -F ${C}
PostUp = iptables -t nat -C PREROUTING -i ${NIC} -j ${C} 2>/dev/null || iptables -t nat -I PREROUTING 1 -i ${NIC} -j ${C}
PostUp = iptables -t nat -A ${C} -p udp -m multiport --dports ${PORTS:-$AWG_PORT} -j RETURN
${fw}
PostUp = iptables -t nat -C POSTROUTING -o %i -j SNAT --to-source ${IR_ADDR} 2>/dev/null || iptables -t nat -A POSTROUTING -o %i -j SNAT --to-source ${IR_ADDR}
PostUp = iptables -C FORWARD -i ${NIC} -o %i -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ${NIC} -o %i -j ACCEPT
PostUp = iptables -C FORWARD -i %i -o ${NIC} -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i %i -o ${NIC} -j ACCEPT
PostUp = iptables -t mangle -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostUp = [ -x /usr/local/bin/awg-rps.sh ] && /usr/local/bin/awg-rps.sh --iface %i || true
PostUp = [ -x /usr/local/bin/awg-lb.sh ] && /usr/local/bin/awg-lb.sh --sync || true
PreDown = [ -x /usr/local/bin/awg-lb.sh ] && /usr/local/bin/awg-lb.sh --drain %i || true
PostDown = iptables -t nat -D PREROUTING -i ${NIC} -j ${C} 2>/dev/null || true
PostDown = iptables -t nat -F ${C} 2>/dev/null || true
PostDown = iptables -t nat -X ${C} 2>/dev/null || true
PostDown = iptables -t nat -D POSTROUTING -o %i -j SNAT --to-source ${IR_ADDR} 2>/dev/null || true
PostDown = iptables -D FORWARD -i ${NIC} -o %i -j ACCEPT 2>/dev/null || true
PostDown = iptables -D FORWARD -i %i -o ${NIC} -j ACCEPT 2>/dev/null || true
PostDown = iptables -t mangle -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true

[Peer]
PublicKey = ${FR_PUB}
PresharedKey = ${PSK}
AllowedIPs = ${FR_ADDR}/32
Endpoint = ${FOREIGN_IP}:${AWG_PORT}
PersistentKeepalive = 25
EOF
  } > "$CFG"
  chmod 600 "$CFG"
}

write_foreign_cfg() {
  local NIC=$1 nt
  nt=$(notrack_lines "${PORTS:-$AWG_PORT}")
  mkdir -p "$CFG_DIR"; chmod 700 "$CFG_DIR"
  { common_iface_block
    cat <<EOF
PostUp = sysctl -qw net.ipv4.ip_forward=1
${nt}
PostUp = iptables -C FORWARD -i %i -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i %i -j ACCEPT
PostUp = iptables -C FORWARD -o %i -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o %i -j ACCEPT
PostUp = iptables -t nat -C POSTROUTING -s ${IR_ADDR}/32 -o ${NIC} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s ${IR_ADDR}/32 -o ${NIC} -j MASQUERADE
PostUp = iptables -t mangle -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostUp = [ -x /usr/local/bin/awg-rps.sh ] && /usr/local/bin/awg-rps.sh --iface %i || true
PostDown = iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true
PostDown = iptables -D FORWARD -o %i -j ACCEPT 2>/dev/null || true
PostDown = iptables -t nat -D POSTROUTING -s ${IR_ADDR}/32 -o ${NIC} -j MASQUERADE 2>/dev/null || true
PostDown = iptables -t mangle -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
EOF
    if [[ -n "${IR_PUB:-}" ]]; then
      cat <<EOF

[Peer]
PublicKey = ${IR_PUB}
PresharedKey = ${PSK}
AllowedIPs = ${IR_ADDR}/32
PersistentKeepalive = 25
EOF
    fi
  } > "$CFG"
  chmod 600 "$CFG"
}

have_systemd_unit() {
  [[ -d /run/systemd/system ]] || return 1
  [[ -f /usr/lib/systemd/system/awg-quick@.service || -f /lib/systemd/system/awg-quick@.service ]]
}

# Idempotent: safe to call for first start AND for a full restart.
bring_up() {
  set -a; . /etc/default/amneziawg 2>/dev/null || true; set +a

  if have_systemd_unit; then
    mkdir -p "/etc/systemd/system/awg-quick@${IFACE}.service.d"
    cat > "/etc/systemd/system/awg-quick@${IFACE}.service.d/override.conf" <<'EOF'
[Service]
EnvironmentFile=-/etc/default/amneziawg
Restart=on-failure
RestartSec=5
EOF
    systemctl daemon-reload
    systemctl stop "awg-quick@${IFACE}" >/dev/null 2>&1 || true
    awg-quick down "$IFACE" >/dev/null 2>&1 || true
    ip link del "$IFACE" >/dev/null 2>&1 || true

    systemctl enable "awg-quick@${IFACE}" >/dev/null 2>&1 && ok "Enabled on boot."
    if systemctl restart "awg-quick@${IFACE}" && ip link show "$IFACE" >/dev/null 2>&1; then
      ok "Interface ${IFACE} is up (managed by systemd)."
      return 0
    fi

    warn "systemd failed to start awg-quick@${IFACE}:"
    journalctl -u "awg-quick@${IFACE}" -n 8 --no-pager 2>/dev/null || true
    warn "Falling back to a direct start (diagnostics will show systemd as inactive)."
    systemctl stop "awg-quick@${IFACE}" >/dev/null 2>&1 || true
  fi

  # no systemd (or unit failed): direct start
  awg-quick down "$IFACE" >/dev/null 2>&1 || true
  ip link del "$IFACE" >/dev/null 2>&1 || true
  awg-quick up "$IFACE" || die "awg-quick failed to start ${IFACE}."
  ok "Interface ${IFACE} is up."
}

# NAT servers keep one conntrack entry per flow; scaled by RAM.
conntrack_tuning() {
  modprobe nf_conntrack >/dev/null 2>&1 || true
  if [[ ! -e /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    warn "nf_conntrack not available here - skipping conntrack tuning."
    return 0
  fi
  local kb max cur hs
  kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
  if   (( kb < 1048576 )); then max=131072
  elif (( kb < 2097152 )); then max=262144
  elif (( kb < 4194304 )); then max=524288
  else max=1048576; fi
  cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
  (( cur > max )) && max=$cur
  hs=$((max / 4))

  echo "nf_conntrack" > /etc/modules-load.d/nf_conntrack.conf
  echo "options nf_conntrack hashsize=${hs}" > /etc/modprobe.d/awg-nf_conntrack.conf
  cat > /etc/sysctl.d/99-awg-conntrack.conf <<EOF
net.netfilter.nf_conntrack_max=${max}
net.netfilter.nf_conntrack_tcp_timeout_established=3600
net.netfilter.nf_conntrack_tcp_timeout_time_wait=30
net.netfilter.nf_conntrack_tcp_timeout_close_wait=60
net.netfilter.nf_conntrack_tcp_timeout_fin_wait=60
EOF
  [[ -w /sys/module/nf_conntrack/parameters/hashsize ]] && echo "$hs" > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null
  if sysctl -q -p /etc/sysctl.d/99-awg-conntrack.conf >/dev/null 2>&1; then
    ok "conntrack table: max=${max}, established timeout 1h."
  else
    warn "Could not apply conntrack settings (container? the host controls them)."
  fi
}

sysctl_tuning() {
  cat > /etc/sysctl.d/99-awg.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_mtu_probing=1
# UDP buffers (prevents packet loss under high load)
net.core.rmem_max=33554432
net.core.wmem_max=33554432
net.core.rmem_default=262144
net.core.wmem_default=262144
net.core.netdev_max_backlog=16384
net.core.rps_sock_flow_entries=32768
EOF
  local k v
  for k in netdev_budget=600 netdev_budget_usecs=8000; do
    v=${k%%=*}
    [[ -e "/proc/sys/net/core/${v}" ]] && echo "net.core.${k}" >> /etc/sysctl.d/99-awg.conf
  done
  sysctl -q --system >/dev/null 2>&1 || true
  conntrack_tuning
}

# ---------- RPS tuning (Iran + foreign) ----------
RPS_CONF="/etc/default/awg-rps"
RPS_POSTUP='PostUp = [ -x /usr/local/bin/awg-rps.sh ] && /usr/local/bin/awg-rps.sh --iface %i || true'

cpu_mask() { # N cpus -> hex mask in /sys format (comma-separated 32-bit words)
  local n=$1 rem full out="" i
  rem=$(( n % 32 )); full=$(( n / 32 ))
  (( rem > 0 )) && out=$(printf '%x' $(( (1 << rem) - 1 )))
  for (( i = 0; i < full; i++ )); do out="${out:+${out},}ffffffff"; done
  echo "$out"
}

rps_status() {
  local d m on=0 out=""
  for d in /sys/class/net/awg[0-9]* "/sys/class/net/$(main_iface)"; do
    [[ -r "$d/queues/rx-0/rps_cpus" ]] || continue
    m=$(cat "$d/queues/rx-0/rps_cpus")
    [[ -n "${m//[0,]/}" ]] && on=1
    out="${out:+${out} }${d##*/}=${m}"
  done
  if [[ -z "$out" ]]; then echo "n/a"
  elif (( on )); then echo "on (${out})"
  else echo "off (${out})"; fi
}

install_rps() {
  local cpus nic nq; cpus=$(nproc --all 2>/dev/null || nproc)
  if (( cpus < 2 )); then
    warn "Only one CPU core - RPS is pointless here, skipping."
    return 0
  fi
  {
    echo '#!/usr/bin/env bash'
    declare -f main_iface cpu_mask
    cat <<'EOF'
# awg-rps.sh [--off | --iface NAME]
# rps-v2
SYS=${AWG_SYS:-/sys/class/net}
NIC_RPS=auto   # auto | on | off
[[ -r /etc/default/awg-rps ]] && . /etc/default/awg-rps
cpus=$(nproc --all 2>/dev/null || nproc)
mask=$(cpu_mask "$cpus")
flow=32768
done_q=0

set_rps() { # DEV MASK
  local q per=0 queues=("$SYS/$1"/queues/rx-*)
  [[ -n "${2//[0,]/}" ]] && per=$(( flow / ${#queues[@]} ))
  for q in "${queues[@]}"; do
    [[ -w "$q/rps_cpus" ]] || continue
    echo "$2" > "$q/rps_cpus" 2>/dev/null && done_q=$((done_q + 1))
    [[ -w "$q/rps_flow_cnt" ]] && echo "$per" > "$q/rps_flow_cnt" 2>/dev/null
  done
  echo "RPS $1: mask=$2"
}

if [[ "${1:-}" == "--off" ]]; then
  sysctl -qw net.core.rps_sock_flow_entries=0 2>/dev/null
else
  sysctl -qw net.core.rps_sock_flow_entries="$flow" 2>/dev/null
fi

if [[ "${1:-}" == "--iface" ]]; then
  set_rps "${2:?interface name}" "$mask"
  (( done_q > 0 )); exit
fi

for d in "$SYS"/awg[0-9]*; do
  [[ -d "$d" ]] || continue
  if [[ "${1:-}" == "--off" ]]; then set_rps "${d##*/}" 0; else set_rps "${d##*/}" "$mask"; fi
done

tune_nic() { # every step is optional: unsupported drivers are skipped
  command -v ethtool >/dev/null 2>&1 || return 0
  local mr mt cr ct args=()
  if ethtool -N "$1" rx-flow-hash udp4 sdfn >/dev/null 2>&1 \
     || ethtool -n "$1" rx-flow-hash udp4 2>/dev/null | grep -q 'bytes 0 & 1'; then
    echo "NIC $1: UDP RSS uses IP+port"
  else
    echo "NIC $1: UDP RSS by port is NOT supported (parallel tunnels may share one queue; try NIC_RPS=on)"
  fi
  read -r mr mt cr ct < <(ethtool -g "$1" 2>/dev/null | awk '/^Pre-set/{s=1} /^Current/{s=2} /^RX:/{r[s]=$2} /^TX:/{t[s]=$2} END{print r[1]+0, t[1]+0, r[2]+0, t[2]+0}')
  (( ${mr:-0} > 4096 )) && mr=4096
  (( ${mt:-0} > 4096 )) && mt=4096
  (( ${cr:-0} < ${mr:-0} )) && args+=(rx "$mr")
  (( ${ct:-0} < ${mt:-0} )) && args+=(tx "$mt")
  if (( ${#args[@]} )); then
    ethtool -G "$1" "${args[@]}" >/dev/null 2>&1 && echo "NIC $1: ring ${args[*]}"
  fi
  ethtool -K "$1" rx-udp-gro-forwarding on >/dev/null 2>&1
  ethtool -K "$1" rx-gro-list off >/dev/null 2>&1
  if ethtool -k "$1" 2>/dev/null | grep -q '^rx-udp-gro-forwarding: on'; then
    echo "NIC $1: UDP GRO forwarding is on"
  else
    echo "NIC $1: UDP GRO forwarding is NOT supported / still off"
  fi
  return 0
}

nic=$(main_iface)
if [[ -n "$nic" && -d "$SYS/$nic/queues" ]]; then
  [[ "${1:-}" == "--off" ]] || tune_nic "$nic"
  queues=("$SYS/$nic"/queues/rx-*)
  nic_mask=0
  if [[ "${1:-}" != "--off" ]]; then
    if [[ "$NIC_RPS" != "off" ]]; then
      nic_mask=$mask
    fi
  fi
  set_rps "$nic" "$nic_mask"
fi
(( done_q > 0 ))
EOF
  } > "$RPS_BIN"
  chmod 755 "$RPS_BIN"

  if [[ -d /run/systemd/system ]]; then
    cat > "$RPS_UNIT" <<EOF
[Unit]
Description=AmneziaWG RPS tuning (spread RX load over all CPUs)
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${RPS_BIN}

[Install]
WantedBy=multi-user.target
EOF
    rm -f "$RPS_CRON"
    systemctl daemon-reload
    systemctl enable awg-rps.service >/dev/null 2>&1 || true
  else
    echo "@reboot root ${RPS_BIN}" > "$RPS_CRON"
    chmod 644 "$RPS_CRON"
  fi

  command -v ethtool >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ethtool >/dev/null 2>&1 \
    || warn "ethtool could not be installed; NIC tuning skipped."

  if "$RPS_BIN"; then
    ok "RPS enabled (persistent across reboots and tunnel restarts)."
  else
    warn "RPS could not be applied (no interface yet, or /sys is read-only)."
  fi

  nic=$(main_iface); nq=$(ls -d "/sys/class/net/${nic}/queues/rx-"* 2>/dev/null | wc -l)
  if (( nq >= 2 )) && [[ -d /run/systemd/system ]]; then
    systemctl cat irqbalance.service >/dev/null 2>&1 \
      || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq irqbalance >/dev/null 2>&1
    if systemctl enable --now irqbalance >/dev/null 2>&1; then
      ok "irqbalance is active (${nic} has ${nq} RX queues)."
    else
      warn "irqbalance could not be installed/started."
    fi
  fi
}

# Adds the PostUp line to existing configs (no reinstall, no restart).
add_rps_postup() {
  local x
  for x in $(list_ifaces); do
    (
      set_iface "$x"
      [[ -f "$CFG" ]] || exit 0
      grep -qF 'awg-rps.sh --iface' "$CFG" && exit 0
      exec 9>"$LOCK"
      flock -w 60 9 || exit 1
      umask 077
      awk -v L="$RPS_POSTUP" '{print} /^\[Interface\]/{print L}' "$CFG" > "${CFG}.new" \
        && grep -qF 'awg-rps.sh --iface' "${CFG}.new" && mv "${CFG}.new" "$CFG"
    ) || warn "Could not add the RPS PostUp line to ${x}."
  done
}

remove_rps() {
  [[ -e "$RPS_BIN" || -e "$RPS_UNIT" || -e "$RPS_CRON" ]] || return 0
  [[ -x "$RPS_BIN" ]] && "$RPS_BIN" --off >/dev/null 2>&1
  systemctl disable awg-rps.service >/dev/null 2>&1 || true
  rm -f "$RPS_UNIT" "$RPS_CRON" "$RPS_BIN" "$RPS_CONF"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

rps_menu() {
  local a n
  echo "RPS status: $(rps_status)"
  read -rp "[e]nable / [d]isable / Enter to cancel: " a
  case "${a,,}" in
    e*) read -rp "RPS on main NIC: auto / on / off [auto]: " n
        case "${n,,}" in on|off) n=${n,,} ;; *) n=auto ;; esac
        echo "NIC_RPS=${n}" > "$RPS_CONF"
        sysctl_tuning
        install_rps
        [[ -x "$RPS_BIN" ]] && add_rps_postup
        upgrade_existing ;;
    d*) remove_rps; ok "RPS disabled." ;;
    *)  info "No change." ;;
  esac
}

# ---------- S4 padding (added to every DATA packet) ----------
ask_s4() { # sets S4_MODE
  local a
  echo "S4 padding: 1) normal 10-30 bytes   2) low 4-8 (busy servers)   3) off"
  if (( AUTO )); then a=""; else read -rp "Choice [1]: " a; fi
  case "$a" in 2) S4_MODE=low ;; 3) S4_MODE=off ;; *) S4_MODE=normal ;; esac
}

set_s4() { # change S4 on an existing tunnel; the value MUST match on both sides
  local new role
  pick_existing_iface
  role=$(meta_get ROLE)
  grep -Eq '^S[34] *=' "$CFG" || die "${IFACE} runs without S3/S4; nothing to change."
  echo "Current S4: $(awk '/^S4 /{print $3}' "$CFG") (empty = off)"
  read -rp "New S4 (0 = off, max 32; use the SAME number on both servers): " new
  is_num "$new" && (( new <= 32 )) || die "Invalid value."
  exec 9>"$LOCK"
  flock -w 60 9 || die "A port rotation is in progress, try again in a minute."
  sed -i '/^S4 *=/d' "$CFG"
  (( new > 0 )) && sed -i "/^S2 *=/a S4 = ${new}" "$CFG"
  exec 9>&-
  if [[ "$role" == "foreign" ]]; then
    decode_token "$(meta_get TOKEN)"
    S4=$new; PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
    ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
    MTU=${MTU:-$(meta_get MTU)}
    meta_set TOKEN "$(encode_token)"
  fi
  bring_up
  warn "The tunnel stays down until the OTHER server has S4=${new} too."
}

# ---------- apply v4.9+ changes to already-configured tunnels ----------
upgrade_existing() {
  local x
  for x in $(list_ifaces); do
    (
      set_iface "$x"; idx=$(meta_get IDX); set_subnet "${idx:-0}"
      [[ -f "$CFG" ]] || exit 0
      exec 9>"$LOCK"
      flock -w 60 9 || { warn "${x} is busy (rotation/watchdog); run the upgrade again."; exit 1; }
      if [[ "$(meta_get ROLE)" == "iran" ]]; then
        sed -i "s/-o %i -j MASQUERADE/-o %i -j SNAT --to-source ${IR_ADDR}/g" "$CFG"
        if iptables -t nat -C POSTROUTING -o "$x" -j MASQUERADE 2>/dev/null; then
          iptables -t nat -A POSTROUTING -o "$x" -j SNAT --to-source "$IR_ADDR" \
            && iptables -t nat -D POSTROUTING -o "$x" -j MASQUERADE
        fi
        if ! grep -qF 'awg-lb.sh --drain' "$CFG"; then
          umask 077
          awk '/^PostDown/ && !done {
                 print "PostUp = [ -x /usr/local/bin/awg-lb.sh ] && /usr/local/bin/awg-lb.sh --sync || true"
                 print "PreDown = [ -x /usr/local/bin/awg-lb.sh ] && /usr/local/bin/awg-lb.sh --drain %i || true"
                 done=1 } {print}' "$CFG" > "${CFG}.new" && mv "${CFG}.new" "$CFG"
        fi
      fi
      chmod 600 "$CFG"
      exec 9>&-
      PORTS=$(meta_get PORTS)
      if [[ -n "$PORTS" ]]; then
        install_rotation >/dev/null
        systemctl restart "awg-rotate@${x}" >/dev/null 2>&1 || true
      fi
    )
  done
}

# ---------- multi-tunnel load balancing (Iran) ----------
LB_CONF="${CFG_DIR}/lb.conf"
LB_BIN="/usr/local/bin/awg-lb.sh"
LB_UNIT="/etc/systemd/system/awg-lb.service"

write_lb_bin() {
  cat > "$LB_BIN" <<'EOF'
#!/usr/bin/env bash
# awg-lb.sh --sync | --drain IFACE | --loop
CFG_DIR=${AWG_CFG_DIR:-/etc/amnezia/amneziawg}
RUN=${AWG_LB_RUN:-/run/awg-lb}
CHAIN=AWG_LB
mkdir -p "$RUN"
[[ -r "$CFG_DIR/lb.conf" ]] || exit 0
. "$CFG_DIR/lb.conf"
meta() { sed -n "s/^$2=//p" "$CFG_DIR/$1.meta" 2>/dev/null | head -n1; }
alive() { ip link show "$1" >/dev/null 2>&1; }

sync_rules() (
  flock -w 10 8 || exit 1
  read -r first _ <<< "$LB_IFACES"
  nic=$(meta "$first" NIC); keep=$(meta "$first" KEEP_TCP_PORTS)
  match=""
  [[ "$(meta "$first" FWD_MODE)" == "selective" ]] && match="-m multiport --dports $(meta "$first" FWD_PORTS)"
  [[ -n "$nic" && -n "$keep" ]] || exit 1
  members=()
  for x in $LB_IFACES; do alive "$x" && [[ ! -e "$RUN/$x.down" ]] && members+=("$x"); done
  if (( ! ${#members[@]} )); then for x in $LB_IFACES; do alive "$x" && members+=("$x"); done; fi
  (( ${#members[@]} )) || read -ra members <<< "$LB_IFACES"
  n=${#members[@]}
  rules=$(
    echo "*nat"; echo ":$CHAIN - [0:0]"; echo "-F $CHAIN"
    for f in "$CFG_DIR"/*.meta; do
      x=$(basename "$f" .meta); [[ "$(meta "$x" ROLE)" == "iran" ]] || continue
      pool=$(meta "$x" PORTS); pool=${pool:-$(meta "$x" PORT)}
      [[ -n "$pool" ]] || continue
      fip=$(meta "$x" FOREIGN_IP); [[ -n "$fip" ]] && echo "-A $CHAIN -s $fip/32 -j RETURN"
      echo "-A $CHAIN -p udp -m multiport --dports $pool -j RETURN"
    done
    echo "-A $CHAIN -p tcp -m multiport --dports $keep -j RETURN"
    for proto in tcp udp; do
      for (( i = 0; i < n; i++ )); do
        stat=""
        (( n - i > 1 )) && stat="-m statistic --mode nth --every $((n - i)) --packet 0"
        idx=$(meta "${members[i]}" IDX)
        echo "-A $CHAIN -p $proto $match $stat -j DNAT --to-destination 10.0.${idx:-0}.1"
      done
    done
    echo "COMMIT"
  )
  if [[ "$rules" != "$(cat "$RUN/applied" 2>/dev/null)" ]] || ! iptables -t nat -L "$CHAIN" -n >/dev/null 2>&1; then
    iptables-restore --noflush <<< "$rules" || exit 1
    printf '%s\n' "$rules" > "$RUN/applied"
    logger -t awg-lb "active tunnels: ${members[*]}" 2>/dev/null
  fi
  if [[ "$(iptables -t nat -S PREROUTING | grep -m1 '^-A')" != "-A PREROUTING -i $nic -j $CHAIN" ]]; then
    while iptables -t nat -D PREROUTING -i "$nic" -j "$CHAIN" 2>/dev/null; do :; done
    iptables -t nat -I PREROUTING 1 -i "$nic" -j "$CHAIN"
  fi
) 8>"$RUN/lock"

case "${1:-}" in
  --sync) sync_rules ;;
  --drain)
    [[ " $LB_IFACES " == *" ${2:-x} "* ]] || exit 0
    date +%s > "$RUN/$2.down"; sync_rules ;;
  --loop)
    declare -A good bad
    while [[ -r "$CFG_DIR/lb.conf" ]]; do
      . "$CFG_DIR/lb.conf"
      for x in $LB_IFACES; do
        since=$(cat "$RUN/$x.down" 2>/dev/null || echo 0)
        (( $(date +%s) - since < 5 )) && good[$x]=0
        peer=$(meta "$x" PEER_ADDR)
        if alive "$x" && ping -c1 -W1 -I "$x" "$peer" >/dev/null 2>&1; then
          bad[$x]=0; good[$x]=$(( ${good[$x]:-0} + 1 ))
          (( good[$x] >= 2 )) && rm -f "$RUN/$x.down"
        else
          good[$x]=0; bad[$x]=$(( ${bad[$x]:-0} + 1 ))
          (( bad[$x] >= 3 )) && [[ ! -e "$RUN/$x.down" ]] && date +%s > "$RUN/$x.down"
          (( bad[$x] == 30 )) && conntrack -D --reply-src "$peer" >/dev/null 2>&1
        fi
      done
      sync_rules
      sleep 3
    done ;;
  *) echo "usage: awg-lb.sh --sync | --drain IFACE | --loop"; exit 1 ;;
esac
EOF
  chmod 755 "$LB_BIN"
}

lb_remove() {
  local nic
  systemctl disable --now awg-lb >/dev/null 2>&1 || true
  nic=$(main_iface)
  rm -f "$LB_CONF" "$LB_BIN" "$LB_UNIT"
  while iptables -t nat -D PREROUTING -i "$nic" -j AWG_LB 2>/dev/null; do :; done
  iptables -t nat -F AWG_LB 2>/dev/null; iptables -t nat -X AWG_LB 2>/dev/null
  rm -rf /run/awg-lb
  systemctl daemon-reload >/dev/null 2>&1 || true
}

lb_enable() {
  local x pick host first_host="" n=0
  local -a all=()
  [[ -d /run/systemd/system ]] || die "Load balancing needs systemd."
  for x in $(list_ifaces); do
    [[ "$(meta_of "${CFG_DIR}/${x}.meta" ROLE)" == "iran" ]] && all+=("$x")
  done
  (( ${#all[@]} >= 2 )) || die "Create at least two tunnels to the same foreign server first."
  read -rp "Tunnels to balance [${all[*]}]: " pick
  pick=${pick:-${all[*]}}
  for x in $pick; do
    [[ " ${all[*]} " == *" $x "* ]] || die "'${x}' is not an Iran tunnel here."
    host=$(meta_of "${CFG_DIR}/${x}.meta" FOREIGN_IP)
    [[ -n "$host" ]] || host=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "${CFG_DIR}/${x}.conf")
    first_host=${first_host:-$host}
    [[ "$host" == "$first_host" ]] || die "All tunnels must go to the SAME foreign server."
    n=$((n + 1))
  done
  (( n >= 2 && n <= 8 )) || die "Choose 2 to 8 tunnels."
  command -v conntrack >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1 \
    || warn "conntrack tool not installed: connections of a dead tunnel expire by themselves."
  upgrade_existing
  echo "LB_IFACES=\"$(echo $pick)\"" > "$LB_CONF"; chmod 600 "$LB_CONF"
  write_lb_bin
  cat > "$LB_UNIT" <<EOF
[Unit]
Description=AmneziaWG load balancer and health check
After=network-online.target

[Service]
ExecStart=${LB_BIN} --loop
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  rm -rf /run/awg-lb
  systemctl daemon-reload
  systemctl enable awg-lb >/dev/null 2>&1
  systemctl restart awg-lb
  sleep 2
  if iptables -t nat -L AWG_LB -n >/dev/null 2>&1; then
    ok "Load balancing active over: $(echo $pick)"
    warn "KEEP / forward settings are taken from $(echo $pick | cut -d' ' -f1) (change them with option 9)."
    warn "On the FOREIGN server, any rule or service bound to awg0 / 10.0.0.1 must also cover the other tunnels."
  else
    err "AWG_LB chain was not created. Check: journalctl -u awg-lb"
  fi
}

lb_menu() {
  local a
  read -rp "Load balance: [e]nable / [d]isable / [s]tatus: " a
  case "${a,,}" in
    e*) lb_enable ;;
    d*) lb_remove; ok "Load balancing disabled." ;;
    s*) [[ -f "$LB_CONF" ]] || { info "Not enabled."; return 0; }
        cat "$LB_CONF"
        echo "Drained: $(ls /run/awg-lb/*.down 2>/dev/null | xargs -rn1 basename | tr '\n' ' ')"
        iptables -t nat -L AWG_LB -n -v ;;
    *)  info "No change." ;;
  esac
}

# ---------- MTU of an existing tunnel ----------
set_mtu() {
  local new
  pick_existing_iface
  echo "Current MTU: $(meta_get MTU)"
  read -rp "New MTU (576-1420; use the SAME value on both servers): " new
  valid_mtu "$new" && (( new <= 1420 )) || die "Invalid MTU."
  exec 9>"$LOCK"
  flock -w 60 9 || die "A port rotation is in progress, try again in a minute."
  sed -i "s/^MTU *=.*/MTU = ${new}/" "$CFG"
  meta_set MTU "$new"
  exec 9>&-
  ip link set dev "$IFACE" mtu "$new" 2>/dev/null && ok "Applied live (no restart)."
  if [[ "$(meta_get ROLE)" == "foreign" ]]; then
    decode_token "$(meta_get TOKEN)"
    MTU=$new; PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
    ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
    meta_set TOKEN "$(encode_token)"
  fi
  ok "MTU of ${IFACE} is ${new}. Set the same on the other server."
}

# ---------- UFW (foreign) ----------
ufw_open() {
  UFW_PORTS=""
  command -v ufw >/dev/null 2>&1 || return 0
  ufw status 2>/dev/null | grep -q '^Status: active' || return 0
  local list=${PORTS:-$AWG_PORT} p
  for p in ${list//,/ }; do
    if ufw allow "${p}/udp" >/dev/null 2>&1; then
      UFW_PORTS="${UFW_PORTS:+${UFW_PORTS},}${p}"
    else
      warn "UFW: adding ${p}/udp failed. Run: ufw allow ${p}/udp"
    fi
  done
  [[ -n "$UFW_PORTS" ]] && ok "UFW is active: allowed UDP ${UFW_PORTS}."
}

# ---------- watchdog (Iran) ----------
other_tunnels() { # true if another tunnel is configured besides $IFACE
  local f n=0
  for f in "${CFG_DIR}"/*.meta; do
    [[ -e "$f" && "$f" != "$META" ]] && n=$((n + 1))
  done
  (( n > 0 ))
}

install_watchdog() {
  {
    echo '#!/usr/bin/env bash'
    cat <<'EOF'
IFACE="${1:?usage: awg-watchdog.sh IFACE [--once]}"; shift
META="/etc/amnezia/amneziawg/${IFACE}.meta"
TARGET=$(sed -n 's/^PEER_ADDR=//p' "$META" 2>/dev/null | head -n1)
[[ -n "$TARGET" ]] || exit 1
LOCK="/run/awg-rotate-${IFACE}.lock"
LAST="/run/awg-rotate-${IFACE}.last"
EOF
    cat <<'EOF'
# Pings the foreign side through the tunnel; restarts the interface (and awg-tcp if active)
# after 3 consecutive failures. Modes: (default) loop forever | --once (cron)
MAX_FAILS=3
INTERVAL=20
COOLDOWN=30
GRACE=180

check() { ping -c1 -W3 -I "$IFACE" "$TARGET" >/dev/null 2>&1; }

in_rotation() {
  if [[ -e "$LOCK" ]] && ! flock -n "$LOCK" true 2>/dev/null; then return 0; fi
  local last=0
  [[ -f "$LAST" ]] && last=$(cat "$LAST" 2>/dev/null || echo 0)
  [[ "$last" =~ ^[0-9]+$ ]] || last=0
  (( $(date +%s) - last < GRACE ))
}

restart_tunnel() {
  (
    flock -w 120 9 || exit 1
    logger -t awg-watchdog "${IFACE}: tunnel to ${TARGET} is down -> restarting"
    set -a; . /etc/default/amneziawg 2>/dev/null || true; set +a
    if systemctl is-enabled --quiet "awg-quick@${IFACE}" 2>/dev/null; then
      systemctl restart "awg-quick@${IFACE}"
      systemctl is-enabled --quiet "awg-tcp@${IFACE}" 2>/dev/null && systemctl restart "awg-tcp@${IFACE}"
    else
      awg-quick down "$IFACE" >/dev/null 2>&1 || true
      ip link del "$IFACE" >/dev/null 2>&1 || true
      awg-quick up "$IFACE" 9>&-
    fi
  ) 9>"$LOCK"
}

if [[ "${1:-}" == "--once" ]]; then
  in_rotation && exit 0
  for _ in $(seq 1 "$MAX_FAILS"); do
    check && exit 0
    sleep 5
  done
  restart_tunnel
  exit 0
fi

fails=0
while true; do
  if in_rotation; then
    fails=0
  elif check; then
    fails=0
  else
    fails=$((fails + 1))
    if (( fails >= MAX_FAILS )); then
      restart_tunnel
      fails=0
      sleep "$COOLDOWN"
    fi
  fi
  sleep "$INTERVAL"
done
EOF
  } > "$WATCHDOG_BIN"
  chmod 755 "$WATCHDOG_BIN"

  if [[ -d /run/systemd/system ]]; then
    cat > "$WATCHDOG_UNIT" <<EOF
[Unit]
Description=AmneziaWG tunnel watchdog (%i)
After=network-online.target awg-quick@%i.service

[Service]
ExecStart=${WATCHDOG_BIN} %i
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    rm -f "$WATCHDOG_CRON"
    systemctl daemon-reload
    systemctl enable --now "awg-watchdog@${IFACE}" >/dev/null 2>&1 && ok "Watchdog enabled for ${IFACE} (3 failed pings -> restart)."
  else
    echo "*/2 * * * * root ${WATCHDOG_BIN} ${IFACE} --once" > "$WATCHDOG_CRON"
    chmod 644 "$WATCHDOG_CRON"
    ok "Watchdog installed via cron (every 2 min)."
  fi
}

remove_watchdog() {
  systemctl disable --now "awg-watchdog@${IFACE}" >/dev/null 2>&1 || true
  rm -f "$WATCHDOG_CRON"
  other_tunnels || rm -f "$WATCHDOG_UNIT" "$WATCHDOG_BIN"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

# ---------- rotation service (both servers) ----------
install_rotation() {
  [[ -n "${PORTS:-}" ]] || return 0
  {
    echo '#!/usr/bin/env bash'
    cat <<'EOF'
IFACE="${1:?usage: awg-rotate.sh IFACE [--once|--print]}"; shift
CFG="/etc/amnezia/amneziawg/${IFACE}.conf"
META="/etc/amnezia/amneziawg/${IFACE}.meta"
LOCK="/run/awg-rotate-${IFACE}.lock"
LAST="/run/awg-rotate-${IFACE}.last"
EOF
    declare -f rot_port
    cat <<'EOF'
# Idempotent: computes today's port and applies it for both UDP and Real TCP modes.
# rot-v5
meta_get() { sed -n "s/^$1=//p" "$META" 2>/dev/null | head -n1; }
load_meta() {
  PORTS=$(meta_get PORTS); PSK=$(meta_get PSK); ROLE=$(meta_get ROLE)
  ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
  TRANSPORT=$(meta_get TRANSPORT)
}
load_meta
cur_port() {
  if [[ "$TRANSPORT" == "tcp" ]]; then
    meta_get PORT
  else
    awk -F' *= *' '/^ListenPort/{print $2; exit}' "$CFG" 2>/dev/null
  fi
}

if [[ "${1:-}" == "--print" ]]; then
  now=$(date -u +%s)
  left=$(( 86400 - ( (now - 9000) % 86400 ) ))
  printf 'Transport      : %s\n' "${TRANSPORT:-udp}"
  printf 'Pool           : %s\n' "$PORTS"
  printf 'Emergency shift: %s\n' "$ROT_OFFSET"
  printf 'Port today     : %s\n' "$(rot_port 0)"
  printf 'Port tomorrow  : %s\n' "$(rot_port 1)"
  printf 'Configured port: %s\n' "$(cur_port)"
  printf 'Next change    : in %dh %02dm (06:00 Iran time)\n' $((left / 3600)) $(( (left % 3600) / 60 ))
  exit 0
fi

stagger_delay() {
  local idx pos; idx=$(meta_get IDX); idx=${idx:-0}
  if (( idx >= 100 )); then pos=$(( (idx - 100) % 8 + 1 )); else pos=$(( idx % 8 )); fi
  echo $(( pos * 120 ))
}

rotate_once() {
  load_meta
  [[ -n "$PORTS" && -n "$PSK" && -f "$CFG" ]] || return 0
  local new cur
  new=$(rot_port 0)
  [[ "$new" =~ ^[0-9]+$ ]] || return 0
  cur=$(cur_port)

  if [[ "$TRANSPORT" == "tcp" ]]; then
    [[ "$new" == "$cur" ]] && systemctl is-active --quiet "awg-tcp@${IFACE}" && ip link show "$IFACE" >/dev/null 2>&1 && return 0
  else
    [[ "$new" == "$cur" ]] && ip link show "$IFACE" >/dev/null 2>&1 && return 0
  fi

  if [[ "${1:-}" == "stagger" && "$new" != "$cur" ]]; then
    local since; since=$(( ( $(date -u +%s) - 9000 ) % 86400 ))
    (( since < $(stagger_delay) )) && return 0
  fi

  exec 9>"$LOCK"
  flock -w 120 9 || { exec 9>&-; return 1; }
  load_meta; new=$(rot_port 0); cur=$(cur_port)

  if [[ "$TRANSPORT" == "tcp" ]]; then
    if [[ "$new" == "$cur" ]] && systemctl is-active --quiet "awg-tcp@${IFACE}" && ip link show "$IFACE" >/dev/null 2>&1; then
      exec 9>&-; return 0
    fi
    logger -t awg-rotate "${IFACE} (tcp): port ${cur} -> ${new}"
    sed -i -E "s/^PORT=.*/PORT=${new}/" "$META"
    date +%s > "$LAST"
    ip link show "$IFACE" >/dev/null 2>&1 || systemctl restart "awg-quick@${IFACE}" >/dev/null 2>&1
    systemctl restart "awg-tcp@${IFACE}"
    exec 9>&-; return 0
  fi

  if [[ "$new" == "$cur" ]] && ip link show "$IFACE" >/dev/null 2>&1; then
    exec 9>&-; return 0
  fi
  if [[ "$new" == "$cur" ]]; then
    logger -t awg-rotate "${IFACE}: down on port ${new} -> bringing it up"
  else
    logger -t awg-rotate "${IFACE}: port ${cur} -> ${new}"
  fi

  sed -i -E "s/^ListenPort = .*/ListenPort = ${new}/" "$CFG"
  if [[ "$ROLE" == "iran" ]]; then
    sed -i -E "s/^(Endpoint = .*):[0-9]+$/\1:${new}/" "$CFG"
  fi
  sed -i -E "s/^PORT=.*/PORT=${new}/" "$META"
  date +%s > "$LAST"

  if [[ "$new" != "$cur" ]] && ip link show "$IFACE" >/dev/null 2>&1; then
    live=0
    if [[ "$ROLE" == "iran" ]]; then
      peer=$(awg show "$IFACE" peers 2>/dev/null | head -n1)
      host=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "$CFG" | head -n1)
      if [[ -n "$peer" && -n "$host" ]] && awg set "$IFACE" listen-port "$new" peer "$peer" endpoint "${host}:${new}" 2>/dev/null; then live=1; fi
    else
      awg set "$IFACE" listen-port "$new" 2>/dev/null && live=1
    fi
    if (( live )) && [[ "$(awg show "$IFACE" listen-port 2>/dev/null)" == "$new" ]]; then
      logger -t awg-rotate "${IFACE}: port ${cur} -> ${new} applied live (no restart)"
      exec 9>&-; return 0
    fi
  fi

  set -a; . /etc/default/amneziawg 2>/dev/null || true; set +a
  if systemctl is-enabled --quiet "awg-quick@${IFACE}" 2>/dev/null; then
    systemctl restart "awg-quick@${IFACE}"
  else
    awg-quick down "$IFACE" >/dev/null 2>&1 || true
    ip link del "$IFACE" >/dev/null 2>&1 || true
    awg-quick up "$IFACE" 9>&-
  fi
  ip link show "$IFACE" >/dev/null 2>&1 \
    && logger -t awg-rotate "${IFACE}: tunnel restarted on port ${new}" \
    || logger -t awg-rotate "${IFACE}: ERROR - did not come up on port ${new}"
  exec 9>&-
}

if [[ "${1:-}" == "--once" ]]; then
  rotate_once
  exit 0
fi

while true; do
  rotate_once stagger
  sleep 5
done
EOF
  } > "$ROTATE_BIN"
  chmod 755 "$ROTATE_BIN"

  if [[ -d /run/systemd/system ]]; then
    cat > "$ROTATE_UNIT" <<EOF
[Unit]
Description=AmneziaWG daily port rotation (%i, 06:00 Iran time)
After=network-online.target awg-quick@%i.service

[Service]
ExecStart=${ROTATE_BIN} %i
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    rm -f "$ROTATE_CRON"
    systemctl daemon-reload
    systemctl enable --now "awg-rotate@${IFACE}" >/dev/null 2>&1 && ok "Port rotation enabled for ${IFACE} (switch at 06:00 Iran time)."
  else
    echo "* * * * * root ${ROTATE_BIN} ${IFACE} --once" > "$ROTATE_CRON"
    chmod 644 "$ROTATE_CRON"
    ok "Port rotation installed via cron (checked every minute)."
  fi
}

remove_rotation() {
  systemctl disable --now "awg-rotate@${IFACE}" >/dev/null 2>&1 || true
  rm -f "$ROTATE_CRON" "$LOCK" "$LAST"
  other_tunnels || rm -f "$ROTATE_UNIT" "$ROTATE_BIN"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

wait_handshake() {
  info "Waiting for handshake (up to 25s)..."
  for _ in $(seq 1 25); do
    if awg show "$IFACE" latest-handshakes 2>/dev/null | awk '{if ($2+0 > 0) found=1} END{exit !found}'; then
      ok "Handshake established."
      return 0
    fi
    sleep 1
  done
  warn "No handshake yet. Check provider firewall for UDP port ${AWG_PORT} (or switch to Real TCP via option 17)."
  return 1
}

# ---------- diagnostics ----------
meta_get() { sed -n "s/^$1=//p" "$META" 2>/dev/null | head -n1; }

svc_state() {
  if [[ -f "/etc/systemd/system/$1@.service" ]]; then
    systemctl is-active "$1@${IFACE}" 2>/dev/null
  elif [[ -f "/etc/cron.d/$1-${IFACE}" ]]; then
    echo "cron"
  else
    echo "not installed"
  fi
}

diagnostics() {
  local role peer_ip mode tr
  role=$(meta_get ROLE)
  if [[ -z "$role" && -f "$CFG" ]]; then
    grep -q "Address = ${IR_ADDR}" "$CFG" && role="iran" || role="foreign"
  fi
  [[ "$role" == "iran" ]] && peer_ip="$FR_ADDR" || peer_ip="$IR_ADDR"

  echo "${BOLD}== Service ==${RESET}"
  echo "Interface      : ${IFACE}  (subnet 10.0.${IDX}.0/30)"
  echo "Label          : $(meta_get LABEL)"
  echo "Role           : ${role:-unknown}"
  [[ "$role" == "iran" ]] && echo "Forwarding     : $(meta_get FWD_MODE || true) $(meta_get FWD_PORTS)"
  [[ "$role" == "iran" ]] && echo "Keep TCP ports : $(meta_get KEEP_TCP_PORTS)"
  if pgrep -f "amneziawg-go ${IFACE}$" >/dev/null 2>&1; then
    mode="Userspace (amneziawg-go)"
  elif ip link show "$IFACE" >/dev/null 2>&1; then
    mode="Kernel module"
  else
    mode="n/a (interface down)"
  fi
  echo "Mode           : ${mode}"
  tr=$(meta_get TRANSPORT); tr=${tr:-udp}
  echo "Transport      : ${tr}  (tcp-svc: $(systemctl is-active "awg-tcp@${IFACE}" 2>/dev/null || echo off))"
  echo "Conntrack      : $(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo ?) / $(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo ?)"
  echo "RPS (rx-0)     : $(rps_status)"
  echo "systemd active : $(systemctl is-active "awg-quick@${IFACE}" 2>/dev/null || echo n/a)"
  echo "systemd enabled: $(systemctl is-enabled "awg-quick@${IFACE}" 2>/dev/null || echo n/a)"
  if [[ "$role" == "iran" ]]; then
    echo "Watchdog       : $(svc_state awg-watchdog)"
  fi
  [[ -f "$CFG" ]] && echo "MTU / S3 / S4  : $(awk -F' = ' '/^MTU/{m=$2} /^S3/{s3=$2} /^S4/{s4=$2} END{print (m?m:"-")" / "(s3?s3:"off")" / "(s4?s4:"off")}' "$CFG")"

  if [[ -n "$(meta_get PORTS)" ]]; then
    echo
    echo "${BOLD}== Port rotation ==${RESET}"
    [[ -x "$ROTATE_BIN" ]] && "$ROTATE_BIN" "$IFACE" --print
    echo "Rotation svc   : $(svc_state awg-rotate)"
    echo "Clock NTP sync : $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
    echo "UTC now        : $(date -u '+%F %T')"
  fi

  echo
  echo "${BOLD}== AmneziaWG ==${RESET}"
  awg show "$IFACE" 2>/dev/null || echo "No device active."

  echo
  echo "${BOLD}== Ping ${peer_ip} ==${RESET}"
  if ip link show "$IFACE" >/dev/null 2>&1; then
    ping -c3 -W3 -I "$IFACE" "$peer_ip" 2>&1 | tail -n 4
  else
    echo "Interface ${IFACE} is not up."
  fi

  if [[ "$role" == "iran" ]]; then
    echo
    echo "${BOLD}== iptables nat ${DNAT_CHAIN} ==${RESET}"
    iptables -t nat -L "$DNAT_CHAIN" -n -v --line-numbers 2>/dev/null || echo "Chain ${DNAT_CHAIN} not found."
  fi
}

# ---------- multi-tunnel / feature helpers ----------
list_ifaces() {
  local f
  for f in "${CFG_DIR}"/*.meta; do
    [[ -e "$f" ]] && basename "$f" .meta
  done
}

subnet_in_use() { grep -qs "^Address = 10\.0\.${1}\." "${CFG_DIR}"/*.conf 2>/dev/null; }

pick_existing_iface() {
  local -a l; local x pick
  mapfile -t l < <(list_ifaces)
  (( ${#l[@]} > 0 )) || die "No tunnel is configured on this server yet."
  pick=${l[0]}
  if (( ${#l[@]} > 1 )); then
    echo "Configured tunnels:"
    for x in "${l[@]}"; do
      echo "  - ${x}  ($(sed -n 's/^ROLE=//p' "${CFG_DIR}/${x}.meta" | head -n1)) $(sed -n 's/^LABEL=//p' "${CFG_DIR}/${x}.meta" | head -n1)"
    done
    read -rp "Which interface? [${l[0]}]: " pick
    pick=${pick:-${l[0]}}
  fi
  [[ " ${l[*]} " == *" ${pick} "* ]] || die "Unknown interface '${pick}'."
  set_iface "$pick"
  x=$(meta_get IDX); set_subnet "${x:-0}"
}

pick_new_iface() { # [preferred-name]
  local def="${1:-}" n=0 in
  if [[ -z "$def" || -e "${CFG_DIR}/${def}.conf" || -e "/sys/class/net/${def}" ]]; then
    while [[ -e "${CFG_DIR}/awg${n}.conf" || -e "/sys/class/net/awg${n}" ]]; do n=$((n + 1)); done
    def="awg${n}"
  fi
  if (( AUTO )); then in=""; else read -rp "Interface name [${def}]: " in; fi
  in=${in:-$def}
  [[ "$in" =~ ^awg[0-9]{1,3}$ ]] || die "Interface name must look like awg0, awg1, ..."
  [[ ! -e "${CFG_DIR}/${in}.conf" && ! -e "/sys/class/net/${in}" ]] || die "'${in}' already exists."
  set_iface "$in"
}

assign_subnet() { # IDX
  is_num "$1" && (( $1 <= 255 )) || die "Invalid tunnel number '$1' (0-255)."
  subnet_in_use "$1" && die "Subnet 10.0.$1.0/30 is already used by another tunnel here. On the foreign server use a different interface number (option 2)."
  set_subnet "$1"
}

meta_set() { # KEY VALUE
  if grep -q "^$1=" "$META" 2>/dev/null; then
    sed -i -E "s|^$1=.*|$1=$2|" "$META"
  else
    echo "$1=$2" >> "$META"
  fi
}

validate_port_list() { # "20000:30000,8443"
  local list=${1// /} item w=0 a b
  [[ -n "$list" ]] || return 1
  for item in ${list//,/ }; do
    if [[ "$item" =~ ^([0-9]+):([0-9]+)$ ]]; then
      a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
      (( a >= 1 && b <= 65535 && a <= b )) || return 1
      w=$((w + 2))
    elif is_num "$item" && (( item >= 1 && item <= 65535 )); then
      w=$((w + 1))
    else
      return 1
    fi
  done
  (( w <= 15 ))
}

ask_forward_mode() {
  echo "Forwarding mode on this Iran server:"
  echo "  1 - forward ALL ports except the KEEP list   (default)"
  echo "  2 - forward ONLY specific ports / ranges     (e.g. 20000:30000,8443)"
  local fm=""; (( AUTO )) || read -rp "Choice [1]: " fm
  if [[ "${fm:-1}" == "2" ]]; then
    read -rp "Ports/ranges to forward (TCP+UDP): " FWD_PORTS
    FWD_PORTS=${FWD_PORTS// /}
    validate_port_list "$FWD_PORTS" || die "Invalid list. Use ports/ranges like 20000:30000,8443 (max 15 entries, a range counts as 2)."
    FWD_MODE="selective"
  else
    FWD_MODE="all"; FWD_PORTS=""
    local f
    for f in "${CFG_DIR}"/*.meta; do
      [[ -e "$f" && "$f" != "$META" ]] && grep -q '^ROLE=iran' "$f" \
        && warn "Another Iran tunnel exists: with 'forward ALL' this tunnel would shadow/be shadowed by it. Use selective forwarding for multi-tunnel."
    done
  fi
}

# Change FWD_MODE / FWD_PORTS / KEEP_TCP_PORTS of an existing Iran tunnel.
edit_forwarding() {
  pick_existing_iface
  [[ "$(meta_get ROLE)" == "iran" ]] || die "${IFACE} is not an Iran-side tunnel (forwarding exists only on the Iran server)."
  [[ -f "$CFG" ]] || die "No config at ${CFG}."

  local kp specs pool fip
  KEEP_TCP_PORTS=$(meta_get KEEP_TCP_PORTS); KEEP_TCP_PORTS=${KEEP_TCP_PORTS:-22,80,443,10052}
  FWD_MODE=$(meta_get FWD_MODE);             FWD_MODE=${FWD_MODE:-all}
  FWD_PORTS=$(meta_get FWD_PORTS)

  echo "${BOLD}Current settings of ${IFACE}:${RESET}"
  echo "  Keep TCP ports : ${KEEP_TCP_PORTS}"
  echo "  Forward mode   : ${FWD_MODE} ${FWD_PORTS}"
  echo
  if (( AUTO )); then kp=""; else read -rp "TCP ports to KEEP on this Iran server [${KEEP_TCP_PORTS}]: " kp; fi
  KEEP_TCP_PORTS=${kp:-$KEEP_TCP_PORTS}
  ensure_ssh_port_kept
  validate_port_list "$KEEP_TCP_PORTS" || die "Invalid KEEP_TCP_PORTS '${KEEP_TCP_PORTS}'. Use ports/ranges like 22,80,443,10000:10100 - max 15 entries (a range counts as 2; the detected SSH port is included)."
  ask_forward_mode

  specs=$(mktemp)
  iran_rule_specs | sed 's/^/PostUp = iptables -t nat /' > "$specs"

  exec 9>"$LOCK"
  flock -w 60 9 || { rm -f "$specs"; die "A port rotation is in progress, try again in a minute."; }

  awk -v C="$DNAT_CHAIN" -v NEWF="$specs" '
    index($0, "-t nat -A " C " ") > 0 {
      if ($0 ~ /-j DNAT/) next
      if ($0 ~ /-p tcp/ && $0 ~ /-j RETURN/) next
      if ($0 ~ /-p udp/ && $0 ~ /-j RETURN/) {
        print
        while ((getline l < NEWF) > 0) print l
        close(NEWF)
        next
      }
    }
    { print }
  ' "$CFG" > "${CFG}.new"

  if ! grep -q -- '-j DNAT' "${CFG}.new" || ! grep -q -- "--dports ${KEEP_TCP_PORTS} -j RETURN" "${CFG}.new"; then
    rm -f "${CFG}.new" "$specs"; exec 9>&-
    die "Could not patch ${CFG} safely (unexpected layout). Nothing was changed."
  fi
  mv "${CFG}.new" "$CFG"; chmod 600 "$CFG"
  meta_set KEEP_TCP_PORTS "$KEEP_TCP_PORTS"
  meta_set FWD_MODE "$FWD_MODE"
  meta_set FWD_PORTS "$FWD_PORTS"
  exec 9>&-
  rm -f "$specs"
  ok "Config and metadata updated."

  if iptables -t nat -L "$DNAT_CHAIN" -n >/dev/null 2>&1; then
    pool=$(meta_get PORTS); pool=${pool:-$(meta_get PORT)}
    fip=$(meta_get FOREIGN_IP)
    if {
         echo "*nat"
         echo "-F ${DNAT_CHAIN}"
         [[ -n "$fip" ]] && echo "-A ${DNAT_CHAIN} -s ${fip}/32 -j RETURN"
         echo "-A ${DNAT_CHAIN} -p udp -m multiport --dports ${pool} -j RETURN"
         iran_rule_specs
         echo "COMMIT"
       } | iptables-restore --noflush; then
      ok "iptables rules applied live (tunnel not restarted)."
    else
      warn "Live apply failed. The config is updated; run: systemctl restart awg-quick@${IFACE}"
    fi
  else
    warn "Chain ${DNAT_CHAIN} is not loaded (tunnel down?). New rules apply when ${IFACE} starts."
  fi

  echo
  iptables -t nat -L "$DNAT_CHAIN" -n -v --line-numbers 2>/dev/null || true
}

# ---------- overview table (all tunnels) ----------
meta_of() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n1; } # FILE KEY

human_bytes() {
  awk -v b="${1:-0}" 'BEGIN{
    split("B KiB MiB GiB TiB", u, " "); i = 1
    while (b >= 1024 && i < 5) { b /= 1024; i++ }
    if (i == 1) printf "%d %s", b, u[i]; else printf "%.1f %s", b, u[i]
  }'
}

fmt_age() {
  local s=$1
  if   (( s < 60 ));    then printf '%ds ago' "$s"
  elif (( s < 3600 ));  then printf '%dm%02ds ago' $((s / 60)) $((s % 60))
  elif (( s < 86400 )); then printf '%dh%02dm ago' $((s / 3600)) $(( (s % 3600) / 60 ))
  else                       printf '%dd%02dh ago' $((s / 86400)) $(( (s % 86400) / 3600 ))
  fi
}

overview() {
  local -a l
  local x m role idx label peer port st hs ts age rx tx traffic pg now
  mapfile -t l < <(list_ifaces)
  (( ${#l[@]} > 0 )) || die "No tunnel is configured on this server yet."
  now=$(date +%s)

  printf '%s%-8s %-14s %-8s %-12s %-8s %-6s %-14s %-22s %s%s\n' "$BOLD" \
    IFACE LABEL ROLE SUBNET PORT STATE HANDSHAKE "RX / TX" PING "$RESET"
  printf '%s\n' "------------------------------------------------------------------------------------------------------"

  for x in "${l[@]}"; do
    m="${CFG_DIR}/${x}.meta"
    role=$(meta_of "$m" ROLE); idx=$(meta_of "$m" IDX); idx=${idx:-0}
    label=$(meta_of "$m" LABEL); label=${label:--}
    peer=$(meta_of "$m" PEER_ADDR)
    if [[ "$(meta_of "$m" TRANSPORT)" == "tcp" ]]; then
      port="T:$(meta_of "$m" PORT)"
    else
      port=$(awg show "$x" listen-port 2>/dev/null)
      [[ -n "$port" ]] || port=$(awk -F' *= *' '/^ListenPort/{print $2; exit}' "${CFG_DIR}/${x}.conf" 2>/dev/null)
    fi
    port=${port:--}

    if ip link show "$x" >/dev/null 2>&1; then
      printf -v st '%-6s' "up"; st="${GREEN}${st}${RESET}"

      ts=$(awg show "$x" latest-handshakes 2>/dev/null | awk '{if ($2+0 > m) m=$2+0} END{print m+0}')
      if (( ts > 0 )); then
        age=$(( now - ts )); (( age < 0 )) && age=0
        printf -v hs '%-14s' "$(fmt_age "$age")"
        if (( age > 240 )); then hs="${YELLOW}${hs}${RESET}"; else hs="${GREEN}${hs}${RESET}"; fi
      else
        printf -v hs '%-14s' "never"; hs="${RED}${hs}${RESET}"
      fi

      rx=0; tx=0
      read -r rx tx < <(awg show "$x" transfer 2>/dev/null | awk '{r+=$2; t+=$3} END{print r+0, t+0}')
      printf -v traffic '%-22s' "$(human_bytes "${rx:-0}") / $(human_bytes "${tx:-0}")"

      pg=""
      [[ -n "$peer" ]] && pg=$(ping -c1 -W2 -I "$x" "$peer" 2>/dev/null | sed -n 's/.*time=\([0-9.]*\) ms.*/\1 ms/p' | head -n1)
      if [[ -n "$pg" ]]; then
        printf -v pg '%-8s' "$pg"; pg="${GREEN}${pg}${RESET}"
      else
        printf -v pg '%-8s' "FAIL"; pg="${RED}${pg}${RESET}"
      fi
    else
      printf -v st '%-6s' "down"; st="${RED}${st}${RESET}"
      printf -v hs '%-14s' "-"
      printf -v traffic '%-22s' "-"
      pg="-"
    fi

    printf '%-8s %-14s %-8s %-12s %-8s %s %s %s %s\n' \
      "$x" "$label" "${role:-?}" "10.0.${idx}.0/30" "$port" "$st" "$hs" "$traffic" "$pg"
  done

  echo
  echo "${#l[@]} tunnel(s).  T:port = Real TCP mode.  PING = 1 packet (2s timeout); handshake >4m is yellow."
}

emergency_switch() {
  [[ -n "$(meta_get PORTS)" ]] || die "Port rotation is not enabled on ${IFACE}."
  [[ -x "$ROTATE_BIN" ]] || die "Rotation script missing (${ROTATE_BIN})."
  PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
  local cur in new before after
  cur=$(meta_get ROT_OFFSET); cur=${cur:-0}
  ROT_OFFSET=$cur; before=$(rot_port 0)
  echo "Current emergency shift (ROT_OFFSET): ${cur}   (port now: ${before})"
  echo "Run this on BOTH servers. Press Enter for +1 on the first server; on the"
  echo "second server type the SAME final number the first one printed."
  read -rp "New ROT_OFFSET [$((cur + 1))]: " in
  new=${in:-$((cur + 1))}
  is_num "$new" || die "ROT_OFFSET must be a number."
  ROT_OFFSET=$new; after=$(rot_port 0)
  meta_set ROT_OFFSET "$new"
  info "Port ${before} -> ${after}; applying now..."
  "$ROTATE_BIN" "$IFACE" --once
  ok "ROT_OFFSET is now ${new} (port ${after}). On the OTHER server enter exactly: ${new}"
}

show_info() {
  local role; role=$(meta_get ROLE)
  if [[ "$role" == "foreign" ]]; then
    decode_token "$(meta_get TOKEN)"
    PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
    ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
    if [[ -n "$PORTS" ]]; then AWG_PORT=$(rot_port 0); else AWG_PORT=$(meta_get PORT); fi
    MTU=${MTU:-$(meta_get MTU)}
    echo "${YELLOW}${BOLD}Token for ${IFACE} (paste on the Iran server, option 1):${RESET}"
    echo "${CYAN}$(encode_token)${RESET}"
  elif [[ "$role" == "iran" ]]; then
    echo "${YELLOW}${BOLD}Iran public key for ${IFACE} (paste on the foreign server, option 3):${RESET}"
    echo "${CYAN}$(awk '/^PrivateKey/{print $3; exit}' "$CFG" | awg pubkey)${RESET}"
  else
    die "Unknown role in ${META}."
  fi
}

# ---------- Iran peer + Quick-Add (foreign) ----------
valid_wg_key() { [[ "${1:-}" =~ ^[A-Za-z0-9+/]{43}=$ ]]; }

apply_iran_peer() {
  local psk
  psk=$(sed -n 's/^PSK=//p' "$META" 2>/dev/null | head -n1)
  [[ -n "$psk" ]] || psk=$(awk '/^PresharedKey/{print $3; exit}' "$CFG")
  [[ -n "$psk" ]] || die "Could not recover PresharedKey."

  exec 9>"$LOCK"
  flock -w 60 9 || die "A port rotation is in progress, try again in a minute."
  awk '/^\[Peer\]/{exit} {print}' "$CFG" > "${CFG}.new"
  cat >> "${CFG}.new" <<EOF

[Peer]
PublicKey = ${IR_PUB}
PresharedKey = ${psk}
AllowedIPs = ${IR_ADDR}/32
PersistentKeepalive = 25
EOF
  mv "${CFG}.new" "$CFG"; chmod 600 "$CFG"
  exec 9>&-

  set -a; . /etc/default/amneziawg 2>/dev/null || true; set +a
  if ip link show "$IFACE" >/dev/null 2>&1; then
    if awg syncconf "$IFACE" <(awg-quick strip "$IFACE"); then
      ok "Iran peer applied live (no interface restart)."
    else
      warn "syncconf failed; falling back to a full restart."
      bring_up
      ok "Iran peer added (interface restarted)."
    fi
  else
    bring_up
    ok "Interface was down; started with the new peer."
  fi
}

find_foreign_src() {
  local x
  for x in $(list_ifaces); do
    if [[ "$(meta_of "${CFG_DIR}/${x}.meta" ROLE)" == "foreign" ]]; then echo "$x"; return 0; fi
  done
  return 1
}

next_free_idx() {
  local n
  for (( n = 0; n <= 255; n++ )); do
    [[ -e "${CFG_DIR}/awg${n}.conf" || -e "${CFG_DIR}/awg${n}.meta" || -e "/sys/class/net/awg${n}" ]] && continue
    subnet_in_use "$n" && continue
    echo "$n"; return 0
  done
  return 1
}

quick_add_iran() {
  local src srcm srcconf n nic
  command -v awg >/dev/null 2>&1 || die "AmneziaWG is not installed here. Run option 2 first."
  src=$(find_foreign_src) || die "No foreign tunnel exists on this server yet. Run option 2 first."
  srcm="${CFG_DIR}/${src}.meta"; srcconf="${CFG_DIR}/${src}.conf"
  info "Quick-Add: inheriting settings from ${src}."
  PAR_MAX_T=$(par_auto_max)

  FOREIGN_IP=$(meta_of "$srcm" TOKEN | base64 -d 2>/dev/null | cut -d'|' -f2)
  [[ "$FOREIGN_IP" =~ ^[A-Za-z0-9.:-]+$ ]] || FOREIGN_IP=$(pub_ip)
  if [[ -z "$FOREIGN_IP" ]]; then
    read -rp "Could not detect the FOREIGN public IP. Enter it: " FOREIGN_IP
    [[ -n "$FOREIGN_IP" ]] || die "Foreign IP is required."
  fi
  MTU=$(meta_of "$srcm" MTU); valid_mtu "$MTU" || MTU=$DEFAULT_MTU
  if grep -Eq '^S3 *= *[1-9]' "$srcconf" 2>/dev/null; then USE_S34=1; else USE_S34=0; fi
  local s4src; s4src=$(awk '/^S4 /{print $3}' "$srcconf")
  if   [[ -z "$s4src" ]]; then S4_MODE=off
  elif (( s4src < 10 )); then S4_MODE=low
  else S4_MODE=normal; fi

  n=$(next_free_idx) || die "No free tunnel number left (0-255)."
  set_iface "awg${n}"
  assign_subnet "$n"
  nic=$(main_iface); [[ -n "$nic" ]] || die "Cannot detect default network interface."

  ask_label

  PRIV=$(awg genkey); FR_PUB=$(echo "$PRIV" | awg pubkey); PSK=$(awg genpsk)
  ROT_OFFSET=0
  gen_ports
  AWG_PORT=$(rot_port 0)
  gen_profile
  SELF_ADDR="$FR_ADDR"; IR_PUB=""

  write_foreign_cfg "$nic"
  ufw_open
  {
    echo "ROLE=foreign"; echo "NIC=${nic}"; echo "PORT=${AWG_PORT}"; echo "MTU=${MTU}"
    echo "IDX=${IDX}"; echo "PEER_ADDR=${IR_ADDR}"; echo "LABEL=${LABEL}"
    echo "PSK=${PSK}"; echo "PORTS=${PORTS}"; echo "ROT_OFFSET=${ROT_OFFSET}"
    echo "UFW_PORTS=${UFW_PORTS:-}"
    echo "TOKEN=$(encode_token)"
  } > "$META"; chmod 600 "$META"
  bring_up
  vnstat_register "$nic" "$IFACE"
  install_rotation

  echo
  ok "${IFACE} ready: 10.0.${IDX}.0/30  label=${LABEL:--}  MTU=${MTU}  S3/S4=$([[ $USE_S34 -eq 1 ]] && echo on || echo off)"
  ok "Port pool: ${PORTS}   (today: ${AWG_PORT})"
  warn "Open ALL these UDP ports in your PROVIDER's firewall/security group too: ${PORTS}"
  echo "${YELLOW}${BOLD}Token -> paste on the new Iran server (option 1):${RESET}"
  echo "${CYAN}$(encode_token)${RESET}"
  echo

  while :; do
    read -rp "Paste the IRAN public key here when ready (or press Enter to add it later via option 3): " IR_PUB
    IR_PUB=${IR_PUB// /}
    if [[ -z "$IR_PUB" ]]; then
      info "Skipped. Add it later with option 3 (choose ${IFACE})."
      return 0
    fi
    if valid_wg_key "$IR_PUB"; then
      apply_iran_peer
      wait_handshake || true
      return 0
    fi
    warn "That does not look like a valid public key (44 chars, base64). Try again, or press Enter to skip."
  done
}

# ---------- vnstat traffic stats (persistent across port rotation) ----------
vnstat_ok() { command -v vnstat >/dev/null 2>&1; }

install_vnstat() {
  if ! vnstat_ok; then
    info "Installing vnstat..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq vnstat >/dev/null 2>&1 || { warn "vnstat could not be installed (traffic stats unavailable)."; return 1; }
  fi
  systemctl enable --now vnstat >/dev/null 2>&1 || warn "Could not enable the vnstat service."
  vnstat_ok && ok "vnstat is ready (service enabled)."
}

vnstat_register() { # IFACE...
  vnstat_ok || return 0
  local i added=0
  for i in "$@"; do
    [[ -n "$i" ]] || continue
    vnstat --add -i "$i" >/dev/null 2>&1 && added=1 || true
  done
  (( added )) && { systemctl restart vnstat >/dev/null 2>&1 || true; }
  return 0
}

traffic_row() { # DISPLAY_NAME COLOR IFACE
  local disp=$1 col=$2 i=$3 out cell
  local -a f
  out=$(vnstat --oneline b -i "$i" 2>/dev/null | head -n1)
  IFS=';' read -ra f <<< "$out"
  printf -v cell '%-26s' "$disp"
  if (( ${#f[@]} >= 11 )) && is_num "${f[3]:-}" && is_num "${f[4]:-}" && is_num "${f[5]:-}" && is_num "${f[10]:-}"; then
    printf '  %s%s%s  %10s / %10s = %10s  %12s\n' "$col" "$cell" "$RESET" \
      "$(human_bytes "${f[3]}")" "$(human_bytes "${f[4]}")" "$(human_bytes "${f[5]}")" "$(human_bytes "${f[10]}")"
  elif (( ${#f[@]} >= 11 )); then
    printf '  %s%s%s  %10s / %10s = %10s  %12s\n' "$col" "$cell" "$RESET" "${f[3]}" "${f[4]}" "${f[5]}" "${f[10]}"
  else
    printf '  %s%s%s  %s%-36s%s  %s%12s%s\n' "$col" "$cell" "$RESET" "$GRAY" "collecting..." "$RESET" "$GRAY" "-" "$RESET"
  fi
}

traffic_stats() {
  local nic x label in w=78
  if ! vnstat_ok; then
    read -rp "vnstat is not installed on this server. Install it now? [Y/n]: " in
    if [[ "${in,,}" == "n" ]]; then info "Cancelled."; return 0; fi
    install_vnstat || return 1
  fi
  nic=$(main_iface)
  vnstat_register "$nic" $(list_ifaces)

  menu_section "Traffic Summary (vnstat)" "$w"
  printf '  %s%-26s  %-36s  %12s%s\n' "$BOLD" "INTERFACE" "TODAY (RX / TX = TOTAL)" "THIS MONTH" "$RESET"
  echo "  ${GRAY}$(hline "$w")${RESET}"
  [[ -n "$nic" ]] && traffic_row "${nic} (SERVER/DC)" "${BOLD}${YELLOW}" "$nic"
  for x in $(list_ifaces); do
    label=$(meta_of "${CFG_DIR}/${x}.meta" LABEL)
    traffic_row "${x}${label:+ (${label})}" "$CYAN" "$x"
  done
  echo
  echo "  ${GRAY}Days/months follow this server's clock (TZ $(date +%Z)) - keep that in mind when comparing with the datacenter graph.${RESET}"
  echo

  while :; do
    read -rp "  View daily breakdown for an interface? (e.g. ${nic:-eth0} / awg0, Enter to exit): " in
    [[ -n "$in" ]] || break
    [[ "$in" =~ ^[A-Za-z0-9_.:-]+$ ]] || { warn "Invalid interface name."; continue; }
    vnstat -d -i "$in" || warn "No data for '${in}' yet."
    echo
  done
}

# ---------- role-aware menu ----------
MENU_W=54
HAS_FOREIGN=0; HAS_IRAN=0; N_TUNNELS=0

detect_roles() {
  local f r
  HAS_FOREIGN=0; HAS_IRAN=0; N_TUNNELS=0
  for f in "${CFG_DIR}"/*.meta; do
    [[ -e "$f" ]] || continue
    N_TUNNELS=$((N_TUNNELS + 1))
    r=$(meta_of "$f" ROLE)
    [[ "$r" == "foreign" ]] && HAS_FOREIGN=1
    [[ "$r" == "iran" ]]    && HAS_IRAN=1
  done
}

hline() {
  local i out=""
  for (( i = 0; i < $1; i++ )); do out+="$HL"; done
  printf '%s' "$out"
}

status_bar() {
  local role rps st sep=" ${GRAY}${VL}${RESET} "
  if   (( HAS_FOREIGN && HAS_IRAN )); then role="${GREEN}${BOLD}FOREIGN${RESET}+${YELLOW}${BOLD}IRAN${RESET}"
  elif (( HAS_FOREIGN ));             then role="${GREEN}${BOLD}FOREIGN${RESET}"
  elif (( HAS_IRAN ));                then role="${YELLOW}${BOLD}IRAN${RESET}"
  else                                     role="${GRAY}NOT CONFIGURED${RESET}"
  fi
  echo
  echo "  ${GRAY}$(hline "$MENU_W")${RESET}"
  printf '  Role: %s%sTunnels: %s%s%s' "$role" "$sep" "$BOLD" "$N_TUNNELS" "$RESET"
  if (( HAS_FOREIGN || HAS_IRAN )); then
    st=$(rps_status); st=${st%% *}
    case "$st" in
      on)  rps="${GREEN}on${RESET}" ;;
      off) rps="${GRAY}off${RESET}" ;;
      *)   rps="${GRAY}n/a${RESET}" ;;
    esac
    printf '%sRPS: %s' "$sep" "$rps"
  fi
  echo
  echo "  ${GRAY}$(hline "$MENU_W")${RESET}"
}

menu_section() {
  local t=$1 w=${2:-$MENU_W}
  echo
  printf '  %s%s%s %s%s%s %s%s%s\n' "$GRAY" "$(hline 2)" "$RESET" "${BOLD}${YELLOW}" "$t" "$RESET" \
    "$GRAY" "$(hline $(( w - ${#t} - 4 )))" "$RESET"
}

menu_item() {
  if [[ "${4:-}" == "danger" ]]; then
    printf '  %s%-4s%s %s%-40s%s' "$CYAN" "[$1]" "$RESET" "$RED" "$2" "$RESET"
  else
    printf '  %s%-4s%s %-40s' "$CYAN" "[$1]" "$RESET" "$2"
  fi
  [[ -n "${3:-}" ]] && printf '%s%s%s' "$GRAY" "$3" "$RESET"
  echo
}

build_menu() {
  menu_section "Setup"
  menu_item 1  "IRAN server"                              "run AFTER the foreign server"
  menu_item 2  "FOREIGN server"                           "run this FIRST"
  menu_item 3  "FOREIGN: add / update Iran peer key"
  menu_item 11 "FOREIGN: quick-add another Iran server"

  menu_section "Monitor"
  menu_item 4  "Diagnostics"
  menu_item 7  "Show token / public key"
  menu_item 8  "Overview table of ALL tunnels"
  menu_item 12 "Traffic stats (daily / monthly)"

  menu_section "Manage"
  menu_item 6  "Emergency port switch"                    "run on BOTH servers"
  menu_item 9  "IRAN: edit forwarded / KEEP ports"
  menu_item 10 "Enable / disable RPS (both servers)"
  menu_item 13 "Change S4 padding"                        "run on BOTH servers"
  menu_item 14 "IRAN: multi-tunnel load balance"
  menu_item 15 "Change tunnel MTU"                        "run on BOTH servers"
  menu_item 16 "Parallel tunnels (auto-add on CPU load)"  "run on BOTH servers"
  menu_item 17 "Switch transport: UDP <-> Real TCP"       "run on BOTH servers"
  menu_item 5  "Uninstall & clean up" "" danger

  echo
  printf '  %s%-4s %s%s\n' "$GRAY" "[0]" "Exit" "$RESET"
}

# ---------- NOTRACK for the tunnel's outer UDP ports ----------
notrack_lines() { # POOL(comma list) -> PostUp/PostDown lines
  local P=$1
  cat <<EOT
PostUp = iptables -t raw -C PREROUTING -p udp -m multiport --dports ${P} -j CT --notrack 2>/dev/null || iptables -t raw -I PREROUTING 1 -p udp -m multiport --dports ${P} -j CT --notrack 2>/dev/null || true
PostUp = iptables -t raw -C OUTPUT -p udp -m multiport --sports ${P} -j CT --notrack 2>/dev/null || iptables -t raw -I OUTPUT 1 -p udp -m multiport --sports ${P} -j CT --notrack 2>/dev/null || true
PostUp = iptables -C INPUT -p udp -m multiport --dports ${P} -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp -m multiport --dports ${P} -j ACCEPT 2>/dev/null || true
PostDown = iptables -t raw -D PREROUTING -p udp -m multiport --dports ${P} -j CT --notrack 2>/dev/null || true
PostDown = iptables -t raw -D OUTPUT -p udp -m multiport --sports ${P} -j CT --notrack 2>/dev/null || true
PostDown = iptables -D INPUT -p udp -m multiport --dports ${P} -j ACCEPT 2>/dev/null || true
EOT
}

ensure_notrack() {
  local x
  for x in $(list_ifaces); do
    (
      set_iface "$x"
      [[ -f "$CFG" ]] || exit 0
      grep -q -- '-t raw' "$CFG" && exit 0
      pool=$(meta_get PORTS); pool=${pool:-$(meta_get PORT)}
      [[ -n "$pool" ]] || exit 0
      lines=$(notrack_lines "$pool")
      exec 9>"$LOCK"
      flock -w 20 9 || exit 1
      umask 077
      printf '%s\n' "$lines" > "${CFG}.nt"
      awk -v F="${CFG}.nt" '/^PostDown/ && !d { while ((getline l < F) > 0) print l; close(F); d=1 } {print}' "$CFG" > "${CFG}.new" \
        && grep -q -- '-t raw' "${CFG}.new" && mv "${CFG}.new" "$CFG"
      rm -f "${CFG}.nt" "${CFG}.new"; chmod 600 "$CFG"
      exec 9>&-
      while IFS= read -r l; do
        [[ "$l" == "PostUp = "* ]] && eval "${l#PostUp = }" >/dev/null 2>&1
      done <<< "$lines"
      exit 0
    )
  done
}

# ---------- AUTO PARALLEL TUNNELS (v4.10) ----------
PAR_CONF="${CFG_DIR}/parallel.conf"
PAR_MAIN="/usr/local/bin/netplas.sh"
AS_BIN="/usr/local/bin/awg-autoscale.sh"
AS_UNIT="/etc/systemd/system/awg-autoscale.service"
NIGHT_BIN="/usr/local/bin/awg-night.sh"
NIGHT_UNIT="/etc/systemd/system/awg-night.service"

par_auto_max() {
  local c m; c=$(nproc --all 2>/dev/null || nproc); m=$((c - 1))
  (( m < 1 )) && m=1; (( m > 7 )) && m=7
  echo "$m"
}

par_hash() { printf '%s' "$1" | sha256sum | cut -c1-64; }

par_num() {
  local h; h=$(par_hash "$1")
  echo $(( $2 + (0x${h:0:12} % ($3 - $2 + 1)) ))
}

par_b64() {
  local h; h=$(par_hash "$1")
  if command -v perl >/dev/null 2>&1; then
    perl -e 'print pack("H*", $ARGV[0])' "$h" | base64 -w0
  else
    printf '%s' "$h" | xxd -r -p | base64 -w0
  fi
}

par_load() {
  [[ -r "$PAR_CONF" ]] || return 1
  . "$PAR_CONF"
  PAR_MMETA="${CFG_DIR}/${PAR_MASTER:-awg0}.meta"
  [[ -f "$PAR_MMETA" ]] || return 1
  P_ROLE=$(meta_of "$PAR_MMETA" ROLE)
  P_IDX=$(meta_of "$PAR_MMETA" IDX); P_IDX=${P_IDX:-0}
  P_PSK=$(meta_of "$PAR_MMETA" PSK)
  P_MTU=$(meta_of "$PAR_MMETA" MTU); valid_mtu "$P_MTU" || P_MTU=$DEFAULT_MTU
  P_MPORTS=$(meta_of "$PAR_MMETA" PORTS); P_MPORTS=${P_MPORTS:-$(meta_of "$PAR_MMETA" PORT)}
  P_S3=$(awk '/^S3 /{print $3}' "${CFG_DIR}/${PAR_MASTER}.conf" 2>/dev/null); P_S3=${P_S3:-0}
  P_S4=$(awk '/^S4 /{print $3}' "${CFG_DIR}/${PAR_MASTER}.conf" 2>/dev/null); P_S4=${P_S4:-0}
  is_num "$P_IDX" && (( P_IDX <= 19 )) || return 1
  [[ -n "$P_PSK" && -n "$P_ROLE" ]]
}

par_cidx() { echo $(( 100 + P_IDX * 8 + $1 - 1 )); }

par_pool() {
  local fam=",${P_MPORTS}," j c p
  local -a arr
  for (( j = 1; j <= $1; j++ )); do
    arr=(); c=0
    while (( ${#arr[@]} < 10 )); do
      p=$(par_num "port:${P_PSK}:${j}:${c}" 20000 60000); c=$((c + 1))
      [[ "$fam" == *",${p},"* ]] && continue
      arr+=("$p"); fam+="${p},"
    done
    (( j == $1 )) && PORTS=$(IFS=,; echo "${arr[*]}")
  done
}

par_profile() {
  local s=$1
  JC=$(par_num "jc:$s" 3 8)
  JMIN=$(par_num "jmin:$s" 40 90)
  JMAX=$(par_num "jmax:$s" $((JMIN + 60)) 1000)
  S1=$(par_num "s1:$s" 20 140); S2=$(par_num "s2:$s" 20 140)
  (( S1 + 56 == S2 )) && S2=$((S2 + 1))
  if (( P_S3 > 0 )); then
    USE_S34=1
    S3=$(par_num "s3:$s" 10 60)
    if   (( P_S4 == 0 )); then S4=0
    elif (( P_S4 < 10 )); then S4=$(par_num "s4:$s" 4 8)
    else                       S4=$(par_num "s4:$s" 10 30); fi
  else
    USE_S34=0; S3=0; S4=0
  fi
  H1=$(par_num "h1:$s" 100000 2147483000); H2=$(par_num "h2:$s" 100000 2147483000)
  H3=$(par_num "h3:$s" 100000 2147483000); H4=$(par_num "h4:$s" 100000 2147483000)
  while [[ "$H2" == "$H1" ]]; do H2=$((H2 + 1)); done
  while [[ "$H3" == "$H1" || "$H3" == "$H2" ]]; do H3=$((H3 + 1)); done
  while [[ "$H4" == "$H1" || "$H4" == "$H2" || "$H4" == "$H3" ]]; do H4=$((H4 + 1)); done
}

par_make_child() {
  local k=$1 cidx seed nic frpriv irpriv
  cidx=$(par_cidx "$k")
  (( cidx <= 255 )) || die "Parallel tunnel number out of range."
  set_iface "awg${cidx}"
  [[ -e "$CFG" && -e "$META" ]] && return 0
  assign_subnet "$cidx"
  nic=$(meta_of "$PAR_MMETA" NIC); [[ -n "$nic" ]] || nic=$(main_iface)
  [[ -n "$nic" ]] || die "Cannot detect default network interface."

  seed="${P_PSK}:${k}"
  PSK=$(par_b64 "psk:${seed}")
  frpriv=$(par_b64 "key:fr:${seed}"); irpriv=$(par_b64 "key:ir:${seed}")
  FR_PUB=$(printf '%s\n' "$frpriv" | awg pubkey)
  IR_PUB=$(printf '%s\n' "$irpriv" | awg pubkey)
  MTU=$P_MTU; ROT_OFFSET=0
  par_pool "$k"
  AWG_PORT=$(rot_port 0)
  par_profile "$seed"
  LABEL="par${k}"

  if [[ "$P_ROLE" == "iran" ]]; then
    FOREIGN_IP=$(meta_of "$PAR_MMETA" FOREIGN_IP)
    [[ -n "$FOREIGN_IP" ]] || FOREIGN_IP=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "${CFG_DIR}/${PAR_MASTER}.conf" | head -n1)
    KEEP_TCP_PORTS=$(meta_of "$PAR_MMETA" KEEP_TCP_PORTS)
    FWD_MODE=$(meta_of "$PAR_MMETA" FWD_MODE); FWD_MODE=${FWD_MODE:-all}
    FWD_PORTS=$(meta_of "$PAR_MMETA" FWD_PORTS)
    PRIV=$irpriv; SELF_ADDR="$IR_ADDR"
    write_iran_cfg "$nic"
    {
      echo "ROLE=iran"; echo "NIC=${nic}"; echo "PORT=${AWG_PORT}"; echo "MTU=${MTU}"
      echo "IDX=${IDX}"; echo "PEER_ADDR=${FR_ADDR}"; echo "LABEL=${LABEL}"
      echo "KEEP_TCP_PORTS=${KEEP_TCP_PORTS}"; echo "FWD_MODE=${FWD_MODE}"; echo "FWD_PORTS=${FWD_PORTS}"
      echo "PSK=${PSK}"; echo "PORTS=${PORTS}"; echo "ROT_OFFSET=${ROT_OFFSET}"
    } > "$META"; chmod 600 "$META"
    bring_up
    vnstat_register "$nic" "$IFACE"
    install_watchdog
    install_rotation
  else
    FOREIGN_IP=$(meta_of "$PAR_MMETA" TOKEN | base64 -d 2>/dev/null | cut -d'|' -f2)
    [[ "$FOREIGN_IP" =~ ^[A-Za-z0-9.:-]+$ ]] || FOREIGN_IP=$(pub_ip)
    PRIV=$frpriv; SELF_ADDR="$FR_ADDR"
    write_foreign_cfg "$nic"
    ufw_open
    {
      echo "ROLE=foreign"; echo "NIC=${nic}"; echo "PORT=${AWG_PORT}"; echo "MTU=${MTU}"
      echo "IDX=${IDX}"; echo "PEER_ADDR=${IR_ADDR}"; echo "LABEL=${LABEL}"
      echo "PSK=${PSK}"; echo "PORTS=${PORTS}"; echo "ROT_OFFSET=${ROT_OFFSET}"
      echo "UFW_PORTS=${UFW_PORTS:-}"
      echo "TOKEN=$(encode_token)"
    } > "$META"; chmod 600 "$META"
    bring_up
    vnstat_register "$nic" "$IFACE"
    install_rotation
  fi
  if [[ "$(meta_of "$PAR_MMETA" TRANSPORT)" == "tcp" ]]; then
    ( tcp_enable_one "$IFACE" "$(meta_of "$PAR_MMETA" TCP_STREAMS)" ) || warn "TCP transport failed for ${IFACE}."
  fi
  ok "Parallel tunnel ${IFACE} (10.0.${IDX}.0/30) is up."
}

lb_apply() {
  local pick=$1 x first=0 LB_IFACES=""
  [[ -d /run/systemd/system ]] || { warn "Load balancing needs systemd."; return 1; }
  if [[ -f "$LB_CONF" ]]; then
    . "$LB_CONF"
  else
    first=1
    command -v conntrack >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1 || true
    upgrade_existing
  fi
  for x in $pick; do
    case " ${LB_IFACES} " in *" ${x} "*) ;; *) LB_IFACES="${LB_IFACES:+${LB_IFACES} }${x}" ;; esac
  done
  echo "LB_IFACES=\"${LB_IFACES}\"" > "$LB_CONF"; chmod 600 "$LB_CONF"
  write_lb_bin
  cat > "$LB_UNIT" <<EOF
[Unit]
Description=AmneziaWG load balancer and health check
After=network-online.target

[Service]
ExecStart=${LB_BIN} --loop
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable awg-lb >/dev/null 2>&1
  if (( first )) || ! systemctl is-active --quiet awg-lb; then
    rm -rf /run/awg-lb
    systemctl restart awg-lb
  else
    "$LB_BIN" --sync
  fi
  sleep 1
  if iptables -t nat -L AWG_LB -n >/dev/null 2>&1; then
    ok "Load balancing active over: ${LB_IFACES}"
  else
    warn "AWG_LB chain was not created. Check: journalctl -u awg-lb"
  fi
}

par_lb_update() {
  local ifs="$PAR_MASTER" k
  for (( k = 1; k <= PAR_MAX; k++ )); do
    [[ -f "${CFG_DIR}/awg$(par_cidx "$k").meta" ]] && ifs+=" awg$(par_cidx "$k")"
  done
  [[ "$ifs" == *" "* ]] || return 0
  lb_apply "$ifs"
}

par_show_ports() {
  local k all="" p
  for (( k = 1; k <= PAR_MAX; k++ )); do
    p=$(meta_of "${CFG_DIR}/awg$(par_cidx "$k").meta" PORTS)
    [[ -n "$p" ]] && all+="${all:+,}${p}"
  done
  [[ -n "$all" ]] && warn "Open ALL these UDP/TCP ports in your PROVIDER's firewall/security group too (parallel tunnels): ${all}"
}

par_ensure() {
  local k n
  par_load || die "Parallel tunnel settings or the main tunnel are missing."
  if [[ "$P_ROLE" == "foreign" ]]; then n=${PAR_MAX}; else n=${PAR_INIT:-0}; fi
  for (( k = 1; k <= n; k++ )); do
    info "Parallel tunnel ${k}/${n}..."
    ( par_make_child "$k" ) || warn "Parallel tunnel ${k} failed."
  done
  if [[ "$P_ROLE" == "foreign" ]]; then par_show_ports; else par_lb_update; fi
}

par_cli_add() {
  local k cidx
  par_load || exit 1
  [[ "$P_ROLE" == "iran" ]] || exit 0
  if par_in_night; then
    logger -t awg-autoscale "night pause window (${PAR_NIGHT_START:-1}:00-${PAR_NIGHT_END:-7}:00 Iran time): not adding tunnels"
    info "Night pause window is active: no tunnel added."
    exit 0
  fi
  for (( k = 1; k <= PAR_MAX; k++ )); do
    cidx=$(par_cidx "$k")
    [[ -f "${CFG_DIR}/awg${cidx}.conf" ]] && continue
    ( par_make_child "$k" ) || { logger -t awg-autoscale "creating awg${cidx} failed"; exit 1; }
    par_lb_update
    logger -t awg-autoscale "parallel tunnel awg${cidx} added and load-balanced"
    exit 0
  done
  logger -t awg-autoscale "maximum of ${PAR_MAX} parallel tunnels already reached"
  exit 0
}

par_install_self() {
  local src="${BASH_SOURCE[0]:-$0}"
  if [[ -f "$src" ]]; then
    [[ "$(readlink -f "$src")" == "$PAR_MAIN" ]] || install -m 755 "$src" "$PAR_MAIN"
  elif [[ ! -f "$PAR_MAIN" ]]; then
    warn "Run this script from a saved file (not piped) so it can be kept for automatic scaling."
    return 1
  fi
  return 0
}

par_refresh_self() {
  local src="${BASH_SOURCE[0]:-$0}"
  [[ -f "$src" && -f "$PAR_MAIN" ]] || return 0
  [[ "$(readlink -f "$src")" == "$PAR_MAIN" ]] && return 0
  cmp -s "$src" "$PAR_MAIN" || install -m 755 "$src" "$PAR_MAIN"
}

par_install_autoscale() {
  [[ -d /run/systemd/system ]] || { warn "No systemd: automatic scaling is unavailable (initial parallel tunnels were still created)."; return 0; }
  par_install_self || return 0
  cat > "$AS_BIN" <<'AS_EOF'
#!/usr/bin/env bash
CONF=/etc/amnezia/amneziawg/parallel.conf
MAIN=/usr/local/bin/netplas.sh
sample() { awk '/^cpu[0-9]+ /{t=$2+$3+$4+$5+$6+$7+$8+$9; k=$4+$7+$8; print $1, t, k}' /proc/stat; }
over=0; last=0
while [[ -r "$CONF" ]]; do
  . "$CONF"
  THR=${PAR_THR:-90}; CD=${PAR_COOLDOWN:-300}
  a=$(sample); sleep 5; b=$(sample)
  max=$(paste -d' ' <(echo "$a") <(echo "$b") | awk '{dt=$5-$2; dk=$6-$3; if (dt>0) {p=100*dk/dt; if (p>m) m=p}} END{printf "%d", m}')
  if (( max >= THR )); then over=$((over + 1)); else over=0; fi
  now=$(date +%s)
  if (( over >= 6 && now - last >= CD )); then
    logger -t awg-autoscale "a CPU core is ${max}% busy -> adding a parallel tunnel"
    flock -n /run/awg-par.lock "$MAIN" --par-add >/dev/null 2>&1
    last=$(date +%s); over=0
  fi
done
AS_EOF
  chmod 755 "$AS_BIN"
  cat > "$AS_UNIT" <<EOF
[Unit]
Description=AmneziaWG automatic parallel tunnels (adds a tunnel when a CPU core saturates)
After=network-online.target

[Service]
ExecStart=${AS_BIN}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now awg-autoscale >/dev/null 2>&1 && ok "Auto-scaling is active (a core >= ${PAR_THR}% for 30s -> +1 tunnel)."
}

par_conf_set() {
  if grep -q "^$1=" "$PAR_CONF" 2>/dev/null; then sed -i -E "s|^$1=.*|$1=$2|" "$PAR_CONF"; else echo "$1=$2" >> "$PAR_CONF"; fi
}

par_in_night() {
  local h st en
  [[ "${PAR_NIGHT:-on}" == "off" ]] && return 1
  st=${PAR_NIGHT_START:-1}; en=${PAR_NIGHT_END:-7}
  h=$(( ( $(date -u +%s) + 12600 ) % 86400 / 3600 ))
  if (( st < en )); then (( h >= st && h < en )); else (( h >= st || h < en )); fi
}

par_install_night() {
  [[ -d /run/systemd/system ]] || return 0
  cat > "$NIGHT_BIN" <<'NT_EOF'
#!/usr/bin/env bash
# awg-night v2
CFG_DIR=/etc/amnezia/amneziawg
CONF=$CFG_DIR/parallel.conf
RUN=/run/awg-night; mkdir -p "$RUN"
while [[ -r "$CONF" ]]; do
  PAR_NIGHT=on; PAR_NIGHT_START=1; PAR_NIGHT_END=7
  . "$CONF"
  h=$(( ( $(date -u +%s) + 12600 ) % 86400 / 3600 )); night=0
  if [[ "$PAR_NIGHT" != "off" ]]; then
    if (( PAR_NIGHT_START < PAR_NIGHT_END )); then
      (( h >= PAR_NIGHT_START && h < PAR_NIGHT_END )) && night=1
    else
      (( h >= PAR_NIGHT_START || h < PAR_NIGHT_END )) && night=1
    fi
  fi
  for f in "$CFG_DIR"/*.meta; do
    [[ -e "$f" ]] || continue
    x=$(basename "$f" .meta)
    idx=$(sed -n 's/^IDX=//p' "$f" | head -n1)
    [[ "$idx" =~ ^[0-9]+$ ]] && (( idx >= 100 )) || continue
    if (( night )); then
      if ip link show "$x" >/dev/null 2>&1 || [[ ! -e "$RUN/$x" ]]; then
        systemctl stop "awg-watchdog@$x" "awg-rotate@$x" "awg-tcp@$x" >/dev/null 2>&1
        systemctl stop "awg-quick@$x" >/dev/null 2>&1
        if ip link show "$x" >/dev/null 2>&1; then
          awg-quick down "$x" >/dev/null 2>&1 || ip link del "$x" >/dev/null 2>&1
        fi
        touch "$RUN/$x"
        logger -t awg-night "${x}: paused for the night window"
      fi
    elif [[ -e "$RUN/$x" ]]; then
      systemctl start "awg-quick@$x" >/dev/null 2>&1
      systemctl start "awg-rotate@$x" >/dev/null 2>&1
      systemctl is-enabled --quiet "awg-tcp@$x" 2>/dev/null && systemctl start "awg-tcp@$x" >/dev/null 2>&1
      systemctl start "awg-watchdog@$x" >/dev/null 2>&1
      rm -f "$RUN/$x"
      logger -t awg-night "${x}: resumed"
    fi
  done
  sleep 30
done
NT_EOF
  chmod 755 "$NIGHT_BIN"
  cat > "$NIGHT_UNIT" <<EOF
[Unit]
Description=AmneziaWG parallel tunnels night pause
After=network-online.target

[Service]
ExecStart=${NIGHT_BIN}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable awg-night >/dev/null 2>&1
  systemctl restart awg-night >/dev/null 2>&1 && ok "Night pause active: parallel tunnels sleep ${PAR_NIGHT_START:-1}:00-${PAR_NIGHT_END:-7}:00 Iran time (both servers)."
}

par_night_wake() {
  local m x
  for m in /run/awg-night/*; do
    [[ -e "$m" ]] || continue
    x=$(basename "$m")
    systemctl start "awg-quick@$x" "awg-rotate@$x" "awg-watchdog@$x" >/dev/null 2>&1 || true
    systemctl is-enabled --quiet "awg-tcp@$x" 2>/dev/null && systemctl start "awg-tcp@$x" >/dev/null 2>&1 || true
    rm -f "$m"
  done
}

par_disable() {
  par_night_wake
  systemctl disable --now awg-night >/dev/null 2>&1 || true
  rm -f "$NIGHT_BIN" "$NIGHT_UNIT"
  systemctl disable --now awg-autoscale >/dev/null 2>&1 || true
  rm -f "$PAR_CONF" "$AS_BIN" "$AS_UNIT"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

par_enable() {
  local master=$1 role=$2 max init=0 thr=90
  if (( AUTO )); then
    max=$(par_auto_max)
    if is_num "${PAR_MAX_T:-}" && (( PAR_MAX_T >= 1 )); then
      if [[ "$role" == "foreign" ]] || (( PAR_MAX_T < max )); then max=$PAR_MAX_T; fi
    fi
  else
    read -rp "Max EXTRA parallel tunnels, 1-7 (use the SAME number on both servers) [auto: $(par_auto_max)]: " max
    max=${max:-$(par_auto_max)}
  fi
  is_num "$max" && (( max >= 1 && max <= 7 )) || die "Invalid number (1-7)."
  if [[ "$role" == "iran" ]]; then
    if (( AUTO )); then init=""; else read -rp "Extra tunnels to create right now, 0-${max} [1]: " init; fi
    init=${init:-1}
    is_num "$init" && (( init >= 0 && init <= max )) || die "Invalid number (0-${max})."
    if (( AUTO )); then thr=""; else read -rp "Add a tunnel automatically when one CPU core is busy above (%) [90]: " thr; fi
    thr=${thr:-90}
    is_num "$thr" && (( thr >= 50 && thr <= 100 )) || die "Invalid percentage (50-100)."
  fi
  {
    echo "PAR_MASTER=${master}"; echo "PAR_ROLE=${role}"; echo "PAR_MAX=${max}"
    echo "PAR_INIT=${init}"; echo "PAR_THR=${thr}"; echo "PAR_COOLDOWN=300"
    echo "PAR_NIGHT=on"; echo "PAR_NIGHT_START=1"; echo "PAR_NIGHT_END=7"
  } > "$PAR_CONF"; chmod 600 "$PAR_CONF"
  ensure_time_sync
  par_ensure
  par_install_night
  if [[ "$role" == "iran" ]]; then
    par_load && par_install_autoscale
  else
    info "Foreign side ready: ${max} idle extra tunnels are waiting for the Iran server."
    (( AUTO )) || warn "Run option 16 on the IRAN server too, with the same max (${max})."
  fi
}

par_install_prompt() {
  local a AUTO=1
  [[ -r "$PAR_CONF" ]] && { info "Parallel tunnels are already configured (option 16)."; return 0; }
  is_num "${IDX:-x}" && (( IDX <= 19 )) || return 0
  echo
  info "Auto parallel tunnels: up to $(par_auto_max) extra tunnels, added automatically when one CPU core passes 90%."
  par_enable "$IFACE" "$1"
}

par_menu() {
  local a idx k t ti ns ne
  local -a kids=()
  if [[ -r "$PAR_CONF" ]]; then
    info "Parallel tunnels are ENABLED:"; sed 's/^/    /' "$PAR_CONF"
  else
    info "Parallel tunnels are not enabled."
  fi
  read -rp "[e]nable / [d]isable / [a]dd the next tunnel now / [r]emove ALL parallel tunnels (keep main) / [n]ight pause hours / [s]tatus: " a
  case "${a,,}" in
    e*) pick_existing_iface
        idx=$(meta_get IDX)
        is_num "${idx:-x}" && (( idx <= 19 )) || die "Choose the MAIN tunnel (awg0, awg1...), not a parallel one."
        par_enable "$IFACE" "$(meta_get ROLE)" ;;
    d*) par_disable; ok "Auto-scaling disabled (existing tunnels are kept; remove them with option 5)." ;;
    a*) par_load || die "Enable it first."
        if [[ "$P_ROLE" == "iran" ]]; then par_cli_add; else par_ensure; fi ;;
    r*) par_load || die "Parallel tunnels are not enabled."
        for (( k = 1; k <= 7; k++ )); do
          [[ -f "${CFG_DIR}/awg$(par_cidx "$k").meta" ]] && kids+=("awg$(par_cidx "$k")")
        done
        par_disable
        lb_remove
        for t in "${kids[@]}"; do
          set_iface "$t"; ti=$(meta_get IDX); set_subnet "${ti:-0}"
          uninstall_tunnel
        done
        ok "Removed ${#kids[@]} parallel tunnel(s); the main tunnel was kept. Run this on BOTH servers." ;;
    n*) par_load || die "Enable parallel tunnels first."
        read -rp "Night pause START hour 0-23 Iran time [${PAR_NIGHT_START:-1}] (type off to disable the pause): " ns
        if [[ "${ns,,}" == "off" ]]; then
          par_conf_set PAR_NIGHT off; ok "Night pause disabled (tunnels resume within 30 s)."
        else
          ns=${ns:-${PAR_NIGHT_START:-1}}
          read -rp "Night pause END hour 0-23 Iran time [${PAR_NIGHT_END:-7}]: " ne
          ne=${ne:-${PAR_NIGHT_END:-7}}
          is_num "$ns" && is_num "$ne" && (( ns <= 23 && ne <= 23 && ns != ne )) || die "Invalid hours."
          par_conf_set PAR_NIGHT on; par_conf_set PAR_NIGHT_START "$ns"; par_conf_set PAR_NIGHT_END "$ne"
          ok "Night pause: ${ns}:00 - ${ne}:00 Iran time. Set the SAME hours on the other server."
        fi
        par_install_night ;;
    s*) [[ -r "$PAR_CONF" ]] && par_load && overview ;;
    *)  info "No change." ;;
  esac
}

rot_refresh_all() {
  local x
  for x in $(list_ifaces); do
    (
      set_iface "$x"
      PORTS=$(meta_get PORTS)
      [[ -n "$PORTS" ]] || exit 0
      install_rotation >/dev/null 2>&1
      systemctl restart "awg-rotate@${x}" >/dev/null 2>&1 || true
    )
  done
}

uninstall_tunnel() {
  local p UFW_LIST
  if [[ -r "$PAR_CONF" && "$IFACE" == "$(sed -n 's/^PAR_MASTER=//p' "$PAR_CONF")" ]]; then
    par_disable; warn "Auto parallel tunnels disabled (the main tunnel is being removed). Remove extra tunnels separately with option 5."
  fi
  UFW_LIST=$(meta_get UFW_PORTS)
  if [[ -z "$UFW_LIST" && "$(meta_get UFW_OPENED)" == "1" ]]; then
    UFW_LIST=$(meta_get PORT)
  fi
  if grep -qw "$IFACE" "$LB_CONF" 2>/dev/null; then
    lb_remove; warn "Load balancing removed; enable it again with option 14 if needed."
  fi
  remove_rotation
  tcp_cleanup_one "$IFACE"
  remove_watchdog
  systemctl disable --now "awg-quick@${IFACE}" >/dev/null 2>&1 || true
  awg-quick down "$IFACE" >/dev/null 2>&1 || true
  vnstat --remove --force -i "$IFACE" >/dev/null 2>&1 || true
  if [[ -n "$UFW_LIST" ]] && command -v ufw >/dev/null 2>&1; then
    for p in ${UFW_LIST//,/ }; do ufw delete allow "${p}/udp" >/dev/null 2>&1; done
  fi
  rm -rf "/etc/systemd/system/awg-quick@${IFACE}.service.d"
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -f "$CFG" "$META"
  if ! ls "${CFG_DIR}"/*.meta >/dev/null 2>&1; then
    remove_rps
    rm -rf "$CFG_DIR" /etc/sysctl.d/99-awg.conf /etc/sysctl.d/99-awg-conntrack.conf \
       /etc/modules-load.d/amneziawg.conf /etc/modules-load.d/nf_conntrack.conf /etc/modprobe.d/awg-nf_conntrack.conf
  fi
  ok "Cleaned up ${IFACE}."
}

# ---------- REAL STATEFUL TCP TRANSPORT (v4.11 - Option 17) ----------
# Native C multi-stream framed UDP-over-TCP bridge (BBR + TCP_NODELAY + TCP_USER_TIMEOUT).
# Compiled locally with gcc: zero external downloads, NOT FakeTCP.
TCP_BIN="/usr/local/bin/awg-tcp"
TCP_VER="/usr/local/bin/.awg-tcp.ver"
TCP_RUN="/usr/local/bin/awg-tcp-run.sh"
TCP_UNIT="/etc/systemd/system/awg-tcp@.service"
TCP_MTU=1320

tcp_build_bin() {
  if [[ -x "$TCP_BIN" && "$(cat "$TCP_VER" 2>/dev/null)" == "v1" ]]; then
    return 0
  fi
  if ! command -v gcc >/dev/null 2>&1; then
    info "Installing gcc to build the native TCP bridge..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq gcc >/dev/null 2>&1 || die "gcc is required to compile awg-tcp."
  fi
  info "Compiling native Real-TCP bridge (${TCP_BIN})..."
  local tmp; tmp=$(mktemp -d)
  cat > "${tmp}/awg-tcp.c" <<'CEOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONNS 16
#define MAX_PKT   4096
#define RBUF_CAP  (MAX_PKT * 2 + 64)
#define WBUF_CAP  131072
#define WBUF_HIGH 65536

enum { ST_FREE = 0, ST_CONNECTING, ST_AUTH, ST_READY };

typedef struct {
    int fd, state;
    uint32_t ev_mask;
    uint64_t sid;
    time_t start_ts, last_rx, last_tx, last_try;
    uint8_t rbuf[RBUF_CAP];
    size_t rlen;
    uint8_t wbuf[WBUF_CAP];
    size_t whead, wtail;
} conn_t;

static conn_t conns[MAX_CONNS];
static int is_server = 0, n_streams = 1, udp_fd = -1, listen_fd = -1, has_peer = 0;
static struct sockaddr_in udp_peer, remote_tcp;
static uint8_t auth_key[16];
static uint64_t my_sid = 0, active_sid = 0;
static int rr_cursor = 0;
static int listen_tag = 1, udp_tag = 2;

static void set_nb(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

static void tune_tcp(int fd) {
    int one = 1, idle = 15, intvl = 5, cnt = 3, buf = 1048576;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#ifdef TCP_USER_TIMEOUT
    unsigned int ut = 15000;
    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ut, sizeof(ut));
#endif
#ifdef TCP_NOTSENT_LOWAT
    unsigned int lowat = 16384;
    setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
}

static int parse_addr(const char *s, struct sockaddr_in *out) {
    const char *c = strrchr(s, ':');
    if (!c) return -1;
    size_t hlen = (size_t)(c - s);
    if (hlen == 0 || hlen >= 255) return -1;
    char host[256];
    memcpy(host, s, hlen);
    host[hlen] = '\0';
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, c + 1, &hints, &res) != 0 || !res) return -1;
    memcpy(out, res->ai_addr, sizeof(*out));
    freeaddrinfo(res);
    return 0;
}

static int parse_hex16(const char *h, uint8_t out[16]) {
    if (strlen(h) < 32) return -1;
    for (int i = 0; i < 16; i++) {
        unsigned int b = 0;
        if (sscanf(h + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    return 0;
}

static uint64_t rand_u64(void) {
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        if (read(fd, &v, sizeof(v)) != (ssize_t)sizeof(v)) v = 0;
        close(fd);
    }
    if (!v) v = ((uint64_t)time(NULL) << 32) ^ (uint64_t)getpid() ^ 0x9e3779b97f4a7c15ULL;
    return v ? v : 1;
}

static void ep_sync(int epfd, conn_t *c) {
    if (c->fd < 0) return;
    uint32_t want = EPOLLIN | EPOLLRDHUP;
    if (c->state == ST_CONNECTING || c->wtail > c->whead) want |= EPOLLOUT;
    if (want != c->ev_mask) {
        struct epoll_event ev;
        ev.events = want;
        ev.data.ptr = c;
        epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
        c->ev_mask = want;
    }
}

static void close_conn(int epfd, conn_t *c, time_t now) {
    if (c->fd >= 0) {
        epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
        close(c->fd);
    }
    c->fd = -1;
    c->state = ST_FREE;
    c->ev_mask = 0;
    c->sid = 0;
    c->rlen = c->whead = c->wtail = 0;
    c->last_try = now;
}

static int flush_conn(int epfd, conn_t *c, time_t now) {
    while (c->wtail > c->whead) {
        ssize_t n = send(c->fd, c->wbuf + c->whead, c->wtail - c->whead, MSG_NOSIGNAL);
        if (n > 0) {
            c->whead += (size_t)n;
            c->last_tx = now;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            close_conn(epfd, c, now);
            return -1;
        }
    }
    if (c->whead == c->wtail) c->whead = c->wtail = 0;
    ep_sync(epfd, c);
    return 0;
}

static int queue_raw(int epfd, conn_t *c, const uint8_t *buf, size_t len, time_t now) {
    if (c->wtail - c->whead + len > WBUF_CAP) return -1;
    if (c->wtail + len > WBUF_CAP) {
        size_t rem = c->wtail - c->whead;
        if (rem) memmove(c->wbuf, c->wbuf + c->whead, rem);
        c->whead = 0;
        c->wtail = rem;
    }
    memcpy(c->wbuf + c->wtail, buf, len);
    c->wtail += len;
    return flush_conn(epfd, c, now);
}

static int queue_frame(int epfd, conn_t *c, const uint8_t *pkt, uint16_t len, time_t now) {
    if (len > 0 && (c->wtail - c->whead) >= WBUF_HIGH) return -1;
    size_t need = 2 + (size_t)len;
    if (c->wtail - c->whead + need > WBUF_CAP) return -1;
    if (c->wtail + need > WBUF_CAP) {
        size_t rem = c->wtail - c->whead;
        if (rem) memmove(c->wbuf, c->wbuf + c->whead, rem);
        c->whead = 0;
        c->wtail = rem;
    }
    c->wbuf[c->wtail++] = (uint8_t)(len >> 8);
    c->wbuf[c->wtail++] = (uint8_t)(len & 0xff);
    if (len > 0) {
        memcpy(c->wbuf + c->wtail, pkt, len);
        c->wtail += len;
    }
    return flush_conn(epfd, c, now);
}

static void send_handshake(int epfd, conn_t *c, time_t now) {
    uint8_t hs[24];
    memcpy(hs, auth_key, 16);
    memcpy(hs + 16, &my_sid, 8);
    c->state = ST_READY;
    c->last_rx = c->last_tx = now;
    queue_raw(epfd, c, hs, 24, now);
}

static void start_client_conn(int epfd, conn_t *c, time_t now) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) { c->last_try = now; return; }
    tune_tcp(fd);
    int rc = connect(fd, (struct sockaddr *)&remote_tcp, sizeof(remote_tcp));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        c->last_try = now;
        return;
    }
    c->fd = fd;
    c->rlen = c->whead = c->wtail = 0;
    c->start_ts = c->last_rx = c->last_tx = c->last_try = now;
    struct epoll_event ev;
    ev.data.ptr = c;
    if (rc == 0) {
        c->ev_mask = EPOLLIN | EPOLLRDHUP;
        ev.events = c->ev_mask;
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
        send_handshake(epfd, c, now);
    } else {
        c->state = ST_CONNECTING;
        c->ev_mask = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        ev.events = c->ev_mask;
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    }
}

static void accept_clients(int epfd, time_t now) {
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        set_nb(fd);
        tune_tcp(fd);
        conn_t *slot = NULL;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].state == ST_FREE) { slot = &conns[i]; break; }
        }
        if (!slot) {
            int pick = 0;
            for (int i = 0; i < MAX_CONNS; i++) {
                if (conns[i].state == ST_AUTH) { pick = i; break; }
                if (conns[i].last_rx < conns[pick].last_rx) pick = i;
            }
            close_conn(epfd, &conns[pick], now);
            slot = &conns[pick];
        }
        slot->fd = fd;
        slot->state = ST_AUTH;
        slot->ev_mask = EPOLLIN | EPOLLRDHUP;
        slot->start_ts = slot->last_rx = slot->last_tx = now;
        slot->rlen = slot->whead = slot->wtail = 0;
        struct epoll_event ev;
        ev.events = slot->ev_mask;
        ev.data.ptr = slot;
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    }
}

static void read_conn(int epfd, conn_t *c, time_t now) {
    for (;;) {
        if (c->rlen >= RBUF_CAP) { close_conn(epfd, c, now); return; }
        ssize_t n = recv(c->fd, c->rbuf + c->rlen, RBUF_CAP - c->rlen, 0);
        if (n == 0) { close_conn(epfd, c, now); return; }
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_conn(epfd, c, now);
            return;
        }
        c->rlen += (size_t)n;
        c->last_rx = now;
        for (;;) {
            if (c->state == ST_AUTH) {
                if (c->rlen < 24) break;
                if (memcmp(c->rbuf, auth_key, 16) != 0) {
                    close_conn(epfd, c, now);
                    return;
                }
                uint64_t sid = 0;
                memcpy(&sid, c->rbuf + 16, 8);
                if (active_sid != 0 && sid != active_sid) {
                    for (int i = 0; i < MAX_CONNS; i++) {
                        if (&conns[i] != c && conns[i].fd >= 0 && conns[i].state == ST_READY)
                            close_conn(epfd, &conns[i], now);
                    }
                }
                active_sid = sid;
                c->sid = sid;
                c->state = ST_READY;
                c->rlen -= 24;
                if (c->rlen) memmove(c->rbuf, c->rbuf + 24, c->rlen);
            } else if (c->state == ST_READY) {
                if (c->rlen < 2) break;
                uint16_t flen = (uint16_t)(((uint16_t)c->rbuf[0] << 8) | c->rbuf[1]);
                if (flen > MAX_PKT) { close_conn(epfd, c, now); return; }
                if (c->rlen < (size_t)(2 + flen)) break;
                if (flen > 0 && has_peer) {
                    (void)sendto(udp_fd, c->rbuf + 2, flen, 0,
                                 (struct sockaddr *)&udp_peer, sizeof(udp_peer));
                }
                c->rlen -= (size_t)(2 + flen);
                if (c->rlen) memmove(c->rbuf, c->rbuf + 2 + flen, c->rlen);
            } else {
                break;
            }
        }
    }
}

static void handle_udp(int epfd, time_t now) {
    uint8_t pkt[MAX_PKT];
    for (;;) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(udp_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&from, &flen);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) continue;
        if (!is_server) {
            udp_peer = from;
            has_peer = 1;
        }
        int limit = is_server ? MAX_CONNS : n_streams;
        for (int k = 0; k < limit; k++) {
            int idx = (rr_cursor + k) % limit;
            conn_t *c = &conns[idx];
            if (c->fd >= 0 && c->state == ST_READY && (c->wtail - c->whead) < WBUF_HIGH) {
                if (queue_frame(epfd, c, pkt, (uint16_t)n, now) == 0) {
                    rr_cursor = (idx + 1) % limit;
                    break;
                }
            }
        }
    }
}

int main(int argc, char **argv) {
    const char *l_str = NULL, *r_str = NULL, *k_str = NULL;
    int peer_port = 0, opt;
    while ((opt = getopt(argc, argv, "scl:r:k:n:p:")) != -1) {
        switch (opt) {
            case 's': is_server = 1; break;
            case 'c': is_server = 0; break;
            case 'l': l_str = optarg; break;
            case 'r': r_str = optarg; break;
            case 'k': k_str = optarg; break;
            case 'n': n_streams = atoi(optarg); break;
            case 'p': peer_port = atoi(optarg); break;
            default: return 1;
        }
    }
    if (!l_str || !r_str || !k_str || parse_hex16(k_str, auth_key) != 0) {
        fprintf(stderr, "usage: awg-tcp -s|-c -l HOST:PORT -r HOST:PORT -k HEX32 [-n 1..8] [-p PORT]\n");
        return 1;
    }
    if (n_streams < 1) n_streams = 1;
    if (n_streams > 8) n_streams = 8;

    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < MAX_CONNS; i++) conns[i].fd = -1;

    struct sockaddr_in laddr, raddr;
    if (parse_addr(l_str, &laddr) != 0 || parse_addr(r_str, &raddr) != 0) {
        fprintf(stderr, "invalid address\n");
        return 1;
    }

    int epfd = epoll_create1(0);
    if (epfd < 0) { perror("epoll_create1"); return 1; }

    udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (udp_fd < 0) { perror("udp socket"); return 1; }
    int ubuf = 4194304;
    setsockopt(udp_fd, SOL_SOCKET, SO_RCVBUF, &ubuf, sizeof(ubuf));
    setsockopt(udp_fd, SOL_SOCKET, SO_SNDBUF, &ubuf, sizeof(ubuf));

    struct epoll_event ev;
    if (is_server) {
        struct sockaddr_in any_lo;
        memset(&any_lo, 0, sizeof(any_lo));
        any_lo.sin_family = AF_INET;
        any_lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(udp_fd, (struct sockaddr *)&any_lo, sizeof(any_lo)) < 0) { perror("bind udp"); return 1; }
        udp_peer = raddr;
        has_peer = 1;

        listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (listen_fd < 0) { perror("tcp socket"); return 1; }
        int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(listen_fd, (struct sockaddr *)&laddr, sizeof(laddr)) < 0) { perror("bind tcp"); return 1; }
        if (listen(listen_fd, 32) < 0) { perror("listen"); return 1; }
        ev.events = EPOLLIN;
        ev.data.ptr = &listen_tag;
        epoll_ctl(epfd, EPOLL_CTL_ADD, listen_fd, &ev);
    } else {
        if (bind(udp_fd, (struct sockaddr *)&laddr, sizeof(laddr)) < 0) { perror("bind udp"); return 1; }
        remote_tcp = raddr;
        if (peer_port > 0) {
            memset(&udp_peer, 0, sizeof(udp_peer));
            udp_peer.sin_family = AF_INET;
            udp_peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            udp_peer.sin_port = htons((uint16_t)peer_port);
            has_peer = 1;
        }
        my_sid = rand_u64();
        time_t now = time(NULL);
        for (int i = 0; i < n_streams; i++) start_client_conn(epfd, &conns[i], now);
    }

    ev.events = EPOLLIN;
    ev.data.ptr = &udp_tag;
    epoll_ctl(epfd, EPOLL_CTL_ADD, udp_fd, &ev);

    struct epoll_event events[32];
    time_t last_tick = 0;
    for (;;) {
        int nfds = epoll_wait(epfd, events, 32, 1000);
        time_t now = time(NULL);
        for (int i = 0; i < nfds; i++) {
            void *p = events[i].data.ptr;
            uint32_t e = events[i].events;
            if (p == &listen_tag) {
                accept_clients(epfd, now);
            } else if (p == &udp_tag) {
                handle_udp(epfd, now);
            } else {
                conn_t *c = (conn_t *)p;
                if (c->fd < 0) continue;
                if (c->state == ST_CONNECTING) {
                    int err = 0;
                    socklen_t elen = sizeof(err);
                    if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
                        close_conn(epfd, c, now);
                    } else {
                        send_handshake(epfd, c, now);
                    }
                    continue;
                }
                if (e & EPOLLIN) read_conn(epfd, c, now);
                if (c->fd >= 0 && (e & EPOLLOUT)) flush_conn(epfd, c, now);
                if (c->fd >= 0 && (e & (EPOLLERR | EPOLLHUP | EPOLLRDHUP))) close_conn(epfd, c, now);
            }
        }
        if (now != last_tick) {
            last_tick = now;
            int limit = is_server ? MAX_CONNS : n_streams;
            for (int i = 0; i < limit; i++) {
                conn_t *c = &conns[i];
                if (!is_server && c->state == ST_FREE) {
                    if (now - c->last_try >= 2) start_client_conn(epfd, c, now);
                } else if (c->state == ST_CONNECTING && now - c->start_ts >= 8) {
                    close_conn(epfd, c, now);
                } else if (c->state == ST_AUTH && now - c->start_ts >= 5) {
                    close_conn(epfd, c, now);
                } else if (c->state == ST_READY) {
                    if (now - c->last_rx >= 28) {
                        close_conn(epfd, c, now);
                    } else if (now - c->last_tx >= 8 && c->wtail == c->whead) {
                        queue_frame(epfd, c, NULL, 0, now);
                    }
                }
            }
        }
    }
    return 0;
}
CEOF
  gcc -O3 -Wall "${tmp}/awg-tcp.c" -o "${tmp}/awg-tcp" || { rm -rf "$tmp"; die "Failed to compile awg-tcp."; }
  install -m 755 "${tmp}/awg-tcp" "$TCP_BIN"
  echo "v1" > "$TCP_VER"
  rm -rf "$tmp"
  ok "Compiled ${TCP_BIN} successfully."
}

tcp_write_unit() {
  cat > "$TCP_RUN" <<'TRUN_EOF'
#!/usr/bin/env bash
set -uo pipefail
IFACE="${1:?usage: awg-tcp-run.sh IFACE}"
META="/etc/amnezia/amneziawg/${IFACE}.meta"
[[ -r "$META" ]] || exit 1
meta_get() { sed -n "s/^$1=//p" "$META" 2>/dev/null | head -n1; }
ROLE=$(meta_get ROLE)
IDX=$(meta_get IDX); IDX=${IDX:-0}
PORT=$(meta_get PORT)
PSK=$(meta_get PSK)
MODE=$(meta_get TRANSPORT)
FOREIGN_IP=$(meta_get FOREIGN_IP)
STREAMS=$(meta_get TCP_STREAMS); STREAMS=${STREAMS:-1}
[[ "$MODE" == "tcp" ]] || exit 0
[[ -n "$PORT" && -n "$PSK" ]] || exit 1

LOCAL_PORT=$((15000 + IDX))
IRAN_PORT=$((16000 + IDX))
KEY=$(printf 'netplas-tcp:%s' "$PSK" | sha256sum | cut -c1-32)

if [[ "$ROLE" == "foreign" ]]; then
  iptables -C INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null \
    || iptables -I INPUT 1 -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null || true
  exec /usr/local/bin/awg-tcp -s -l "0.0.0.0:${PORT}" -r "127.0.0.1:${LOCAL_PORT}" -k "$KEY"
elif [[ "$ROLE" == "iran" ]]; then
  [[ -n "$FOREIGN_IP" ]] || exit 1
  exec /usr/local/bin/awg-tcp -c -l "127.0.0.1:${LOCAL_PORT}" -r "${FOREIGN_IP}:${PORT}" -k "$KEY" -n "$STREAMS" -p "$IRAN_PORT"
fi
TRUN_EOF
  chmod 755 "$TCP_RUN"

  cat > "$TCP_UNIT" <<EOF
[Unit]
Description=AmneziaWG Real TCP transport (%i)
After=network-online.target awg-quick@%i.service
Wants=network-online.target

[Service]
ExecStart=${TCP_RUN} %i
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

ufw_tcp_manage() { # add|del PORTS_CSV
  local act=$1 list=$2 p
  command -v ufw >/dev/null 2>&1 || return 0
  ufw status 2>/dev/null | grep -q '^Status: active' || return 0
  for p in ${list//,/ }; do
    if [[ "$act" == "add" ]]; then
      ufw allow "${p}/tcp" >/dev/null 2>&1 || true
    else
      ufw delete allow "${p}/tcp" >/dev/null 2>&1 || true
    fi
  done
}

tcp_enable_one() { # IFACE [STREAMS]
  local iface=$1 streams=${2:-1} role idx port ports fip local_p iran_p cur_mtu new_mtu extra=""
  set_iface "$iface"
  [[ -f "$CFG" && -f "$META" ]] || { warn "Skipping ${iface}: missing conf/meta."; return 1; }
  idx=$(meta_get IDX); set_subnet "${idx:-0}"
  role=$(meta_get ROLE)
  port=$(meta_get PORT)
  ports=$(meta_get PORTS); ports=${ports:-$port}
  local_p=$((15000 + IDX))
  iran_p=$((16000 + IDX))

  tcp_build_bin
  tcp_write_unit

  exec 9>"$LOCK"
  flock -w 60 9 || { warn "${iface}: rotation lock busy."; return 1; }

  cur_mtu=$(meta_get MTU)
  [[ -z "$(meta_get ORIG_MTU)" && -n "$cur_mtu" ]] && meta_set ORIG_MTU "$cur_mtu"
  new_mtu=$TCP_MTU
  is_num "${cur_mtu:-}" && (( cur_mtu < TCP_MTU )) && new_mtu=$cur_mtu

  if [[ "$role" == "iran" ]]; then
    fip=$(meta_get FOREIGN_IP)
    if [[ -z "$fip" ]]; then
      fip=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "$CFG" | head -n1)
      [[ "$fip" == "127.0.0.1" || -z "$fip" ]] && { exec 9>&-; die "Could not detect FOREIGN_IP for ${iface}."; }
      meta_set FOREIGN_IP "$fip"
    fi
    sed -i -E "s/^ListenPort *=.*/ListenPort = ${iran_p}/" "$CFG"
    sed -i -E "s/^Endpoint *=.*/Endpoint = 127.0.0.1:${local_p}/" "$CFG"
    sed -i -E "s/^MTU *=.*/MTU = ${new_mtu}/" "$CFG"
    if ! grep -q -- "-s ${fip}/32 -j RETURN" "$CFG"; then
      awk -v C="$DNAT_CHAIN" -v IP="$fip" '
        { print }
        index($0, "iptables -t nat -F " C) > 0 && !done {
          print "PostUp = iptables -t nat -A " C " -s " IP "/32 -j RETURN"
          done=1
        }
      ' "$CFG" > "${CFG}.new" && mv "${CFG}.new" "$CFG" && chmod 600 "$CFG"
    fi
    meta_set TCP_STREAMS "$streams"
    extra=", streams=${streams}"
  elif [[ "$role" == "foreign" ]]; then
    sed -i -E "s/^ListenPort *=.*/ListenPort = ${local_p}/" "$CFG"
    sed -i -E "s/^MTU *=.*/MTU = ${new_mtu}/" "$CFG"
    ufw_tcp_manage add "$ports"
    meta_set UFW_TCP_PORTS "$ports"
  else
    exec 9>&-; warn "Unknown role on ${iface}."; return 1
  fi

  meta_set MTU "$new_mtu"
  meta_set TRANSPORT tcp
  exec 9>&-

  PORTS=$(meta_get PORTS)
  [[ -n "$PORTS" ]] && install_rotation >/dev/null 2>&1
  [[ "$role" == "iran" ]] && install_watchdog >/dev/null 2>&1
  if [[ "$role" == "iran" && -f "$LB_CONF" ]]; then
    write_lb_bin
    "$LB_BIN" --sync >/dev/null 2>&1 || systemctl restart awg-lb >/dev/null 2>&1 || true
  fi

  bring_up
  systemctl enable --now "awg-tcp@${IFACE}" >/dev/null 2>&1 || true
  systemctl restart "awg-tcp@${IFACE}"
  ok "${IFACE} (${role}) is now on ${BOLD}REAL TCP${RESET} (port ${port}, MTU=${new_mtu}${extra})."
  if [[ "$role" == "foreign" ]]; then
    warn "Ensure your PROVIDER firewall/security group allows TCP on ports: ${ports}"
  fi
}

tcp_revert_one() { # IFACE
  local iface=$1 role idx port fip orig_mtu tcp_ufw
  set_iface "$iface"
  [[ -f "$CFG" && -f "$META" ]] || return 0
  idx=$(meta_get IDX); set_subnet "${idx:-0}"
  role=$(meta_get ROLE)
  port=$(meta_get PORT)
  fip=$(meta_get FOREIGN_IP)
  orig_mtu=$(meta_get ORIG_MTU); orig_mtu=${orig_mtu:-$DEFAULT_MTU}
  tcp_ufw=$(meta_get UFW_TCP_PORTS)

  systemctl disable --now "awg-tcp@${IFACE}" >/dev/null 2>&1 || true

  exec 9>"$LOCK"
  flock -w 60 9 || return 1
  sed -i -E "s/^ListenPort *=.*/ListenPort = ${port}/" "$CFG"
  sed -i -E "s/^MTU *=.*/MTU = ${orig_mtu}/" "$CFG"
  if [[ "$role" == "iran" && -n "$fip" ]]; then
    sed -i -E "s/^Endpoint *=.*/Endpoint = ${fip}:${port}/" "$CFG"
  fi
  sed -i '/^TRANSPORT=/d' "$META"
  meta_set MTU "$orig_mtu"
  exec 9>&-

  [[ -n "$tcp_ufw" ]] && ufw_tcp_manage del "$tcp_ufw"
  bring_up
  PORTS=$(meta_get PORTS)
  [[ -n "$PORTS" ]] && systemctl restart "awg-rotate@${IFACE}" >/dev/null 2>&1 || true
  ok "${IFACE} reverted to normal UDP (port ${port}, MTU=${orig_mtu})."
}

tcp_cleanup_one() { # IFACE (called by uninstall_tunnel)
  local iface=$1 tcp_ufw
  tcp_ufw=$(meta_of "${CFG_DIR}/${iface}.meta" UFW_TCP_PORTS)
  systemctl disable --now "awg-tcp@${iface}" >/dev/null 2>&1 || true
  [[ -n "$tcp_ufw" ]] && ufw_tcp_manage del "$tcp_ufw"
  if ! other_tunnels; then
    rm -f "$TCP_BIN" "$TCP_VER" "$TCP_RUN" "$TCP_UNIT"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

tcp_status() {
  local x m tr st peer pg
  printf '\n%s%-8s %-8s %-10s %-8s %-10s %s%s\n' "$BOLD" IFACE ROLE TRANSPORT PORT TCP-SVC PING "$RESET"
  echo "---------------------------------------------------------------"
  for x in $(list_ifaces); do
    m="${CFG_DIR}/${x}.meta"
    tr=$(meta_of "$m" TRANSPORT); tr=${tr:-udp}
    st=$(systemctl is-active "awg-tcp@${x}" 2>/dev/null || echo "-")
    peer=$(meta_of "$m" PEER_ADDR)
    pg=$(ping -c1 -W2 -I "$x" "$peer" 2>/dev/null | sed -n 's/.*time=\([0-9.]*\) ms.*/\1 ms/p' | head -n1)
    printf '%-8s %-8s %-10s %-8s %-10s %s\n' \
      "$x" "$(meta_of "$m" ROLE)" "$tr" "$(meta_of "$m" PORT)" "$st" "${pg:-FAIL}"
  done
  echo
}

tcp_menu() {
  [[ -d /run/systemd/system ]] || die "Real TCP transport requires systemd."
  local -a all; local ch x streams=1
  mapfile -t all < <(list_ifaces)
  (( ${#all[@]} > 0 )) || die "No tunnel is configured on this server yet."

  tcp_status
  echo "  [1] Switch ALL tunnels to Real TCP (recommended when UDP is blocked)"
  echo "  [2] Switch ONE tunnel to Real TCP"
  echo "  [3] Revert ALL tunnels back to normal UDP"
  echo "  [4] Revert ONE tunnel back to normal UDP"
  echo "  [0] Cancel"
  echo
  read -rp "Choice [0-4]: " ch
  case "$ch" in
    1)
      if (( HAS_IRAN )); then
        read -rp "TCP streams per tunnel (1=best stability, 2-4=bypass per-TCP throttle) [1]: " streams
        streams=${streams:-1}
        is_num "$streams" && (( streams >= 1 && streams <= 8 )) || die "Invalid stream count (1-8)."
      fi
      for x in "${all[@]}"; do ( tcp_enable_one "$x" "$streams" ); done
      sleep 2; tcp_status ;;
    2)
      pick_existing_iface
      if [[ "$(meta_get ROLE)" == "iran" ]]; then
        read -rp "TCP streams per tunnel (1=best stability, 2-4=bypass per-TCP throttle) [1]: " streams
        streams=${streams:-1}
        is_num "$streams" && (( streams >= 1 && streams <= 8 )) || die "Invalid stream count (1-8)."
      fi
      ( tcp_enable_one "$IFACE" "$streams" )
      sleep 2; tcp_status ;;
    3)
      for x in "${all[@]}"; do ( tcp_revert_one "$x" ); done
      sleep 1; tcp_status ;;
    4)
      pick_existing_iface
      ( tcp_revert_one "$IFACE" )
      sleep 1; tcp_status ;;
    *) info "No change." ;;
  esac
}

# ============================ MENU ============================
case "${1:-}" in
  --par-add)    par_cli_add; exit $? ;;
  --par-ensure) par_ensure; exit $? ;;
esac
[[ -r "$PAR_CONF" ]] && par_refresh_self
if [[ -r "$PAR_CONF" ]] && ! grep -q 'awg-night v2' "$NIGHT_BIN" 2>/dev/null; then par_install_night >/dev/null 2>&1; fi
if [[ -x "$RPS_BIN" ]] && ! grep -q 'rps-v2' "$RPS_BIN" 2>/dev/null; then install_rps >/dev/null 2>&1; fi
if [[ -x "$ROTATE_BIN" ]] && ! grep -q 'rot-v5' "$ROTATE_BIN" 2>/dev/null; then rot_refresh_all; fi
detect_roles
(( N_TUNNELS > 0 )) && ensure_notrack >/dev/null 2>&1
detect_roles
banner
status_bar
build_menu
echo
read -rp "  Select [0-17]: " CHOICE
echo

case "$CHOICE" in
2)
  PAR_MAX_T=$(par_auto_max)
  pick_new_iface
  assign_subnet "${IFACE#awg}"
  ask_label
  install_tools; setup_backend; sysctl_tuning
  NIC=$(main_iface); [[ -n "$NIC" ]] || die "Cannot detect default network interface."
  FOREIGN_IP=$(pub_ip)
  if (( AUTO )) && [[ -n "$FOREIGN_IP" ]]; then in_ip=""; else read -rp "Enter FOREIGN server public IP [${FOREIGN_IP:-none}]: " in_ip; fi
  FOREIGN_IP=${in_ip:-$FOREIGN_IP}
  [[ -n "$FOREIGN_IP" ]] || die "Foreign IP is required."

  PRIV=$(awg genkey); FR_PUB=$(echo "$PRIV" | awg pubkey); PSK=$(awg genpsk)
  ROT_OFFSET=0

  if (( AUTO )); then rot=""; else read -rp "Enable daily port rotation (10 random ports, switch at 06:00 Iran time)? [Y/n]: " rot; fi
  if [[ "${rot,,}" == "n" ]]; then
    PORTS=""
    DEF_PORT=$(rnd 20000 60000)
    while port_in_use "$DEF_PORT"; do DEF_PORT=$(rnd 20000 60000); done
    read -rp "AmneziaWG UDP port [random: ${DEF_PORT}]: " AWG_PORT
    AWG_PORT=${AWG_PORT:-$DEF_PORT}
    is_num "$AWG_PORT" && (( AWG_PORT >= 1 && AWG_PORT <= 65535 )) || die "Invalid port."
    port_in_use "$AWG_PORT" && die "UDP port ${AWG_PORT} is already used by another tunnel on this server (PORT/PORTS in ${CFG_DIR}/*.meta). Pick a different port."
  else
    gen_ports
    AWG_PORT=$(rot_port 0)
    ok "Port pool : ${PORTS}"
    ok "Today port: ${AWG_PORT}"
    ensure_time_sync
  fi
  ask_mtu
  [[ $USE_S34 -eq 1 ]] && ask_s4

  if (( AUTO )); then rps_ans=""; else read -rp "Enable RPS tuning (spread UDP packet load over all CPU cores)? [Y/n]: " rps_ans; fi
  [[ "${rps_ans,,}" == "n" ]] || install_rps

  gen_profile
  SELF_ADDR="$FR_ADDR"; IR_PUB=""
  write_foreign_cfg "$NIC"
  ufw_open
  {
    echo "ROLE=foreign"; echo "NIC=${NIC}"; echo "PORT=${AWG_PORT}"; echo "MTU=${MTU}"
    echo "IDX=${IDX}"; echo "PEER_ADDR=${IR_ADDR}"; echo "LABEL=${LABEL}"
    echo "PSK=${PSK}"; echo "PORTS=${PORTS}"; echo "ROT_OFFSET=${ROT_OFFSET}"
    echo "UFW_PORTS=${UFW_PORTS:-}"
    echo "TOKEN=$(encode_token)"
  } > "$META"; chmod 600 "$META"
  bring_up
  vnstat_register "$NIC" "$IFACE"
  install_rotation

  echo
  if [[ $USE_S34 -eq 1 ]]; then
    ok "Foreign server configured: ${IFACE} 10.0.${IDX}.0/30 (S3/S4 on, MTU ${MTU})."
  else
    ok "Foreign server configured: ${IFACE} 10.0.${IDX}.0/30 (S3/S4 off, MTU ${MTU})."
  fi
  if [[ -n "$PORTS" ]]; then
    warn "Open ALL these UDP ports in your PROVIDER's firewall/security group too: ${PORTS}"
  fi
  echo "${YELLOW}${BOLD}Copy this ONE token and paste it on the Iran server (option 1):${RESET}"
  echo "${CYAN}$(encode_token)${RESET}"
  echo
  par_install_prompt foreign
  ;;

1)
  install_tools; setup_backend; sysctl_tuning
  NIC=$(main_iface); [[ -n "$NIC" ]] || die "Cannot detect default network interface."
  echo "Paste the token printed by the FOREIGN server:"
  read -rp "> " TOKEN
  decode_token "$TOKEN"

  if [[ $S3 -gt 0 || $S4 -gt 0 ]] && [[ $USE_S34 -ne 1 ]]; then
    die "Token uses S3/S4 but the AmneziaWG installed here does not support them (1.x). Upgrade amneziawg, or re-run option 2 on the foreign server using a version without S3/S4."
  fi

  assign_subnet "$TOKEN_IDX"
  pick_new_iface "awg${TOKEN_IDX}"
  ask_label

  if [[ -n "$PORTS" ]]; then
    AWG_PORT=$(rot_port 0)
    ok "Port rotation enabled. Today's port: ${AWG_PORT} (emergency shift ${ROT_OFFSET})"
    ensure_time_sync
  fi

  if [[ ${MTU_FROM_TOKEN:-0} -eq 1 ]]; then
    ok "MTU taken from token: ${MTU}"
  else
    ask_mtu
  fi

  if (( AUTO )); then kp=""; else read -rp "TCP ports to KEEP on this Iran server [${KEEP_TCP_PORTS}]: " kp; fi
  KEEP_TCP_PORTS=${kp:-$KEEP_TCP_PORTS}
  ensure_ssh_port_kept
  validate_port_list "$KEEP_TCP_PORTS" || die "Invalid KEEP_TCP_PORTS '${KEEP_TCP_PORTS}'. Use ports/ranges like 22,80,443,10000:10100 - max 15 entries (a range counts as 2; the detected SSH port is included)."
  ask_forward_mode

  if (( AUTO )); then rps_ans=""; else read -rp "Enable RPS tuning (spread UDP packet load over all CPU cores)? [Y/n]: " rps_ans; fi
  [[ "${rps_ans,,}" == "n" ]] || install_rps

  PRIV=$(awg genkey); IR_PUB=$(echo "$PRIV" | awg pubkey)
  SELF_ADDR="$IR_ADDR"
  write_iran_cfg "$NIC"
  {
    echo "ROLE=iran"; echo "NIC=${NIC}"; echo "PORT=${AWG_PORT}"; echo "MTU=${MTU}"
    echo "IDX=${IDX}"; echo "PEER_ADDR=${FR_ADDR}"; echo "LABEL=${LABEL}"
    echo "KEEP_TCP_PORTS=${KEEP_TCP_PORTS}"; echo "FWD_MODE=${FWD_MODE}"; echo "FWD_PORTS=${FWD_PORTS}"
    echo "PSK=${PSK}"; echo "PORTS=${PORTS}"; echo "ROT_OFFSET=${ROT_OFFSET}"
  } > "$META"
  chmod 600 "$META"
  bring_up
  vnstat_register "$NIC" "$IFACE"
  install_watchdog
  install_rotation

  echo
  ok "Iran server configured: ${IFACE} 10.0.${IDX}.0/30."
  echo "${YELLOW}${BOLD}Iran public key -> paste it on the FOREIGN server (option 3):${RESET}"
  echo "${CYAN}${IR_PUB}${RESET}"
  echo
  wait_handshake || true
  par_install_prompt iran
  ;;

3)
  pick_existing_iface
  [[ "$(meta_get ROLE)" == "foreign" ]] || die "${IFACE} is not a foreign-side tunnel."
  [[ -f "$CFG" ]] || die "No config at ${CFG}."
  read -rp "Enter IRAN server public key: " IR_PUB
  IR_PUB=${IR_PUB// /}
  [[ -n "$IR_PUB" ]] || die "Key is required."
  valid_wg_key "$IR_PUB" || die "That is not a valid WireGuard/AmneziaWG public key (44 chars, base64)."
  apply_iran_peer
  ;;

4)
  show_all=n
  if (( $(list_ifaces | wc -l) > 1 )); then
    read -rp "Show the summary table of ALL tunnels instead of one? [y/N]: " show_all
  fi
  if [[ "${show_all,,}" == "y" ]]; then
    overview
  else
    pick_existing_iface
    diagnostics
  fi
  ;;

5)
  mapfile -t ALL_T < <(list_ifaces)
  (( ${#ALL_T[@]} > 0 )) || die "No tunnel is configured on this server yet."
  RM_ALL=y
  if (( ${#ALL_T[@]} > 1 )); then
    echo "Tunnels here: ${ALL_T[*]}"
    read -rp "Remove ALL ${#ALL_T[@]} tunnels? [Y/n] (n = choose a single one): " RM_ALL
    RM_ALL=${RM_ALL:-y}
  fi
  if [[ "${RM_ALL,,}" != "n" ]]; then
    par_disable
    for t in "${ALL_T[@]}"; do
      set_iface "$t"; ti=$(meta_get IDX); set_subnet "${ti:-0}"
      uninstall_tunnel
    done
    rm -f "$PAR_MAIN" "$LB_BIN" "$LB_UNIT"
    ok "All tunnels were removed."
  else
    pick_existing_iface
    uninstall_tunnel
  fi
  ;;

6)
  pick_existing_iface
  emergency_switch
  ;;

7)
  pick_existing_iface
  show_info
  ;;

8)
  overview
  ;;

0)
  exit 0
  ;;

9)
  edit_forwarding
  ;;

10)
  rps_menu
  ;;

11)
  quick_add_iran
  ;;

12)
  traffic_stats
  ;;

13)
  set_s4
  ;;

14)
  lb_menu
  ;;

15)
  set_mtu
  ;;

16)
  par_menu
  ;;

17)
  tcp_menu
  ;;

*)
  die "Invalid choice."
  ;;
esac
