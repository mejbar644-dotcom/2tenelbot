#!/usr/bin/env bash
# ============================================================
#  GitHub: Netplas
#  AmneziaWG + TCP Standby + Operator v5.1.0-u22 (Iran <-> Foreign, Ubuntu 22.04+)
#  - v5.1: optional foreign Telegram operator and outbound Iran reports (18)
#  - v5: optional OpenVPN TCP standby, scoped failover, pilot (17)
#  - --self-test: offline checks, --lab-test: isolated Linux network test
#  - --hybrid: direct standby menu without legacy AWG maintenance actions
#  - Auto-detect SSH port on the Iran server (never lock yourself out)
#  - Token v4.3 (S3/S4/MTU at the end) + backward compat with v4 / v4.2
#  - S3/S4 only written when the installed amneziawg supports them
#  - UDP buffer tuning, MTU in token (default 1380), auto UFW rule
#  - Iran watchdog, richer diagnostics, zero-downtime peer update
#  - Daily port rotation (10-port pool, switch 06:00 Iran time, both sides)
#  - Emergency port switch, show token/pubkey, selective forwarding (Iran)
#  - Multi-tunnel: awg0, awg1, ... each with its own subnet/services/locks/chain
#  - NEW v4.7: overview table of ALL tunnels (option 8 / option 4 -> all)
#  - NEW v4.7: per-tunnel LABEL
#  - NEW v4.7: edit FWD_PORTS / KEEP_TCP_PORTS live, no reinstall (option 9)
#  - NEW v4.7: automatic RPS tuning on the foreign server (option 10 / at install)
#  - NEW v4.7: Quick-Add (option 11): add another Iran server in one step, paste its key right there
#  - NEW v4.7: colored NETPLAS banner, status bar and a static, categorized menu (fixed option numbers)
#  - NEW v4.7: persistent traffic stats with vnstat (option 12): main NIC + every tunnel, survives port rotation
# ============================================================

# v4.10: AUTO PARALLEL TUNNELS - extra tunnels are derived from the main tunnel's PSK (no tokens to copy);
#        the Iran side adds one automatically when a CPU core saturates (option 16)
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
  echo "  ${BOLD}AmneziaWG + TCP Standby + Operator${RESET} ${CYAN}v5.1.0${RESET}   ${GRAY}GitHub: Netplas${RESET}"
}

# Python is needed only for the optional hybrid module and its tests.
np_hybrid() (
  set -e
  umask 077
  [[ -x /usr/bin/python3 ]] || die "Install Python 3.8+ first: apt-get install python3"
  /usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3,8))' || die "Python 3.8 or later is required."
  local tmp
  tmp=$(mktemp -d /tmp/netplas-standby.XXXXXXXX) || exit 1
  trap 'rm -rf -- "$tmp"' EXIT
  cat > "$tmp/agent.py" <<'NETPLAS_STANDBY_PY'
#!/usr/bin/python3
"""Netplas 5.1.0. Opt-in TCP standby for a single IPv4 AWG forwarding group."""
import base64
import concurrent.futures
import contextlib
import hashlib
import fcntl
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time

ETC = Path("/etc/netplas-hybrid")
CFG = Path("/etc/amnezia/amneziawg")
RUN = Path("/run/netplas-hybrid")
UNITS = Path("/etc/systemd/system")
CONFIG = ETC / "settings.json"
STATE = RUN / "state.json"
CREDS = ETC / "telegram.json"
TCP = "netplas-tcp.service"
WATCH = "netplas-hybrid.service"
DEV = "nptcp0"
TABLE = "netplas5_hybrid"
TICK, FAIL, STABLE, LEASE = 5, 3, 60, 25
BOOT = Path("/proc/sys/kernel/random/boot_id")
MONO = time.monotonic

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def cmd(*args, data=None, check=True, timeout=7):
    p = sp.run([str(x) for x in args], input=data or "", text=True,
               capture_output=True, timeout=timeout)
    if check and p.returncode:
        # Never include user credentials, certificate data or the input buffer.
        raise RuntimeError(str(args[0]) + ": " + (p.stderr.strip()[:360] or "exit " + str(p.returncode)))
    return p

def atomic(path, content, perm=0o600):
    if not isinstance(content, str):
        content = json.dumps(content, sort_keys=True, ensure_ascii=False) + "\n"
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as f:
        try:
            os.fchmod(f.fileno(), perm)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)

def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

@contextlib.contextmanager
def lock(name):
    with (RUN / name).open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield

def kv(path):
    out = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip().strip('"')
    return out

def iface(name):
    need(re.fullmatch(r"awg[0-9]{1,3}", name), "Expected awg0, awg1, ...")
    return name

def number(raw, lo=1, hi=65535):
    s = str(raw)
    need(re.fullmatch(r"0|[1-9][0-9]{0,4}", s) and lo <= int(s) <= hi, "Invalid number or range")
    return int(s)

def ipv4(s):
    a = ipaddress.IPv4Address(s)
    need(not (a.is_multicast or a.is_loopback or a.is_unspecified or int(a) == 4294967295), "Invalid IPv4 address")
    return str(a)

def ports(s):
    result = []
    for item in s.split(","):
        v = item.split(":")
        need(1 <= len(v) <= 2, "Bad port list")
        lo, hi = number(v[0]), number(v[-1])
        need(lo <= hi, "Reversed port range")
        result.append((lo, hi))
    merged = []
    for a, b in sorted(result):
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged

def contains(intervals, p):
    return any(a <= p <= b for a, b in intervals)

def subnet(idx):
    i = number(idx, 0, 255)
    return "10.245.%d.1" % i, "10.245.%d.2" % i

def meta(name):
    return kv(CFG / (iface(name) + ".meta"))

def endpoint(name):
    host, sep, p = kv(CFG / (iface(name) + ".conf")).get("Endpoint", "").rpartition(":")
    need(sep and number(p), "No AWG endpoint")
    return ipv4(host)

def peer(name, m):
    target = "10.0.%d.1" % number(m["IDX"], 0, 255)
    need(m["PEER_ADDR"] == target and m["ROLE"] == "iran", "Unexpected AWG peer for " + name)
    return target

def group(c):
    # The first member is the forwarding policy owner, just like awg-lb.
    master = iface(c["master"])
    m = meta(master)
    need(number(m["IDX"], 0, 255) == c["idx"], "AWG index changed")
    nic = m["NIC"]
    need(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", nic) and nic not in ("lo", DEV), "Invalid public NIC")
    policy = m.get("FWD_MODE", "all")
    need(policy in ("all", "selective"), "Unexpected forwarding mode")
    forward = ports(m["FWD_PORTS"] if policy == "selective" else "1:65535")
    keep = ports(m["KEEP_TCP_PORTS"] + ",22" + "".join("," + str(number(p)) for p in c.get("ssh", [])))
    all_ir = {}
    reserved = set()
    for path in CFG.glob("awg*.meta"):
        name = iface(path.stem)
        x = meta(name)
        if x.get("ROLE") == "iran":
            all_ir[name] = x
            pool = x.get("PORTS") or x["PORT"]
            reserved.update(number(p) for p in pool.split(","))
    lb = CFG / "lb.conf"
    names = kv(lb)["LB_IFACES"].split() if lb.exists() else [master]
    need(1 <= len(names) <= 8 and names[0] == master and len(names) == len(set(names)),
         "Use the first AWG load-balancer member as the master")
    need(set(names) == set(all_ir), "Multiple Iran groups or an unbalanced interface. Use one AWG group (option 14).")
    routes = {}
    for name in names:
        x = all_ir[name]
        need(x["NIC"] == nic and endpoint(name) == c["host"], "AWG members must share NIC and foreign IPv4")
        routes[name] = peer(name, x)
    need(len(set(routes.values())) == len(routes), "Duplicate AWG subnet")
    return dict(nic=nic, forward=forward, keep=keep, reserved=sorted(reserved), routes=routes)

def allow_test(g, port):
    need(contains(g["forward"], port) and not contains(g["keep"], port) and port not in g["reserved"],
         "Use a forwarded service port outside KEEP, SSH and AWG pools")

def identity(role):
    key, cert = ETC / "local.key", ETC / "local.crt"
    need(key.exists() == cert.exists(), "Incomplete identity. Remove the hybrid setup and pair again.")
    if not key.exists():
        kind = "server" if role == "foreign" else "client"
        with tempfile.TemporaryDirectory(dir=ETC) as tmp:
            k, t = Path(tmp) / "key", Path(tmp) / "cert"
            cmd("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-sha256", "-nodes", "-days", "1095", "-subj", "/CN=netplas-" + role,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
                "-addext", "extendedKeyUsage=" + kind + "Auth", "-keyout", k, "-out", t)
            atomic(key, k.read_text())
            atomic(cert, t.read_text())
    out = cmd("openssl", "x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253",
              "-fingerprint", "-sha256", "-checkend", "86400").stdout
    need("CN=netplas-" + role in out, "Wrong local certificate role")
    return fingerprint(re.search(r"(?i)fingerprint=([0-9a-f:]+)", out).group(1).replace(":", ""))

def fingerprint(s):
    need(re.fullmatch("[0-9A-F]{64}", s), "Invalid certificate fingerprint")
    return s

def openvpn_is_26():
    if not shutil.which("openvpn"):
        return True
    p = cmd("openvpn", "--version", check=False)
    v = re.search(r"OpenVPN (\d+)\.(\d+)", p.stdout)
    return bool(v and tuple(map(int, v.groups())) >= (2, 6))

def ticket(c):
    # Only public values are transferred. Never send a PSK, private key or bot token.
    pub = c.get("pub") or pack_pub(ssl.PEM_cert_to_DER_cert((ETC / "local.crt").read_text()))
    if c["role"] == "iran":
        return "NP5I2.%d.%s.%s" % (c["idx"], c["fp"], pub)
    return "NP5F2.%d.%s.%s.%d.%s" % (c["idx"], c["peerfp"], c["fp"], c["port"], pub)

def parse_ticket(s, idx, own=None):
    v = s.strip().split(".")
    need(len(v) == (6 if own else 4) and v[0] == ("NP5F2" if own else "NP5I2") and
         number(v[1], 0, 255) == idx, "Pairing code or AWG index mismatch")
    if own:
        need(fingerprint(v[2]) == own, "Reply belongs to another request")
        der = unpack_pub(v[5])
        fp = fingerprint(v[3])
        need(hashlib.sha256(der).hexdigest().upper() == fp, "Certificate fingerprint mismatch")
        return fp, number(v[4], 1024), der
    der = unpack_pub(v[3])
    fp = fingerprint(v[2])
    need(hashlib.sha256(der).hexdigest().upper() == fp, "Certificate fingerprint mismatch")
    return fp, der

def ovpn(c):
    server = c["role"] == "foreign"
    f, i = subnet(c["idx"])
    p = number(c["port"], 1024)
    fp = ":".join(re.findall("..", fingerprint(c["peerfp"])))
    if server:
        args = f"proto tcp4-server\nport {p}\ntls-server\ndh none\nifconfig {f} {i}"
        remote, other = "client", "iran"
    else:
        args = f"proto tcp4-client\nremote {ipv4(c['host'])} {p}\nnobind\ntls-client\nconnect-retry 2 10\nconnect-timeout 5\nifconfig {i} {f}"
        remote, other = "server", "foreign"
    is26 = openvpn_is_26()
    dco_line = "disable-dco\n" if is26 else ""
    auth_line = f"peer-fingerprint {fp}" if is26 else f"ca {ETC}/peer.crt"
    return f"""# Netplas TCP standby. Dedicated point-to-point IPv4 link.
dev {DEV}
dev-type tun
topology p2p
{dco_line}{args}
cert {ETC}/local.crt
key {ETC}/local.key
{auth_line}
remote-cert-tls {remote}
verify-x509-name netplas-{other} name
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM
allow-compression no
tun-mtu 1380
socket-flags TCP_NODELAY
ping 5
ping-restart 20
persist-tun
persist-key
verb 3
"""

def firewall(c):
    f, i = subnet(c["idx"])
    port = str(number(c["port"], 1024))
    tag = ["-m", "comment", "--comment", "netplas5-tcp"]
    rows = []
    def add(chain, rule, target, table="filter"):
        rows.append((table, chain, rule.split() + tag + ["-j"] + target.split()))
    if c["role"] == "foreign":
        # Inserted in reverse order. No blanket ACCEPT for customer services.
        src = ipv4(c["source"])
        add("INPUT", f"-i {DEV} ! -s {i}", "DROP")
        add("INPUT", f"-i {DEV} ! -d {f}", "DROP")
        add("INPUT", f"-i {DEV} -p tcp --dport {port}", "DROP")
        add("INPUT", f"-i {DEV} -s {i} -d {f} -p icmp --icmp-type echo-request", "ACCEPT")
        add("INPUT", f"-p tcp --dport {port} -s {src}", "ACCEPT")
        add("INPUT", f"-p tcp --dport {port} -m conntrack --ctdir ORIGINAL", "DROP")
        add("FORWARD", f"-i {DEV}", "DROP")
    else:
        n = c["nic"]
        need(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", n), "Invalid NIC")
        add("FORWARD", f"-i {n} -o {DEV} -d {f} -m conntrack --ctstate DNAT --ctdir ORIGINAL", "ACCEPT")
        add("FORWARD", f"-i {DEV} -o {n} -s {f} -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY", "ACCEPT")
        add("FORWARD", f"-i {DEV}", "DROP")
        add("FORWARD", f"-o {DEV} -p tcp --tcp-flags SYN,RST SYN", "TCPMSS --clamp-mss-to-pmtu", "mangle")
        add("POSTROUTING", f"-o {DEV} -d {f} -m conntrack --ctstate DNAT", "SNAT --to-source " + i, "nat")
        add("INPUT", f"-i {DEV} -s {f} -d {i} -m conntrack --ctstate ESTABLISHED,RELATED", "ACCEPT")
        add("INPUT", f"-i {DEV}", "DROP")
    return rows

def set_firewall(c, enable):
    rows = firewall(c)
    errors = []
    with lock("fw.lock"):
        for table, chain, rule in reversed(rows):
            base = ["iptables", "-w", "3", "-t", table]
            exists = cmd(*base, "-C", chain, *rule, check=False)
            if exists.returncode not in (0, 1):
                raise RuntimeError("Cannot check iptables rule: " + exists.stderr[:160])
            if enable and exists.returncode:
                cmd(*base, "-I", chain, "1", *rule)
            elif not enable and not exists.returncode:
                r = cmd(*base, "-D", chain, *rule, check=False)
                if r.returncode:
                    errors.append(chain)
    need(not errors, "Check residual netplas5-tcp rules in " + ", ".join(errors))

def nft_list(items):
    return "{ " + ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in items) + " }"

def nft_rules(c, g, action, pilot=0, lease=LEASE):
    # Independent IPv4 NAT hook ahead of AWG's iptables DNAT (-100).
    # Every active decision is leased. Expired elements restore normal AWG handling.
    need(action in ("TCP", "BLOCK"), "Bad routing decision")
    need(g["nic"] == c["nic"] and re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", g["nic"]), "Public NIC changed")
    dest = subnet(c["idx"])[0]
    if pilot:
        allow_test(g, number(pilot))
    selected = [(pilot, pilot)] if pilot else g["forward"]
    tbl = "ip " + TABLE
    rule = f"add rule {tbl} steer "
    lines = [f"add table {tbl}", f"delete table {tbl}", f"add table {tbl}",
             f"add set {tbl} nics {{ type ifname; flags timeout; }}",
             f'add element {tbl} nics {{ "{g["nic"]}" timeout {number(lease, 1, LEASE)}s }}',
             f"add chain {tbl} pre {{ type nat hook prerouting priority -101; policy accept; }}",
             f"add chain {tbl} steer",
             f"add rule {tbl} pre iifname @nics fib daddr type local jump steer",
             rule + "tcp dport " + nft_list(g["keep"]) + " return"]
    if g["reserved"]:
        lines.append(rule + "udp dport " + nft_list([(p, p) for p in g["reserved"]]) + " return")
    verdict = "dnat to " + dest if action == "TCP" else "drop"
    for proto in ("tcp", "udp"):
        lines.append(rule + proto + " dport " + nft_list(selected) + " counter " + verdict)
    return "\n".join(lines) + "\n"

def clear_route():
    cmd("nft", "-f", "-", data=f"add table ip {TABLE}\ndelete table ip {TABLE}\n")

def preflight(c, g):
    for action in ("TCP", "BLOCK"):
        cmd("nft", "--check", "-f", "-", data=nft_rules(c, g, action))

class Policy:
    """One vote per round. Require uninterrupted recovery on at least one member."""
    def __init__(self, losses=FAIL, stable=STABLE):
        self.losses,self.stable=losses,stable
        self.path, self.loss, self.since, self.last = "UDP", 0, {}, None

    def advance(self, now, good, backup):
        if self.last is not None and (now < self.last or now - self.last > TICK * 1.8):
            self.since, self.loss = {}, 0
        self.last = now
        self.since = {x: self.since.get(x, now) for x in good}
        self.loss = 0 if good else self.loss + 1
        recovered = any(now - t >= self.stable for t in self.since.values())
        if self.path == "TCP":
            if recovered or (good and not backup):
                self.path = "UDP"
            elif not backup:
                self.path = "BLOCK"
        elif self.path == "BLOCK":
            if good or backup:
                self.path = "UDP" if good else "TCP"
        elif self.loss >= self.losses:
            self.path = "TCP" if backup else "BLOCK"
        return self.path

def probe(name, target, port):
    # SO_BINDTODEVICE prevents a false positive via the default route or another tunnel.
    start = MONO()
    try:
        if port:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.7)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode() + b"\0")
                s.connect((target, port))
        else:
            if cmd("ping", "-n", "-c", "1", "-W", "1", "-I", name, target, timeout=2, check=False).returncode:
                return None
        return round((MONO() - start) * 1000, 1)
    except (OSError, sp.TimeoutExpired):
        return None

def measure(c, g):
    peers = dict(g["routes"])
    peers[DEV] = subnet(c["idx"])[0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(peers)) as pool:
        jobs = {k: pool.submit(probe, k, v, c["probe"]) for k, v in peers.items()}
        return {k: f.result() for k, f in jobs.items()}

def healthy(result):
    return [k for k, v in result.items() if k != DEV and v is not None], result[DEV] is not None

def event(msg):
    print(msg, flush=True)

def current_mode(c, now, boot):
    mode = c["mode"]
    need(mode in ("monitor", "pilot", "auto"), "Bad mode")
    if mode == "pilot" and (c["boot"] != boot or now >= c["until"]):
        return "monitor"
    return mode

def decision(c, policy, result, now, boot):
    good, backup = healthy(result)
    mode = current_mode(c, now, boot)
    if mode == "pilot":
        return "PILOT" if backup else "CANCELLED"
    if mode == "monitor":
        return "MONITOR"
    normal = policy.advance(now, good, backup)
    if backup and c.get("manual_boot")==boot and now<c.get("manual_end",0):
        return "MAINT"
    return normal

def apply(c, g, path, old, now, previous=None):
    if path in ("TCP", "BLOCK", "PILOT", "MAINT"):
        test = c["test"] if path == "PILOT" else 0
        ttl = max(1, min(LEASE, int(c["until"] - now))) if test else LEASE
        if path=="MAINT":
            ttl=max(1,min(LEASE,int(c["manual_end"]-now)))
        rule = nft_rules(c, g, "TCP" if test or path=="MAINT" else path, test, ttl)
        # Renew the lease only when the policy is unchanged. This preserves counters
        # and avoids repeatedly unregistering hooks. Recreate after firewall reload.
        if previous == rule:
            element = next(line for line in rule.splitlines() if line.startswith("add element "))
            renewal = f"flush set ip {TABLE} nics\n{element}\n"
            if cmd("nft", "-f", "-", data=renewal, check=False).returncode == 0:
                return rule
        cmd("nft", "-f", "-", data=rule)
        return rule
    elif old in ("TCP", "BLOCK", "PILOT", "MAINT", "ERROR", "UNKNOWN"):
        clear_route()
    return None

def register_traffic():
    if not shutil.which("vnstat") or not Path("/sys/class/net", DEV).exists():
        return False
    if cmd("vnstat", "--oneline", "b", "-i", DEV, check=False).returncode == 0:
        return True
    if cmd("vnstat", "--add", "-i", DEV, check=False).returncode == 0:
        cmd("systemctl", "try-restart", "--no-block", "vnstat", check=False)
        return True
    return False

def watch():
    boot = BOOT.read_text().strip()
    old, policy, prior, error, lastvn = "UNKNOWN", Policy(), None, None, -100
    previous, tcp_misses, alerted = None, 0, False
    while True:
        started = MONO()
        try:
            c = read(CONFIG)
            need(c["role"] == "iran", "Monitor belongs on Iran")
            g = group(c)
            need(c["nic"] == g["nic"], "Public interface changed")
            if c["probe"]:
                allow_test(g, c["probe"])
            result = measure(c, g)
            with lock("route.lock"):
                # Never commit an old decision after an operator changes mode or edits ports.
                if read(CONFIG) != c or g != group(c):
                    continue
                now = MONO()
                if c != prior:
                    new_policy=Policy(*PROFILES.get(c.get("profile"),(FAIL,STABLE)))
                    if prior and c.get("mode")==prior.get("mode")=="auto":
                        new_policy.path=policy.path
                    policy = new_policy
                path = decision(c, policy, result, now, boot)
                if "manual_end" in c and path!="MAINT":
                    c.pop("manual_end",None)
                    c.pop("manual_boot",None)
                    atomic(CONFIG,c)
                if c["mode"] == "pilot" and path != "PILOT":
                    c["mode"] = "monitor"
                    atomic(CONFIG, c)
                previous = apply(c, g, path, old, now, previous)
                tcp_misses = 0 if result[DEV] is not None else tcp_misses + 1
                if not alerted and tcp_misses >= FAIL and path in ("UDP", "MONITOR"):
                    event("هشدار | سه بررسی ناموفق پیاپی برای مسیر زاپاس TCP")
                    alerted = True
                elif alerted and not tcp_misses:
                    event("مسیر زاپاس TCP دوباره پاسخ می‌دهد")
                    alerted = False
                if path != old:
                    labels = {"MAINT":"استفاده موقت از زاپاس TCP","UDP":"مسیر اصلی UDP", "TCP":"انتقال اتصال‌های جدید به زاپاس TCP",
                              "BLOCK":"قطعی هر دو مسیر، اتصال‌های جدید متوقف شدند",
                              "PILOT":"تست زاپاس روی پورت " + str(c.get("test", "")),
                              "CANCELLED":"توقف تست به علت قطع زاپاس", "MONITOR":"فقط پایش، بدون تغییر مسیر"}
                    event(old + " → " + path + " | " + labels[path])
                old, prior, error = path, c, None
                atomic(STATE, {"at": time.time(), "operator": 51, "mode": c["mode"], "path": path, "ms": result,
                               "failures": policy.loss, "recovery_s": round(max([0] + [now - t for t in policy.since.values()]))})
            if started - lastvn >= 60:
                lastvn = started
                try:
                    register_traffic()
                except Exception:
                    print("vnStat registration failed", flush=True)
        except Exception as exc:
            detail = str(exc)[:280]
            if old != "ERROR" or error != detail:
                event("ERROR | " + detail + " | temporary steering expires in at most 25 seconds")
            old, prior, error, previous = "ERROR", None, detail, None
            atomic(STATE, {"at": time.time(), "path": "ERROR", "error": detail})
        finally:
            time.sleep(max(0.1, started + TICK - MONO()))

def mode(request, port=0, confirmed=False):
    c = read(CONFIG)
    need(c.get("role") == "iran" and c.get("peerfp"), "Finish Iran pairing first")
    need(request in ("monitor", "pilot", "auto"), "Bad mode")
    if request != "monitor":
        need(cmd("systemctl", "is-active", "--quiet", WATCH, check=False).returncode == 0, "Monitor inactive")
        g = group(c)
        need(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1", "IPv4 forwarding is disabled")
        preflight(c, g)
        if c["probe"]:
            allow_test(g, c["probe"])
        if request == "pilot":
            need(c["mode"] == "monitor", "Return to monitor mode before a pilot")
            allow_test(g, number(port))
        result = measure(c, g)
        print("Probe ms (None = failed):", result)
        good, backup = healthy(result)
        need(backup, "Standby probe failed. Check OpenVPN, source IP, firewall and test service.")
        if request == "pilot":
            need(good, "Pilot requires a working primary")
            need(probe(DEV, subnet(c["idx"])[0], port) is not None, "Test TCP port does not answer via backup")
            print("Pilot affects new TCP and UDP flows on this one port for up to 120 seconds.")
        else:
            print("Forwarded ranges:", g["forward"], "TCP keep:", g["keep"], "UDP reserved:", g["reserved"])
            need(confirmed or input("Enable automatic failover for these forwarded ports? Type AUTO: ").strip() == "AUTO", "Cancelled")
    with lock("route.lock"):
        need(read(CONFIG) == c, "Configuration changed. Retry.")
        c["mode"] = request
        c.pop("manual_boot",None)
        c.pop("manual_end",None)
        if request == "pilot":
            c.update(test=port, until=MONO() + 120, boot=BOOT.read_text().strip())
        atomic(CONFIG, c)
        if request == "monitor":
            clear_route()
    print("Selected:", request, "| changes apply to new flows. Check status after 5 seconds.")

def status():
    c = read(CONFIG)
    if not c:
        print("Hybrid is not configured.")
        return
    print("Role:", c["role"], "| AWG:", c["master"], "| TCP interface:", DEV, "| mode:", c.get("mode", "listener"))
    print("Public pairing code:", ticket(c))
    print("Local certificate:", cmd("openssl", "x509", "-in", ETC / "local.crt", "-noout", "-enddate").stdout.strip())
    if not c.get("peerfp"):
        print("Waiting for the foreign reply (step 3).")
        return
    print("TCP port:", c["port"], "| Tunnel IPs (foreign, Iran):", *subnet(c["idx"]))
    print("TCP service:", cmd("systemctl", "is-active", TCP, check=False).stdout.strip())
    if c["role"] == "iran":
        print("Probe:", c.get("probe") or "ICMP", "| Telegram: foreign operator (18)")
        print("Monitor:", cmd("systemctl", "is-active", WATCH, check=False).stdout.strip())
        s = read(STATE)
        if s:
            age = int(time.time() - s.pop("at"))
            print("Last sample:", age, "s ago", "(STALE)" if age > 12 else "", json.dumps(s, ensure_ascii=False))
        if c["mode"] == "pilot":
            print("Pilot port:", c["test"], "| seconds left:", max(0, int(c["until"] - MONO())))
        print("Temporary NAT:", cmd("nft", "list", "table", "ip", TABLE, check=False).stdout.strip() or "none")
    else:
        print("Allowed Iran source:", c["source"])
    for name in [c["master"], DEV]:
        p = Path("/sys/class/net", name, "statistics")
        if p.exists():
            print(name, "interface RX / TX bytes:", (p / "rx_bytes").read_text().strip(), "/", (p / "tx_bytes").read_text().strip())
    print("See menu 12 for per-interface daily / monthly totals.")

def telegram():
    print("Use main option 18 for the FOREIGN operator. The Iran host does not need Telegram.")
    if CREDS.exists() and input("Delete legacy direct Telegram credentials on this host? [y/N] ").strip().lower()=="y":
        CREDS.unlink(missing_ok=True)

def prerequisites(iran):
    need(Path("/run/systemd/system").is_dir(), "systemd is required on this host")
    need(Path("/dev/net/tun").is_char_device(), "TUN missing. Enable /dev/net/tun on the VPS.")
    want = {"openvpn":"openvpn", "ip":"iproute2", "ss":"iproute2", "iptables":"iptables",
            "openssl":"openssl", "vnstat":"vnstat"}
    if iran:
        want.update({"nft":"nftables", "ping":"iputils-ping"})
    missing = sorted({pkg for binary, pkg in want.items() if not shutil.which(binary)})
    if missing:
        print("Missing packages:", " ".join(missing))
        need(shutil.which("apt-get") and input("Install from configured apt repositories? [Y/n] ").lower() in ("", "y"),
             "Install dependencies and retry")
        sp.run(["apt-get", "update"], check=True)
        sp.run(["apt-get", "install", "-y", *missing], check=True)
    need(all(shutil.which(k) for k in want), "Still missing required programs")
    v = re.search(r"OpenVPN (\d+)\.(\d+)", cmd("openvpn", "--version").stdout)
    need(v and tuple(map(int, v.groups())) >= (2, 5), "OpenVPN 2.5+ required. Upgrade the package and retry.")
    if iran:
        kernel = tuple(int(x) for x in os.uname().release.split(".")[:2])
        need(kernel >= (5, 10), "Linux 5.10+ required for this setup")
        need(cmd("iptables", "--version").stdout.find("nf_tables") != -1,
             "This hybrid setup requires iptables-nft. No backend changes were made.")
    cmd("iptables", "-w", "3", "-t", "nat", "-S")
    cmd("ip", "-4", "route", "show")
    cmd("systemctl", "enable", "--now", "vnstat", check=False, timeout=30)

def no_conflict(idx, iran):
    need(not Path("/sys/class/net", DEV).exists(), DEV + " is already present")
    net = ipaddress.ip_network(subnet(idx)[0] + "/30", strict=False)
    for row in json.loads(cmd("ip", "-j", "-4", "route", "show", "table", "all").stdout):
        dst = row.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0"):
            need(not net.overlaps(ipaddress.ip_network(dst, strict=False)), "Overlapping route for " + str(net))
    if iran:
        tables = cmd("nft", "list", "tables").stdout.splitlines()
        need("table ip " + TABLE not in tables, "Reserved nft table exists. Check old hybrid setup.")
    for name in (WATCH, TCP):
        need(not (UNITS / name).exists(), "Existing unit " + name + " found. Check status and remove prior setup.")

def ssh_ports():
    result = {22}
    session = os.getenv("SSH_CONNECTION", "").split()
    if len(session) == 4:
        result.add(number(session[3]))
    for line in cmd("ss", "-H", "-ltnp").stdout.splitlines():
        if "sshd" in line and len(line.split()) >= 4:
            result.add(number(line.split()[3].rsplit(":", 1)[-1]))
    return sorted(result)

def tcp_available(p):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", p))

def units(iran, binary):
    helper = f"/usr/bin/python3 -I -u {ETC}/agent.py"
    common = """Restart=always
RestartSec=3
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=full
"""
    vpn = f"""[Unit]
Description=Netplas TCP standby
After=network-online.target netfilter-persistent.service ufw.service
Wants=network-online.target
StartLimitIntervalSec=90
StartLimitBurst=8

[Service]
Type=simple
ExecStartPre={helper} firewall-on
ExecStart={binary} --config {ETC}/tcp.conf
ExecStopPost={helper} firewall-off
{common}
[Install]
WantedBy=multi-user.target
"""
    mon = f"""[Unit]
Description=Netplas AWG and TCP path monitor
After=network-online.target {TCP} awg-lb.service
Wants=network-online.target {TCP}

[Service]
Type=simple
ExecStart={helper} watch
ExecStopPost={helper} clear
ReadWritePaths={ETC}
{common}
[Install]
WantedBy=multi-user.target
"""
    return {TCP: vpn, WATCH: mon} if iran else {TCP: vpn}

def install(c):
    iran = c["role"] == "iran"
    binary = shutil.which("openvpn")
    need(binary and re.fullmatch(r"/[a-zA-Z0-9._/-]+", binary), "Missing OpenVPN binary")
    files = units(iran, binary)
    atomic(ETC / "agent.py", Path(__file__).read_text(encoding="utf-8"), 0o700)
    atomic(ETC / "tcp.conf", ovpn(c))
    atomic(CONFIG, c)
    try:
        for unit, data in files.items():
            atomic(UNITS / unit, data, 0o644)
        cmd("systemctl", "daemon-reload", timeout=30)
        for unit in files:
            cmd("systemctl", "enable", "--now", unit, timeout=60)
        time.sleep(2)
        for unit in files:
            need(cmd("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0,
                 "Service did not start: " + unit + ". Inspect journalctl -u " + unit)
        if not iran:
            need("openvpn" in cmd("ss", "-H", "-ltnp", "sport", "=", ":" + str(c["port"])).stdout,
                 "OpenVPN is not listening. See journalctl -u netplas-tcp")
        print("Services started. Check the path probes after pairing.")
    except BaseException:
        for name in reversed(list(files)):
            if (UNITS / name).exists():
                cmd("systemctl", "disable", "--now", name, timeout=60, check=False)
        print("Setup interrupted. Use option 17 > 9 to clean up before re-pairing.", file=sys.stderr)
        raise

def prepare(iran):
    need(not CONFIG.exists(), "One standby per server. Use status to see pairing code or remove the previous setup.")
    role = "iran" if iran else "foreign"
    choices = sorted(x.stem for x in CFG.glob("awg*.meta") if meta(x.stem).get("ROLE") == role)
    need(choices, "Set up AWG on this host first")
    default = choices[0]
    if iran and (CFG / "lb.conf").exists():
        default = kv(CFG / "lb.conf")["LB_IFACES"].split()[0]
    print("Available:", " ".join(choices))
    name = iface(input("Main AWG interface [" + default + "]: ").strip() or default)
    need(name in choices, "Wrong interface or role")
    idx = number(meta(name)["IDX"], 0, 255)
    c = dict(role=role, idx=idx, master=name)
    prerequisites(iran)
    no_conflict(idx, iran)
    if iran:
        c.update(host=endpoint(name), mode="monitor", ssh=ssh_ports())
        g = group(c)
        c["nic"] = g["nic"]
        probe_port = input("Stable TCP service port for health checks [Enter = ICMP ping]: ").strip()
        c["probe"] = number(probe_port) if probe_port else 0
        if c["probe"]:
            allow_test(g, c["probe"])
        preflight(c, g)
    else:
        c["peerfp"], _pder = parse_ticket(input("Paste the NP5I2 code from Iran: "), idx)
        atomic(ETC / "peer.crt", ssl.DER_cert_to_PEM_cert(_pder))
        c["source"] = ipv4(input("Iran public egress IPv4 allowed to connect: ").strip())
        c["port"] = number(input("Dedicated unused FOREIGN TCP port [21194]: ").strip() or "21194", 1024)
        need(c["port"] not in ssh_ports(), "Choose a non-SSH TCP port")
        tcp_available(c["port"])
        print("Reserve TCP", c["port"], "only for this link. Local firewall rules restrict it to", c["source"])
        need(input("Start the listener? [y/N] ").strip().lower() == "y", "Cancelled")
    c["fp"] = identity(role)
    c["pub"] = pack_pub(ssl.PEM_cert_to_DER_cert((ETC / "local.crt").read_text()))
    if iran:
        atomic(CONFIG, c)
        print("Copy this public request to the FOREIGN host (17 > 2) over a trusted channel:")
    else:
        install(c)
        print("Allow TCP", c["port"], "from", c["source"], "in the provider firewall.")
        print("Copy this public response back to IRAN (17 > 3) over a trusted channel:")
    print(ticket(c))

def finish():
    c = read(CONFIG)
    need(c.get("role") == "iran" and not c.get("peerfp"), "Create or check the Iran request first")
    need(identity("iran") == c["fp"], "Local certificate changed")
    c["peerfp"], c["port"], _pder = parse_ticket(input("Paste NP5F2 response: "), c["idx"], c["fp"])
    atomic(ETC / "peer.crt", ssl.DER_cert_to_PEM_cert(_pder))
    prerequisites(True)
    no_conflict(c["idx"], True)
    preflight(c, group(c))
    install(c)
    print("MONITOR only. Wait for healthy probes, then use 17 > 5 for one test port.")

def remove():
    c = read(CONFIG)
    if not c:
        print("No managed hybrid setup.")
        return
    need(input("Delete the local hybrid services, pairing keys and settings? Type REMOVE: ").strip() == "REMOVE",
         "Cancelled")
    if c.get("peerfp"):
        iran = c["role"] == "iran"
        for name in ([WATCH, TCP] if iran else [TCP]):
            path = UNITS / name
            if path.exists():
                need(str(ETC / "agent.py") in path.read_text(), "Unrecognized unit " + name)
                cmd("systemctl", "disable", "--now", name, timeout=60)
                need(cmd("systemctl", "is-active", "--quiet", name, check=False).returncode != 0, "Service still active")
                path.unlink()
        if iran:
            with lock("route.lock"):
                clear_route()
        set_firewall(c, False)
        cmd("systemctl", "daemon-reload", timeout=30)
    for p in (STATE, CREDS, ETC / "agent-5.0.bak", ETC / "tcp.conf", ETC / "local.key", ETC / "local.crt", ETC / "peer.crt", ETC / "agent.py", CONFIG):
        p.unlink(missing_ok=True)
    print("Local hybrid removed. Original AWG settings and vnStat history retained.")

def menu(action):
    if action == "menu":
        print("""
  NETPLAS 5  |  TCP standby
  1  IRAN     Generate public pairing request
  2  FOREIGN  Set up TCP listener and print response
  3  IRAN     Pair and start monitoring
  4  Status, pairing code and traffic
  5  IRAN     Pilot one forwarded port on TCP for 120 s
  6  IRAN     Enable automatic failover
  7  IRAN     Return to monitor only (normal AWG)
  8  Telegram moved to 18 / remove legacy direct credentials
  9  Remove local hybrid only
  0  Exit""")
        action = input("Select [0-9]: ").strip()
    if action in ("0", ""):
        return
    with lock("menu.lock"):
        if action in ("1", "request"):
            prepare(True)
        elif action in ("2", "listen"):
            prepare(False)
        elif action in ("3", "pair"):
            finish()
        elif action in ("4", "status"):
            status()
        elif action in ("5", "pilot"):
            mode("pilot", number(input("Forwarded test port number: ").strip()))
        elif action in ("6", "auto"):
            mode("auto")
        elif action in ("7", "monitor"):
            mode("monitor")
        elif action in ("8", "telegram"):
            telegram()
        elif action in ("9", "remove"):
            remove()
        else:
            raise ValueError("Invalid hybrid action")

def self_test():
    """Offline checks use real OpenSSL identities and simulated route decisions."""
    global CFG, ETC
    total = 0
    def check(value, title):
        nonlocal total
        need(value, "FAILED: " + title)
        total += 1
        print("PASS", title)

    def rejected(fn, title):
        try:
            fn()
        except (ValueError, KeyError):
            check(True, title)
        else:
            check(False, title)

    p = Policy()
    check([p.advance(t, [], True) for t in (0, 5, 10)] == ["UDP", "UDP", "TCP"], "3 consecutive losses")
    check(all(p.advance(t, ["awg0"], True) == "TCP" for t in range(15, 75, 5)), "no early return")
    check(p.advance(75, ["awg0"], True) == "UDP", "60 s uninterrupted recovery")
    p = Policy()
    check(all(p.advance(t, ["awg1"] if t == 10 else [], True) == "UDP" for t in range(0, 25, 5)), "one healthy member resets group loss")
    check(p.advance(25, [], False) == "BLOCK", "both paths down")
    check(p.advance(30, [], True) == "TCP", "standby recovered first")
    check(p.advance(35, ["awg1"], False) == "UDP", "dead standby, emergency return")
    for t in (40, 45, 50):
        p.advance(t, [], True)
    check(all(p.advance(t, ["awg" + str(t % 2)], True) == "TCP" for t in range(55, 125, 5)), "flapping members do not fake stable recovery")
    check(p.advance(145, ["awg1"], True) == "TCP", "missed rounds reset stability")
    check(p.advance(150, [], False) == "BLOCK", "loss of backup while primary down")
    check(p.advance(155, ["awg0"], False) == "UDP", "primary recovered first")
    q = Policy()
    for t in (0, 5, 60):
        q.advance(t, [], True)
    check(q.path == "UDP", "stale failure samples ignored")
    c = dict(mode="pilot", test=25000, boot="A", until=120)
    check(decision(c, p, {DEV: 1}, 10, "A") == "PILOT", "single port trial")
    check(decision(c, p, {DEV: None}, 15, "A") == "CANCELLED", "dead standby cancels trial")
    check(current_mode(c, 120, "A") == current_mode(c, 10, "B") == "monitor", "trial expires and cannot survive reboot")
    check(decision({"mode":"monitor"}, p, {DEV:1}, 300, "A") == "MONITOR", "monitor never steers")
    check(healthy({"awg0":0.0, DEV:None}) == (["awg0"], False), "zero latency counts as success")
    check(ports("20:22,23,22,80") == [(20, 23), (80, 80)], "range merging")
    for item in ["0", "66:23", "65536", "22;drop", "-22", "1,,2"]:
        rejected(lambda: ports(item), "reject malformed port " + item)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        CFG = root / "cfg"
        CFG.mkdir()
        def fixture(n, addr, pool):
            (CFG / ("awg%d.meta" % n)).write_text(f"ROLE=iran\nIDX={n}\nNIC=eth0\nPORTS={pool}\nPEER_ADDR=10.0.{n}.1\nKEEP_TCP_PORTS=22,80,443\nFWD_MODE=selective\nFWD_PORTS=20000:27000,8443\n")
            (CFG / ("awg%d.conf" % n)).write_text(f"[Peer]\nEndpoint = {addr}:33787\n")
        host = "198.51.100.2"
        fixture(0, host, "21234,23111")
        iran = dict(master="awg0", nic="eth0", idx=0, role="iran", host=host, ssh=[22222], port=41194)
        check(group(iran)["routes"] == {"awg0":"10.0.0.1"}, "single AWG")
        fixture(100, host, "25100,25101")
        rejected(lambda: group(iran), "ambiguous group refused")
        (CFG / "lb.conf").write_text('LB_IFACES="awg0 awg100"\n')
        g = group(iran)
        check(g["routes"].get("awg100") == "10.0.100.1" and len(g["reserved"]) == 4, "parallel AWG and all rotation pools")
        fixture(100, "192.0.2.3", "25100")
        rejected(lambda: group(iran), "unrelated foreign endpoint refused")
        rejected(lambda: allow_test(g, 22222), "SSH excluded")
        rejected(lambda: allow_test(g, 25101), "rotation pool excluded")
        rejected(lambda: allow_test(g, 19999), "outside selective forwarding")
        test = nft_rules(iran, g, "TCP", 25000)
        check(test.count("dport { 25000 }") == 2 and "20000-27000" not in test, "pilot isolated to one TCP/UDP port")
        auto = nft_rules(iran, g, "TCP")
        check("tcp dport { 22, 80, 443, 22222 } return" in auto and "25101 } return" in auto, "KEEP and UDP reservations")
        check("20000-27000" in auto and auto.count("dnat to 10.245.0.1") == 2, "selective forwarding preserves ports")
        check("priority -101" in auto and "timeout 25s" in auto and "flush ruleset" not in auto, "leased, scoped NAT")
        check(nft_rules(iran, g, "BLOCK").count("counter drop") == 2, "outage guard for new flows")
        rejected(lambda: nft_rules(iran, dict(g, nic='x";'), "TCP"), "malformed NIC refused")
        foreign = dict(role="foreign", idx=0, port=41194, source="192.0.2.44")
        for c in (iran, foreign):
            ETC = root / c["role"]
            ETC.mkdir()
            c["fp"] = identity(c["role"])
            c["pub"] = pack_pub(ssl.PEM_cert_to_DER_cert((ETC / "local.crt").read_text()))
            check(identity(c["role"]) == c["fp"] and len(c["fp"]) == 64, c["role"] + " stable real certificate")
            check((ETC / "local.key").stat().st_mode & 0o777 == 0o600, c["role"] + " private key permissions")
            purpose = "sslclient" if c is iran else "sslserver"
            cert = ETC / "local.crt"
            check(cmd("openssl", "verify", "-purpose", purpose, "-CAfile", cert, cert).returncode == 0, purpose + " usage")
        foreign["peerfp"], _ = parse_ticket(ticket(iran), 0)
        iran["peerfp"], prt, _ = parse_ticket(ticket(foreign), 0, iran["fp"])
        check(iran["peerfp"] == foreign["fp"] and prt == 41194, "mutual fingerprint pairing")
        rejected(lambda: parse_ticket(ticket(foreign), 0, "A"*64), "unrelated response refused")
        rejected(lambda: parse_ticket(ticket(iran), 1), "wrong AWG index refused")
        rejected(lambda: parse_ticket(ticket(iran) + "\nup /tmp/no", 0), "malformed request refused")
        check("tcp4-client" in ovpn(iran) and "tcp4-server" in ovpn(foreign) and "dh none" in ovpn(foreign), "TCP OpenVPN roles")
        pin_kw = "peer-fingerprint" if openvpn_is_26() else "ca "
        check(all(pin_kw in ovpn(v) and "remote-cert-tls" in ovpn(v) and "PRIVATE" not in ticket(v) for v in (iran, foreign)), "local keys, peer pinning and roles")
        check(any("SNAT" in r and "10.245.0.2" in r for _, _, r in firewall(iran)), "scoped SNAT")
        check(any(foreign["source"] in r and "ACCEPT" in r for _, _, r in firewall(foreign)), "restricted listener")
        check(len(units(True, "/usr/sbin/openvpn")) == 2 and len(units(False, "/usr/sbin/openvpn")) == 1, "systemd roles")
        check("ExecStopPost=" in units(True, "/usr/sbin/openvpn")[WATCH], "cleanup on stop")
    print(f"PASS {total}/{total} offline checks. Network, provider, Telegram and 3x-ui are not tested here.")

def lab_test():
    require = ("unshare", "nsenter", "openvpn", "openssl", "ip", "iptables", "nft", "ping")
    missing = [v for v in require if not shutil.which(v)]
    need(not missing, "Lab dependencies missing: " + " ".join(missing))
    need(Path("/dev/net/tun").is_char_device(), "Lab requires /dev/net/tun")
    # Start a separate network namespace before creating ANY interfaces or rules.
    sp.run(["unshare", "--net", "--", sys.executable, "-I", "-u", __file__, "_isolated_lab"], check=True)

def isolated_lab():
    global ETC, RUN
    ns = "/proc/self/ns/net"
    need(not os.path.samefile(ns, f"/proc/{os.getppid()}/ns/net"), "Lab namespace is not isolated")
    need(not os.path.samefile(ns, "/proc/1/ns/net"), "Lab must not run in the host network")
    need([v["ifname"] for v in json.loads(cmd("ip", "-j", "link").stdout)] == ["lo"], "Lab must start empty")
    def stop(p):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        root = Path(work)
        RUN = root
        def start(*args, log=None):
            p = sp.Popen(args, stdin=sp.DEVNULL, stdout=log or sp.DEVNULL, stderr=sp.STDOUT)
            stack.callback(stop, p)
            return p
        def new_namespace():
            p = start("unshare", "--net", "--", "sleep", "180")
            for _ in range(50):
                if p.poll() is not None:
                    break
                if not os.path.samefile(ns, f"/proc/{p.pid}/ns/net"):
                    prefix = ["nsenter", "-t", str(p.pid), "-n", "--"]
                    cmd(*prefix, "ip", "link", "set", "lo", "up")
                    return p.pid, prefix
                time.sleep(0.03)
            raise RuntimeError("Cannot create child network namespace")
        def link(local, remote, net, ns_info):
            pid, pre = ns_info
            cmd("ip", "link", "add", local, "type", "veth", "peer", "name", remote)
            cmd("ip", "link", "set", remote, "netns", pid)
            for args, dev, last in (([], local, "2"), (pre, remote, "1")):
                cmd(*args, "ip", "addr", "add", net + last + "/30", "dev", dev)
                cmd(*args, "ip", "link", "set", dev, "up")
        cmd("ip", "link", "set", "lo", "up")
        fr, user = new_namespace(), new_namespace()
        link("wan0", "client0", "192.0.2.", user)
        link("transit0", "uplink0", "198.51.100.", fr)
        link("awg0", "primary0", "10.0.0.", fr)
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        i = dict(role="iran", host="198.51.100.1", port=41194, idx=0, nic="wan0")
        f = dict(role="foreign", source="198.51.100.2", port=41194, idx=0)
        g = dict(nic="wan0", forward=ports("25000:25001"), keep=ports("22,80,443"), reserved=[21999])
        for c in (i, f):
            ETC = root / c["role"]
            ETC.mkdir()
            c["fp"] = identity(c["role"])
        i["peerfp"], f["peerfp"] = f["fp"], i["fp"]
        atomic(root / "iran" / "peer.crt", (root / "foreign" / "local.crt").read_text())
        atomic(root / "foreign" / "peer.crt", (root / "iran" / "local.crt").read_text())
        preflight(i, g)
        cmd("iptables", "-P", "FORWARD", "DROP")
        for rule in ("-t nat -A PREROUTING -i wan0 -p tcp --dport 25000:25001 -j DNAT --to-destination 10.0.0.1",
                     "-t nat -A PREROUTING -i wan0 -p udp --dport 25000:25001 -j DNAT --to-destination 10.0.0.1",
                     "-t nat -A POSTROUTING -o awg0 -j SNAT --to-source 10.0.0.2",
                     "-A FORWARD -i awg0 -j ACCEPT", "-A FORWARD -o awg0 -j ACCEPT"):
            cmd("iptables", *rule.split())
        set_firewall(i, True)
        set_firewall(i, True)
        for t, chain, rule in reversed(firewall(f)):
            cmd(*fr[1], "iptables", "-t", t, "-I", chain, "1", *rule)
        for c, args in ((f, fr[1]), (i, [])):
            ETC = root / c["role"]
            atomic(ETC / "test.conf", ovpn(c))
            log = stack.enter_context((ETC / "vpn.log").open("w"))
            start(*args, "openvpn", "--config", str(ETC / "test.conf"), log=log)
            time.sleep(0.5)
        for _ in range(25):
            if probe(DEV, "10.245.0.1", 0) is not None:
                break
            time.sleep(0.5)
        else:
            for role in ("iran", "foreign"):
                print((root / role / "vpn.log").read_text()[-1400:])
            raise RuntimeError("Lab OpenVPN link failed")
        print("PASS isolated OpenVPN handshake + tunnel ping")
        service = """import socket,selectors
sel=selectors.DefaultSelector()
for ip in ('10.0.0.1','10.245.0.1'):
 for port in (25000,25001):
  for udp in (False,True):
   s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
   s.bind((ip,port))
   if not udp: s.listen()
   sel.register(s,selectors.EVENT_READ,(ip.encode(),udp))
while True:
 for key,mask in sel.select():
  s=key.fileobj
  payload,udp=key.data
  if udp:
   _,a=s.recvfrom(1024)
   s.sendto(payload,a)
  else:
   k,_=s.accept()
   with k: k.sendall(payload)
"""
        start(*fr[1], sys.executable, "-I", "-c", service)
        time.sleep(0.4)
        client = """import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[1]=='udp' else socket.SOCK_STREAM)
s.settimeout(1.5)
try:
 s.connect(('192.0.2.2',int(sys.argv[2])))
 if sys.argv[1]=='udp': s.send(b'probe')
 print(s.recv(128).decode())
except socket.timeout: print('BLOCK')
"""
        def expect(port, wanted):
            for proto in ("tcp", "udp"):
                got = cmd(*user[1], sys.executable, "-I", "-c", client, proto, port).stdout.strip()
                need(got == wanted, f"Lab {proto}/{port}: wanted {wanted}, got {got}")
            print(f"PASS TCP + UDP on {port} -> {wanted}")
        expect(25000, "10.0.0.1")
        cmd("nft", "-f", "-", data=nft_rules(i, g, "TCP", 25000))
        expect(25000, "10.245.0.1")
        expect(25001, "10.0.0.1")
        last = apply(i, g, "TCP", "PILOT", MONO())
        apply(i, g, "TCP", "TCP", MONO(), last)
        expect(25001, "10.245.0.1")
        cmd("nft", "-f", "-", data=nft_rules(i, g, "BLOCK"))
        expect(25000, "BLOCK")
        cmd("nft", "-f", "-", data=nft_rules(i, g, "TCP", lease=3))
        expect(25000, "10.245.0.1")
        time.sleep(3.2)
        expect(25000, "10.0.0.1")
        clear_route()
        set_firewall(i, False)
        need("netplas5-tcp" not in cmd("iptables", "-S").stdout, "Lab firewall cleanup failed")
        print("PASS isolated network lab. Primary is a veth stand-in for AWG. No 3x-ui or external servers used.")

# ---- Option 18: separate, optional operator bot and outbound Iran reports ----
import base64
import collections
import datetime
import secrets
import hashlib

ADMIN = Path("/etc/netplas-operator")
PARAMS = ADMIN / "config.json"
PROGRAM = Path("/usr/local/lib/netplas-operator/service.py")
BOT = "netplas-bot.service"
LINK = "netplas-link.service"
LEDGER = Path("/var/lib/netplas-bot")
LINKRUN = Path("/run/netplas-link")
OLD5 = "040aa0b5c67784880267c6aaeb8be7b0e1b128b03b38e2441ce9e132ef078ee6"
SNI = "operator.netplas.invalid"
ACTIONS = {"maint":"انتقال موقت به TCP برای ۵ دقیقه", "monitor":"بازگشت به مسیر اصلی و فقط پایش", "auto":"سوییچ خودکار",
           "pilot":"تست تک‌پورت برای ۱۲۰ ثانیه", "fast":"حساسیت بالا، ۲ خطا و ۳۰ ثانیه پایداری",
           "standard":"پیش‌فرض، ۳ خطا و ۶۰ ثانیه پایداری", "slow":"حساسیت کم، ۵ خطا و ۱۲۰ ثانیه پایداری",
           "restart":"راه‌اندازی مجدد تونل اصلی ایران"}
PROFILES = {"fast":(2,30), "standard":(3,60), "slow":(5,120)}
LABELS = {"MAINT":"🛠 زاپاس موقت برای نگهداری","UDP":"🟢 مسیر اصلی UDP","TCP":"🟠 اتصال‌های جدید روی TCP","MONITOR":"👁 فقط پایش",
          "BLOCK":"🔴 هر دو مسیر قطع، توقف اتصال‌های جدید", "PILOT":"🧪 تست تک‌پورت",
          "CANCELLED":"تست لغو شد","ERROR":"❗خطای پایشگر", "STALE":"⚠️ گزارش پایشگر قدیمی یا متوقف",
          "AWG":"تونل AWG بدون زاپاس", "UNKNOWN":"وضعیت نامشخص"}
MENU = [[("📡 وضعیت زنده","home"),("📊 مصرف","usage")],
        [("🖥 هر دو سرور","system"),("🌐 تونل‌ها","tunnels")],
        [("⚙️ مدیریت تونل","manage"),("🔔 اعلان‌ها","alerts")],
        [("📋 رخدادها","history"),("راهنما","help")]]
BACK = [[("‹ منوی اصلی","home")]]
PERSIAN_TZ = datetime.timezone(datetime.timedelta(hours=3, minutes=30))

def stamp():
    return datetime.datetime.now(PERSIAN_TZ).strftime("%m/%d %H:%M:%S")

def clean_id(n):
    need(re.fullmatch(r"[1-9][0-9]{3,15}",str(n)), "Expected a positive numeric Telegram user ID")
    return int(n)

def clean_token(t):
    need(re.fullmatch(r"[0-9]{5,16}:[A-Za-z0-9_-]{20,128}",t), "Invalid BotFather token format")
    return t

def issue(folder, side):
    # A separate identity for the operator channel, never an AWG or OpenVPN key.
    name = SNI if side=="foreign" else "reporter.netplas.invalid"
    usage = "serverAuth" if side=="foreign" else "clientAuth"
    key, cert = folder/"local.key",folder/"local.crt"
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        k, t = Path(temp)/"k",Path(temp)/"c"
        cmd("openssl","req","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-x509","-sha256","-days","730","-nodes","-subj","/CN="+name,
            "-addext","subjectAltName=DNS:"+name,"-addext","basicConstraints=critical,CA:FALSE",
            "-addext","keyUsage=critical,digitalSignature","-addext","extendedKeyUsage="+usage,
            "-out",t,"-keyout",k)
        atomic(key,k.read_text())
        atomic(cert,t.read_text())
    return ssl.PEM_cert_to_DER_cert(cert.read_text())

def pack_pub(der):
    return base64.urlsafe_b64encode(der).decode("ascii").rstrip("=")

def unpack_pub(s):
    need(re.fullmatch(r"[A-Za-z0-9_-]{250,1800}",s), "Malformed public certificate")
    der=base64.b64decode(s+"="*(-len(s)%4),altchars=b"-_",validate=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
    return der

def pairing(c):
    public=c["public"]
    if c["side"]=="iran":
        return f"NPIR1.{c['idx']}.{public}"
    return f"NPFR1.{c['idx']}.{c['request']}.{c['port']}.{public}"

def request_info(ticket):
    parts=ticket.strip().split(".")
    need(len(parts)==3 and parts[0]=="NPIR1","Expected Iran NPIR1 request")
    return number(parts[1],0,255),unpack_pub(parts[2])

def response_info(ticket,c):
    v=ticket.strip().split(".")
    need(len(v)==5 and v[0]=="NPFR1" and number(v[1],0,255)==c["idx"],"Wrong response or AWG index")
    need(v[2]==hashlib.sha256(unpack_pub(c["public"])).hexdigest(),"Reply belongs to another request")
    return number(v[3],1024),unpack_pub(v[4])

def secure_context(folder, server):
    peer=(folder/"peer.crt").read_text()
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(folder/"local.crt"),str(folder/"local.key"))
    ctx.load_verify_locations(cadata=peer)
    ctx.verify_mode=ssl.CERT_REQUIRED
    return ctx,ssl.PEM_cert_to_DER_cert(peer)

def exchange(sock, msg):
    blob=json.dumps(msg,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
    need(len(blob)<=16384,"Report too large")
    sock.sendall(blob+b"\n")

def receive(sock):
    with sock.makefile("rb") as f:
        line=f.readline(16386)
    need(line.endswith(b"\n") and len(line)<=16385,"Invalid frame")
    obj=json.loads(line)
    need(isinstance(obj,dict),"Invalid JSON record")
    return obj

def push(addr, secure, msg):
    ctx, expected=secure
    with socket.create_connection(addr,timeout=3.0) as raw:
        with ctx.wrap_socket(raw,server_hostname=SNI) as wire:
            need(wire.getpeercert(binary_form=True)==expected,"Server certificate changed")
            exchange(wire,msg)
            answer=receive(wire)
            need(answer.get("nonce")==msg["nonce"],"Mismatched reply")
            return answer

def handle_report(raw, addr, allowed, secure, callback):
    need(addr[0]==allowed, "Unexpected source address")
    ctx, expected=secure
    raw.settimeout(3.0)
    with ctx.wrap_socket(raw,server_side=True) as wire:
        need(wire.getpeercert(binary_form=True)==expected,"Unexpected client certificate")
        report=receive(wire)
        need(re.fullmatch("[0-9a-f]{32}",report.get("nonce","")),"Missing nonce")
        reply={"nonce": report["nonce"],"job": callback(report)}
        exchange(wire,reply)

def read_cpu():
    v=[int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    return sum(v),v[3]+v[4]

def read_ram():
    vals={k:int(v.split()[0]) for k,v in (line.split(":",1) for line in Path("/proc/meminfo").read_text().splitlines()) if k in ("MemTotal","MemAvailable")}
    return round(100*(1-vals["MemAvailable"]/vals["MemTotal"]))

def vn_total(name):
    if not shutil.which("vnstat"):
        return None
    try:
        cols=cmd("vnstat","--oneline","b","-i",name,timeout=2,check=False).stdout.strip().split(";")
        if len(cols)>=11 and cols[1]==name:
            return [int(cols[j]) for j in (3,4,10)]
    except (ValueError,OSError,sp.SubprocessError):
        pass
    return None

class Stats:
    def __init__(self):
        self.last_cpu=None
        self.bytes={}
        self.last_vn=-120
        self.totals={}
    def sample(self,names):
        now=MONO()
        d={"cpu":None,"ram":None,"disk":None,"net":{}}
        try:
            a,b=read_cpu()
            if self.last_cpu and a>self.last_cpu[0]:
                d["cpu"]=max(0,min(100,round(100*(1-(b-self.last_cpu[1])/(a-self.last_cpu[0])))))
            self.last_cpu=(a,b)
            d["ram"]=read_ram()
            disk=shutil.disk_usage("/")
            d["disk"]=round(100*disk.used/disk.total)
        except (OSError,ValueError,KeyError,IndexError,ZeroDivisionError):
            pass
        if now-self.last_vn>=90:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                self.totals=dict(zip(names,pool.map(vn_total,names)))
            self.last_vn=now
        for n in names:
            if not re.fullmatch(r"(?:awg[0-9]{1,3}|nptcp0)",n):
                continue
            root=Path("/sys/class/net")/n
            entry={"up":False,"daily":self.totals.get(n)}
            try:
                rx,tx=(int((root/"statistics"/(v+"_bytes")).read_text()) for v in ("rx","tx"))
                flags=int((root/"flags").read_text().strip(),16)
                entry.update(up=bool(flags & 1), rx=rx,tx=tx)
                old=self.bytes.get(n)
                if old and now>old[0]:
                    entry["mbps"]=round((max(0,rx-old[1])+max(0,tx-old[2]))*8/(now-old[0])/1000000,2)
                self.bytes[n]=(now,rx,tx)
            except (OSError,ValueError):
                self.bytes.pop(n,None)
            d["net"][n]=entry
        return d

def selected(c):
    m=meta(iface(c["master"]))
    need(m["ROLE"]=="iran" and number(m["IDX"],0,255)==c["idx"] and endpoint(c["master"])==c["host"],"AWG changed")
    return m

def route_info(c):
    base=selected(c)
    hybrid=read(CONFIG)
    watchable=bool(hybrid.get("role")=="iran" and hybrid.get("master")==c["master"] and
                   hybrid.get("peerfp") and hybrid.get("host")==c["host"] and hybrid.get("idx")==c["idx"])
    details={"master":c["master"],"controls":bool(c["write"]),"pilot":c["pilot"],"hybrid":watchable,
             "port":number(kv(CFG/(c["master"]+".conf"))["ListenPort"]),"mtu":int(base.get("MTU") or 0),
             "forward": base.get("FWD_PORTS") if base.get("FWD_MODE")=="selective" else "all",
             "keep":base.get("KEEP_TCP_PORTS",""),"actions":[]}
    if watchable:
        s=read(STATE)
        fresh=-1 <= time.time()-s.get("at",0) <= 16
        details.update(path=s.get("path","UNKNOWN") if fresh else "STALE", ms=s.get("ms",{}) if fresh else {},
                       loss=s.get("failures",0), recovery=s.get("recovery_s",0),
                       mode=hybrid["mode"],profile=hybrid.get("profile","standard"),probe=hybrid.get("probe",0),
                       advanced=fresh and s.get("operator")==51)
        if c["write"]:
            details["actions"].append("monitor")
            if fresh and details["path"] not in ("ERROR","STALE"):
                details["actions"].append("auto")
                if c["pilot"] and hybrid["mode"]=="monitor":
                    details["actions"].append("pilot")
                if details["advanced"] and hybrid["mode"]!="pilot":
                    details["actions"].extend(PROFILES)
                    if hybrid["mode"]=="auto" and s["path"]=="UDP" and details["ms"].get(DEV) is not None:
                        details["actions"].append("maint")
    else:
        routes={c["master"]:peer(c["master"],base)}
        lb=CFG/"lb.conf"
        if lb.is_file():
            lst=kv(lb)["LB_IFACES"].split()
            if c["master"] in lst:
                for n in lst[:8]:
                    if endpoint(n)==c["host"]:
                        routes[n]=peer(n,meta(n))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            jobs={n:pool.submit(probe,n,t,0) for n,t in routes.items()}
            checks={n:r.result() for n,r in jobs.items()}
        details.update(path="AWG",mode="AWG",ms=checks)
    if c["write"] and c.get("can_restart"):
        details["actions"].append("restart")
    return details

def change_profile(name):
    need(name in PROFILES,"Invalid profile")
    with lock("route.lock"):
        hybrid=read(CONFIG)
        need(hybrid.get("role")=="iran" and hybrid["mode"] in ("monitor","auto"),"Finish the pilot first")
        need(read(STATE).get("operator")==51, "Update the monitor first")
        hybrid["profile"]=name
        atomic(CONFIG,hybrid)

def maintenance():
    c=read(CONFIG)
    need(c.get("mode")=="auto" and c.get("role")=="iran","Only available in auto mode")
    g=group(c)
    preflight(c,g)
    good,backup=healthy(measure(c,g))
    need(good and backup,"Both paths must be healthy")
    with lock("route.lock"):
        need(read(CONFIG)==c and read(STATE).get("operator")==51,"Recheck settings")
        c.update(manual_boot=BOOT.read_text().strip(), manual_end=MONO()+300)
        atomic(CONFIG,c)

def restart_one(c):
    need(c.get("can_restart"),"Restarts disabled")
    selected(c)
    name=iface(c["master"])
    unit="awg-quick@"+name+".service"
    need(cmd("systemctl","is-enabled","--quiet",unit,check=False).returncode==0,"Not a managed interface")
    stampfile=LINKRUN/"restart"
    now=MONO()
    need(now-read(stampfile).get("when",-300)>=180,"Cooldown")
    with Path("/run/awg-rotate-"+name+".lock").open("a") as f:
        fcntl.flock(f,fcntl.LOCK_EX | fcntl.LOCK_NB)
        atomic(stampfile,{"when":now})
        cmd("systemctl","restart",unit,timeout=22)
        cmd("systemctl","is-active","--quiet",unit)
    return "restarted"

def run_action(c, name):
    need(c.get("write") is True and name in ACTIONS,"Command forbidden")
    # No user-supplied shell, paths, services, addresses or port numbers.
    with (RUN/"menu.lock").open("a") as admin_lock:
        fcntl.flock(admin_lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        current=read(PARAMS)
        need(current==c,"Local policy changed")
        info=route_info(c)
        need(name in info["actions"],"Action unavailable")
        if name=="restart":
            return restart_one(c)
        if name=="maint":
            maintenance()
            return "saved"
        if name in PROFILES:
            change_profile(name)
            return "saved"
        if name=="monitor" and info["mode"]=="auto":
            need(any(v is not None for n,v in info["ms"].items() if n!=DEV),"No working primary")
        mode(name,c["pilot"] if name=="pilot" else 0,confirmed=True)
        return "saved"

def touch_report(folder):
    # Local proof of an authenticated exchange, never a saved token or command.
    try:
        (folder/"last-report").touch(mode=0o600)
    except OSError:
        pass

def link_loop(folder):
    ctx=secure_context(folder,False)
    stats=Stats()
    last_error=-90
    last=None
    seen=collections.deque(maxlen=64)
    while True:
        t=MONO()
        try:
            c=read(PARAMS)
            need(c["side"]=="iran","Wrong role")
            try:
                info=route_info(c)
            except Exception:
                info={"master":c["master"],"ms":{},"path":"ERROR","actions":[],"mode":"unknown","controls":False}
            names=list(dict.fromkeys([c["master"],*info["ms"]]))[:9]
            frame={"nonce":secrets.token_hex(16),"info":info,"system":stats.sample(names),"ack":last}
            sent=MONO()
            job=push((c["host"],c["port"]),ctx,frame).get("job")
            touch_report(LINKRUN)
            if last_error>=0:
                print("Authenticated report link restored",flush=True)
                last_error=-90
            if job:
                jid=job.get("id","")
                act=job.get("action","")
                need(re.fullmatch(r"[0-9a-f]{24}",jid) and act in ACTIONS,"Invalid request")
                if jid not in seen and MONO()-sent<5:
                    seen.append(jid)
                    try:
                        result=run_action(c,act)
                    except Exception as exc:
                        print("Rejected or failed:",act,type(exc).__name__,flush=True)
                        result="failed"
                    last={"id":jid,"result":result}
                    print("Operator action",act,result,flush=True)
                    continue
        except Exception as exc:
            if t-last_error>=60:
                print("Cannot report to operator:",type(exc).__name__,flush=True)
                last_error=t
        time.sleep(max(.1,t+5-MONO()))

def human(n):
    if not isinstance(n,(int,float)) or n<0:
        return "—"
    for unit in ("B","KiB","MiB","GiB","TiB","PiB"):
        if n<1024 or unit=="PiB":
            return f"{n:.1f} {unit}"
        n/=1024

def fa_host(d):
    return "   ·   ".join(f"{key} {d.get(k)}%" if d.get(k) is not None else key+" —" for k,key in (("cpu","CPU"),("ram","RAM"),("disk","دیسک")))

def keyboard(rows):
    return {"inline_keyboard":[[{"text":t,"callback_data":k} for t,k in row] for row in rows]}

def tg(token,method,**payload):
    timeout=payload.get("timeout",0)+9
    con=http.client.HTTPSConnection("api.telegram.org",timeout=timeout,context=ssl.create_default_context())
    try:
        con.request("POST","/bot"+token+"/"+method,json.dumps(payload).encode(),{"Content-Type":"application/json"})
        response=con.getresponse()
        obj=json.loads(response.read(2*1024*1024))
        if response.status!=200 or not obj.get("ok"):
            raise RuntimeError("Telegram API status "+str(response.status))
        return obj["result"]
    finally:
        con.close()

def route_ok(ms):
    awg=[v for n,v in ms.items() if re.fullmatch(r"awg[0-9]{1,3}",n)]
    return any(v is not None for v in awg), ms.get(DEV) is not None

class Operator:
    def __init__(self,c,folder):
        self.c=c
        self.admin=clean_id(c["admin"])
        self.file=folder/"events.json"
        saved=read(self.file)
        self.log=collections.deque(saved.get("log",[]),maxlen=40)
        self.mute=saved.get("mute",0)
        self.out=queue.Queue(64)
        self.guard=threading.RLock()
        self.pending=self.job=self.latest=self.received=None
        self.began=MONO()
        self.lost=False
        self.problems={}
        self.local={}
        # Telegram may pick a new random update id after an extended idle period.
        self.offset=saved.get("offset") if time.time()-saved.get("updated",0)<6*86400 else None
        self.updated=saved.get("updated",0)
        self.alert_path=None
        self.threshold=saved.get("threshold",90)
        self.logname="نت‌پلاس | "+c["title"]
    def store(self):
        atomic(self.file,{"log":list(self.log),"mute":self.mute,"threshold":self.threshold,"offset":self.offset,"updated":self.updated})
    def note(self,text,alert=True,force=False):
        msg=stamp()+"  "+text
        self.log.append(msg)
        self.store()
        if alert and (force or time.time()>=self.mute):
            try:
                self.out.put_nowait(self.logname+"\n"+msg)
            except queue.Full:
                print("Notification buffer full",flush=True)
    def online(self):
        return self.received is not None and MONO()-self.received<30
    def issue(self,key,bad,after,down,up):
        count,alerted=self.problems.get(key,(0,False))
        count=count+1 if bad else 0
        if count>=after and not alerted:
            self.note(down)
            alerted=True
        elif not bad and alerted:
            self.note(up)
            alerted=False
        self.problems[key]=(count,alerted)
    def check_resources(self,d,site):
        for metric,name in (("cpu","پردازنده"),("ram","حافظه"),("disk","دیسک")):
            value=d.get(metric)
            if value is not None:
                key=site+metric
                margin=5 if self.problems.get(key,(0,False))[1] else 0
                self.issue(key,value>=self.threshold-margin,3,f"⚠️ مصرف {name} {site} به {value}٪ رسید",
                           f"🟢 مصرف {name} {site} کاهش یافت")
    def report(self,frame):
        with self.guard:
            info=frame["info"]
            ms=info["ms"]
            need(isinstance(ms,dict) and len(ms)<=9 and info.get("path") in LABELS,"Invalid report")
            need(all(re.fullmatch(r"awg[0-9]{1,3}|nptcp0",x) and (y is None or type(y) in (int,float)) for x,y in ms.items()),"Invalid measurement")
            need(isinstance(info["actions"],list) and all(x in ACTIONS for x in info["actions"]),"Unknown action")
            now=MONO()
            if self.lost:
                self.note("🟢 ارتباط پایش ایران دوباره برقرار شد")
            if self.received is None and not self.lost:
                self.note("✅ اولین گزارش ایران دریافت شد")
            self.received,self.lost,self.latest=now,False,frame
            touch_report(self.file.parent)
            path=info["path"]
            if self.alert_path!=path:
                previous=self.alert_path
                self.alert_path=path
                if previous or path not in ("UDP","AWG","MONITOR"):
                    self.note("تغییر وضعیت\n"+(LABELS[previous]+" ← " if previous else "")+LABELS[path])
            if ms:
                primary,tcp=route_ok(ms)
                self.issue("awg",not primary,3,"🔴 هیچ‌کدام از تونل‌های اصلی پاسخ نمی‌دهد","🟢 مسیر اصلی دوباره پاسخ می‌دهد")
                if DEV in ms:
                    self.issue("tcp",not tcp,3,"🟠 سه بررسی ناموفق زاپاس TCP","🟢 زاپاس TCP بازیابی شد")
            self.check_resources(frame["system"],"ایران")
            ack=frame.get("ack") or {}
            job=self.job
            if job and job["sent"] and ack.get("id")==job["id"]:
                result={"saved":"✅ تنظیم در ایران ثبت شد. وضعیت زنده را بررسی کن.",
                        "restarted":"✅ سرویس راه‌اندازی مجدد شد. پاسخ مسیر را بررسی کن."}.get(ack.get("result"),
                        "❌ درخواست رد شد یا اجرا نشد. وضعیت و لاگ سرویس ایران را بررسی کن.")
                self.note(ACTIONS[job["action"]]+"\n"+result,force=True)
                self.job=None
            self.expire()
            if self.job and not self.job["sent"]:
                j=self.job
                if j["action"] not in info["actions"] or self.signature()!=j["sig"]:
                    self.note("عملیات لغو شد، وضعیت یا مجوز ایران تغییر کرده است.",force=True)
                    self.job=None
                    return None
                j["sent"]=True
                j["until"]=now+45
                return {"id":j["id"],"action":j["action"]}
        return None
    def expire(self):
        now=MONO()
        if self.pending and now>=self.pending["until"]:
            self.pending=None
        if self.job and now>=self.job["until"]:
            self.note("⚠️ نتیجهٔ اجرا مشخص نیست. وضعیت زنده را بررسی کن." if self.job["sent"] else
                      "درخواست پیش از تحویل منقضی شد.",force=True)
            self.job=None
    def tick(self):
        with self.guard:
            self.expire()
            if not self.lost and MONO()-(self.received if self.received is not None else self.began)>=30:
                self.lost=True
                self.pending=None
                self.note("🔴 ۳۰ ثانیه است از ایران گزارشی نرسیده. سرور، ارتباط بین دو سمت یا سرویس گزارش‌گیری را بررسی کن.")
    def signature(self):
        i=self.latest["info"]
        return tuple(str(i.get(k)) for k in ("master","mode","path","profile","pilot","keep","forward","probe"))
    def authorized(self,update):
        q=update.get("callback_query")
        m=q.get("message",{}) if q else update.get("message",{})
        sender=(q or m).get("from",{})
        chat=m.get("chat",{})
        return (chat.get("type")=="private" and sender.get("id")==chat.get("id")==self.admin
                and not sender.get("is_bot") and "via_bot" not in m)
    def screen(self,key):
        with self.guard:
            self.expire()
            body,rows=self.view(key)
            return self.logname+"\n\n"+body[:3650],keyboard(rows)
    def view(self,key):
        i=self.latest["info"] if self.latest else {}
        ms=i.get("ms",{})
        age=round(MONO()-self.received) if self.received is not None else None
        link=("🟢 ایران متصل" if self.online() else "🔴 گزارش ایران در دسترس نیست")
        link+=f"  ·  {age} ثانیه پیش" if age is not None else ""
        stale="" if self.online() else "⚠️ گزارش ایران تازه نیست\n"
        if key=="home":
            lines=[link]
            if i:
                lines += [stale+LABELS[i["path"]], "حالت تنظیم‌شده   "+i["mode"]]
                if ms:
                    primary,tcp=route_ok(ms)
                    lines.append(("🟢" if primary else "🔴")+" مسیر اصلی  ·  "+str(sum(x is not None for n,x in ms.items() if n!=DEV))+" تونل پاسخ‌گو")
                    if DEV in ms:
                        lines.append(("🟢" if tcp else "🔴")+" مسیر زاپاس TCP")
                if i.get("hybrid"):
                    lines.append(f"خطاهای پیاپی {i.get('loss',0)}  ·  پایداری {i.get('recovery',0)} ثانیه")
                lines.append("🔐 مدیریت فعال" if i.get("controls") else "🔒 فقط مشاهده")
            if self.job:
                lines.append("⏳ منتظر نتیجهٔ درخواست")
            if self.mute>time.time():
                lines.append("🔕 اعلان‌ها موقتاً بی‌صدا هستند")
            lines+=["","زمان تهران   "+stamp()]
            return "\n".join(lines),MENU
        if key=="history":
            return "📋 آخرین رخدادها به وقت تهران\n"+"\n".join(reversed(list(self.log)[-14:])),BACK
        if key=="help":
            return ("راهنمای مدیریت\n\nگزارش ایران هر ۵ ثانیه می‌رسد. عدد زمان پاسخ از سمت ایران اندازه‌گیری می‌شود.\n"
                    "دکمهٔ وضعیت زنده آخرین نمونه را نشان می‌دهد. هر تغییر تونل تأیید جداگانه می‌خواهد.\n"
                    "توقف کامل و راه‌اندازی ربات از گزینهٔ ۱۸ در سرور خارج انجام می‌شود.\n"
                    "قطع گزارش الزاماً به معنی خاموش شدن سرور نیست.\n\n/start   منوی اصلی\n/status   وضعیت\n/traffic   مصرف\n/cancel   لغو تأیید"),BACK
        if key in ("system","usage","tunnels"):
            text=[link]
            if key=="tunnels" and i:
                text.extend([stale+"🌐 مسیرها از سمت ایران",f"اصلی   {i['master']}  ·  UDP {i.get('port','—')}  ·  MTU {i.get('mtu','—')}"])
                for dev,delay in ms.items():
                    text.append(f"{dev}   "+(f"{delay} ms" if delay is not None else "🔴 بدون پاسخ"))
                text+=["پورت‌های فوروارد   "+str(i.get("forward","—"))[:140],"رزرو TCP   "+str(i.get("keep","—"))[:140]]
                if i.get("hybrid"):
                    f,s=PROFILES.get(i.get("profile"),(3,60))
                    text+=[f"آستانه   {f} خطا   ·   بازگشت {s} ثانیه", "روش بررسی   "+("TCP "+str(i["probe"]) if i.get("probe") else "پینگ")]
                    if i.get("controls") and not i.get("advanced") and i["path"] not in ("STALE","ERROR"):
                        text.append("برای تنظیم حساسیت و حالت نگهداری، پایشگر ایران را از گزینهٔ ۱۸ بخش ۱۰ به‌روز کن.")
                if self.local.get("net"):
                    text+=["","رابط‌های خارج   "+", ".join(n+(" 🟢" if v["up"] else " ⚪") for n,v in self.local["net"].items())]
            elif key!="tunnels":
                for region,stats in (("🇮🇷 ایران",self.latest.get("system") if self.latest else None),("🌍 خارج",self.local)):
                    text.extend(["",region])
                    if not stats:
                        text.append("هنوز نمونه‌ای نرسیده")
                    elif key=="system":
                        text.append(fa_host(stats))
                    else:
                        for dev,d in stats["net"].items():
                            text.append(dev+"    "+(str(d.get("mbps","—"))+" Mb/s" if d["up"] else "غیرفعال"))
                            if d.get("daily"):
                                rx,tx,month=d["daily"]
                                text.append(f"امروز ↓ {human(rx)}   ↑ {human(tx)}   ·   ماه {human(month)}")
                            else:
                                text.append("از شروع رابط ↓ "+human(d.get("rx"))+"   ↑ "+human(d.get("tx")))
                if key=="usage":
                    text+=["","سرعت مجموع رفت و برگشت است. آمار روز و ماه بر اساس ساعت هر سرور و vnStat است. شمارنده‌ها را برای صورتحساب با هم جمع نکن."]
            return "\n".join(text),[[("🔄 تازه‌سازی",key)]]+BACK
        if key in ("mute","unmute","alerts","threshold80","threshold90","threshold95","test"):
            if key in ("mute","unmute"):
                self.mute=time.time()+3600 if key=="mute" else 0
                self.note("هشدارها یک ساعت بی‌صدا شدند" if key=="mute" else "هشدارها فعال شدند",False)
            elif key.startswith("threshold"):
                self.threshold=int(key[-2:])
                self.note(f"آستانهٔ مصرف منابع به {self.threshold}٪ تغییر کرد",False)
            elif key=="test":
                self.note("✅ تست اعلان سرور خارج",force=True)
            left=int(self.mute-time.time())
            state=f"🔕 سکوت تا {1+left//60} دقیقهٔ دیگر" if left>0 else "🔔 هشدارها فعال‌اند"
            return state+f"\nآستانهٔ پردازنده، رم و دیسک {self.threshold}٪ در سه نمونهٔ پی‌درپی است. بی‌صدا کردن شامل قطعی هم می‌شود. نتیجهٔ فرمان همچنان ارسال می‌شود.",[
                [("🔕 سکوت ۱ ساعته","mute"),("🔔 فعال‌سازی","unmute")],
                [("۸۰٪","threshold80"),("۹۰٪","threshold90"),("۹۵٪","threshold95")],
                [("پیام آزمایشی","test")]]+BACK
        if key=="cancel":
            self.pending=None
            return ("درخواست قبلاً تأیید شده است. وضعیت را بررسی کن." if self.job else "تأیید قبلی لغو شد."),BACK
        if key=="manage" or key.startswith(("act:","yes:")):
            if not self.online():
                return "گزارش تازه از ایران ندارم. هیچ تغییری در صف قرار نگرفت.",BACK
            if self.job:
                return "یک درخواست در حال بررسی است. منتظر نتیجه بمان.",BACK
            valid=i["actions"]
            if not valid:
                return "کنترل فعالی در دسترس نیست. مجوزهای گزینهٔ ۱۸ بخش ۸ در ایران، مسیر و پایشگر را بررسی کن.",BACK
            if key=="manage":
                rows=[]
                for name in ("auto","monitor","maint","pilot","fast","standard","slow","restart"):
                    if name in valid:
                        rows.append([(ACTIONS[name]+(f" · {i['pilot']}" if name=="pilot" else ""),"act:"+name)])
                return f"⚙️ مدیریت ایران   ·   {i['master']}\n{LABELS[i['path']]}\nهر تغییر نیاز به تأیید دارد.",rows+BACK
            if key.startswith("act:"):
                a=key[4:]
                if a not in valid:
                    return "این گزینه دیگر در دسترس نیست.",BACK
                code=secrets.token_hex(10)
                self.pending={"code":code,"action":a,"until":MONO()+45,"sig":self.signature()}
                hint={"maint":"همهٔ اتصال‌های جدید مشمول تا ۵ دقیقه روی زاپاس می‌روند. با قطع زاپاس یا پایان مهلت، انتخاب مسیر دوباره خودکار می‌شود.",
                      "monitor":"سوییچ خودکار غیرفعال می‌شود و اتصال‌های جدید به مسیر اصلی می‌روند.",
                      "auto":"در صورت اختلال، اتصال‌های جدید جابه‌جا می‌شوند. اگر هر دو مسیر قطع باشند، درخواست‌های مشمول موقتاً متوقف می‌شوند.",
                      "pilot":f"فقط اتصال‌های جدید پورت {i['pilot']} موقتاً به زاپاس منتقل می‌شوند.",
                      "restart":"ممکن است ارتباط مشتری‌های این تونل قطع شود. محدودیت یک بار در ۳ دقیقه است."}
                return ("تأیید تغییر در ایران   ·   "+i["master"]+"\n"+ACTIONS[a]+"\n"+hint.get(a,"آستانهٔ قطع و زمان بازگشت تغییر می‌کند.")+
                        "\nمهلت تأیید ۴۵ ثانیه است."),[[("✅ تأیید","yes:"+code),("لغو","cancel")]]
            p=self.pending
            if not p or key!="yes:"+p["code"]:
                return "تأیید قدیمی یا مصرف‌شده است.",BACK
            self.pending=None
            if p["action"] not in valid or self.signature()!=p["sig"]:
                return "وضعیت تغییر کرده. دوباره بررسی کن.",BACK
            self.job={"id":secrets.token_hex(12),"action":p["action"],"sig":p["sig"],"until":MONO()+15,"sent":False}
            self.note("تأیید مدیر برای "+ACTIONS[p["action"]],False)
            return "⏳ درخواست تأیید شد. منتظر نتیجهٔ سرور ایران بمان.",BACK
        return "از منوی اصلی استفاده کن.",MENU

    def api(self,method,**payload):
        return tg(self.c["token"],method,**payload)
    def update(self,u):
        if not self.authorized(u):
            return
        cb=u.get("callback_query")
        if cb:
            # Expired callback IDs fail closed, including stale queued presses.
            self.api("answerCallbackQuery",callback_query_id=cb["id"])
            action=cb.get("data","")
            if not isinstance(action,str) or len(action)>64:
                return
        else:
            m=u["message"]
            if time.time()-m.get("date",0)>120:
                return
            action={"/status":"home","/start":"home","/traffic":"usage","/cancel":"cancel","/help":"help"}.get(m.get("text"),"home")
        body,keys=self.screen(action)
        self.api("sendMessage",chat_id=self.admin,text=body,reply_markup=keys)
    def poll(self):
        delay=2
        while True:
            try:
                payload={"timeout":25,"allowed_updates":["message","callback_query"],"limit":50}
                if self.offset is not None:
                    if time.time()-self.updated<6*86400:
                        payload["offset"]=self.offset
                    else:
                        self.offset=None
                records=self.api("getUpdates",**payload)
                for u in records:
                    with self.guard:
                        if self.offset is not None and u["update_id"]<self.offset:
                            continue
                        self.offset=u["update_id"]+1
                        self.updated=time.time()
                        if self.authorized(u):
                            self.store()
                    try:
                        self.update(u)
                    except Exception as exc:
                        print("Telegram update not completed:",type(exc).__name__,flush=True)
                delay=2
            except Exception as exc:
                print("Telegram polling unavailable. Check token, network or duplicate bot:",type(exc).__name__,flush=True)
                time.sleep(delay)
                delay=min(60,delay*2)
    def notifications(self):
        while True:
            msg=self.out.get()
            for delay in (0,5,15,45):
                time.sleep(delay)
                try:
                    self.api("sendMessage",chat_id=self.admin,text=msg)
                    time.sleep(1.05)
                    break
                except Exception:
                    if delay==45:
                        print("Notification delivery failed. Check Telegram access and /start.",flush=True)
    def housekeeping(self):
        stats=Stats()
        last=-90
        while True:
            try:
                self.tick()
                if MONO()-last>=5:
                    last=MONO()
                    all_if=sorted(p.name for p in Path("/sys/class/net").glob("awg*") if re.fullmatch("awg[0-9]{1,3}",p.name))
                    names=list(dict.fromkeys([self.c["foreign"],DEV]+all_if))[:9]
                    snap=stats.sample(names)
                    with self.guard:
                        self.local=snap
                        self.check_resources(snap,"خارج")
                        self.issue("fr",not snap["net"][self.c["foreign"]]["up"],3,"🔴 رابط اصلی خارج غیرفعال است","🟢 رابط اصلی خارج فعال شد")
            except Exception as exc:
                print("Local sampling failed:",type(exc).__name__,flush=True)
            time.sleep(1)

def run_bot(folder,storage):
    c=read(folder/"config.json")
    need(c.get("side")=="foreign","Expected foreign bot credentials")
    secure=secure_context(folder,True)
    manager=Operator(c,storage)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(("0.0.0.0",number(c["port"],1024)))
        listener.listen(12)
        ipv4(c["source"])
        manager.note("🟢 پایشگر خارج روشن شد. برای منو /start را بفرست.")
        for fn in (manager.poll,manager.notifications,manager.housekeeping):
            threading.Thread(target=fn,daemon=True).start()
        err=-90
        while True:
            raw,addr=listener.accept()
            with raw:
                if addr[0]!=c["source"]:
                    continue
                try:
                    handle_report(raw,addr,c["source"],secure,manager.report)
                except Exception as exc:
                    if MONO()-err>=60:
                        print("Rejected or incomplete report:",type(exc).__name__,flush=True)
                        err=MONO()

def op_unit(side):
    foreign=side=="foreign"
    mode_name="operator-bot" if foreign else "operator-link"
    description="Telegram manager" if foreign else "outbound reports"
    if foreign:
        extra="DynamicUser=yes\nStateDirectory=netplas-bot\nStateDirectoryMode=0700\n"
        for filename in ("config.json","local.crt","local.key","peer.crt"):
            extra+=f"LoadCredential={filename}:{ADMIN}/{filename}\n"
        extra+="ProtectSystem=strict\nCapabilityBoundingSet=\n"
    else:
        extra="""RuntimeDirectory=netplas-link
RuntimeDirectoryMode=0700
ProtectSystem=full
ReadWritePaths=-/etc/netplas-hybrid
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_DAC_OVERRIDE
"""
    return f"""[Unit]
Description=Netplas {description} (5.1)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=8

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I -u {PROGRAM} {mode_name}
{extra}Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
UMask=0077
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
"""

def op_svc(c):
    return BOT if c["side"]=="foreign" else LINK

def op_private():
    ADMIN.mkdir(mode=0o700,exist_ok=True)
    s=ADMIN.stat()
    need(not ADMIN.is_symlink() and s.st_uid==0 and s.st_mode & 0o077==0, "Insecure operator folder")

def op_require(side):
    need(not PARAMS.exists(),"Local side already configured. See 18 > 6.")
    need(Path("/run/systemd/system").is_dir() and shutil.which("openssl"),"Requires systemd and openssl")
    need(not PROGRAM.exists() and not (UNITS/BOT).exists() and not (UNITS/LINK).exists(),"Existing operator files. Check prior installation.")
    if side=="foreign":
        need(int(cmd("systemctl","--version").stdout.split()[1])>=247,"Foreign host requires systemd 247+ for credentials")
    else:
        need(shutil.which("ping"),"Install iputils-ping on Iran")

def op_access(c):
    c=dict(c)
    c.update(write=False,can_restart=False,pilot=0)
    if input("Permit confirmed tunnel changes by this paired admin? [y/N] ").strip().lower()=="y":
        c["write"]=True
        c["can_restart"]=input("Also permit restarting ONLY "+c["master"]+" on Iran? May interrupt customers. [y/N] ").strip().lower()=="y"
        hybrid=read(CONFIG)
        if hybrid.get("role")=="iran" and hybrid.get("master")==c["master"] and hybrid.get("peerfp"):
            raw=input("One pre-approved forwarded test port [Enter = no pilot]: ").strip()
            if raw:
                c["pilot"]=number(raw)
                allow_test(group(hybrid),c["pilot"])
    return c

def op_install(c):
    name=op_svc(c)
    path=UNITS/name
    need(not path.exists() and not PROGRAM.exists(),"Operator files already exist")
    PROGRAM.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
    s=PROGRAM.parent.stat()
    need(s.st_uid==0 and not PROGRAM.parent.is_symlink() and not s.st_mode&0o022,"Unsafe program directory")
    PROGRAM.parent.chmod(0o755)
    atomic(PARAMS,c)
    try:
        atomic(PROGRAM,Path(__file__).read_text(encoding="utf-8"),0o644)
        atomic(path,op_unit(c["side"]),0o644)
        cmd("systemctl","daemon-reload",timeout=30)
    except BaseException:
        print("Incomplete installation. Use 18 > 9 for local cleanup.")
        raise
    print("Installed",name,"(off). Use 18 > 4 to enable it and 18 > 5 to stop it.")

def op_toggle(c,start):
    unit=op_svc(c)
    path=UNITS/unit
    need(path.exists() and str(PROGRAM) in path.read_text(),"Pairing incomplete or unknown unit")
    if start:
        cmd("systemctl","reset-failed",unit,check=False)
        cmd("systemctl","enable","--now",unit,timeout=40)
        time.sleep(1.6)
        need(cmd("systemctl","is-active","--quiet",unit,check=False).returncode==0,"Startup failed. See journalctl -u "+unit)
        print(unit,"is ON and enabled on boot. Check status and /start.")
    else:
        cmd("systemctl","disable","--now",unit,timeout=40)
        need(cmd("systemctl","is-active","--quiet",unit,check=False).returncode!=0,"Unit remains active")
        print(unit,"is OFF and disabled on boot. AWG and hybrid are unchanged.")

def op_first():
    op_require("iran")
    found=sorted(x.stem for x in CFG.glob("awg*.meta") if meta(x.stem).get("ROLE")=="iran")
    need(found,"Set up AWG first on Iran")
    choice=read(CONFIG).get("master") or found[0]
    print("Iran AWG interfaces:",", ".join(found))
    n=iface(input("Main interface ["+choice+"]: ").strip() or choice)
    need(n in found,"Select an existing Iran interface")
    c=dict(side="iran",master=n,idx=number(meta(n)["IDX"],0,255),host=endpoint(n))
    selected(c)
    c=op_access(c)
    c["public"]=pack_pub(issue(ADMIN,"iran"))
    atomic(PARAMS,c)
    print("Copy this public NPIR1 request to the foreign terminal (18 > 2):")
    print(pairing(c))

def credentials():
    need(sys.stdin.isatty(),"Use an interactive private terminal")
    print("Use a NEW dedicated @BotFather bot. Do not enter a sales or support bot token.")
    token=clean_token(getpass.getpass("Dedicated bot token (hidden): ").strip())
    admin=clean_id(input("Owner numeric Telegram USER ID (private chat): ").strip())
    try:
        info=tg(token,"getMe")
        hook=tg(token,"getWebhookInfo")
    except Exception as exc:
        raise ValueError("Cannot verify token or Telegram API from this host. "+type(exc).__name__) from None
    need(info.get("is_bot") and "url" in hook and not hook["url"],"This bot has a webhook or is invalid. No webhook changed.")
    print("Bot @"+info["username"],"  private admin ID:",admin)
    need(input("Confirm this bot is dedicated to this pair and ID is correct [y/N]: ").lower().strip()=="y","Cancelled")
    return {"token":token,"admin":admin}

def op_foreign():
    op_require("foreign")
    idx,peer_der=request_info(input("Paste public NPIR1 code from Iran: "))
    names=[p.stem for p in CFG.glob("awg*.meta") if meta(p.stem).get("ROLE")=="foreign" and meta(p.stem).get("IDX")==str(idx)]
    need(len(names)==1,"No unique foreign AWG interface with this index")
    c=dict(side="foreign",idx=idx,foreign=names[0],request=hashlib.sha256(peer_der).hexdigest())
    c["source"]=ipv4(input("Iran public egress IPv4 for this management link: ").strip())
    c["port"]=number(input("Dedicated FOREIGN report TCP port [21195]: ").strip() or "21195",1024)
    need(c["port"] not in ssh_ports() and c["port"]!=read(CONFIG).get("port"),"Reserved port")
    tcp_available(c["port"])
    c["title"]=input("Display label [Iran-01]: ").strip() or "Iran-01"
    need(re.fullmatch(r"[\w .-]{1,32}",c["title"]),"Use letters, numbers, spaces or .-_")
    c.update(credentials())
    c["public"]=pack_pub(issue(ADMIN,"foreign"))
    atomic(ADMIN/"peer.crt",ssl.DER_cert_to_PEM_cert(peer_der))
    secure_context(ADMIN,True)
    op_install(c)
    print("Allow only",c["source"],"to reach TCP",c["port"],"on this host and at the provider. No firewall rules changed.")
    print("Copy this public NPFR1 response to Iran (18 > 3):")
    print(pairing(c))

def op_finish(c):
    need(c.get("side")=="iran" and "port" not in c,"Run step 1 on Iran first")
    selected(c)
    c["port"],peer_der=response_info(input("Paste public NPFR1 reply from foreign server: "),c)
    atomic(ADMIN/"peer.crt",ssl.DER_cert_to_PEM_cert(peer_der))
    secure_context(ADMIN,False)
    op_install(c)
    if CREDS.exists():
        print("Legacy Iran direct Telegram settings detected. The new link never reads that token.")
        if input("Delete the old direct notification token from Iran? [y/N] ").lower().strip()=="y":
            CREDS.unlink(missing_ok=True)
    print("Use 18 > 4 on both hosts. Telegram's /start goes to your dedicated bot.")

def op_remove(c):
    need(input("Delete local operator services, local pairing and operator settings only? Type REMOVE: ").strip()=="REMOVE","Cancelled")
    unit=op_svc(c)
    path=UNITS/unit
    if path.exists():
        op_toggle(c,False)
        if c["side"]=="foreign":
            cmd("systemctl","clean","--what=state",unit,timeout=30)
        path.unlink()
        cmd("systemctl","daemon-reload",timeout=30)
    PROGRAM.unlink(missing_ok=True)
    for name in ("local.key","local.crt","peer.crt","config.json"):
        (ADMIN/name).unlink(missing_ok=True)
    print("Local operator removed. AWG and TCP standby untouched. Remove the dedicated firewall allowance as needed.")

def upgrade_watch():
    path=ETC/"agent.py"
    c=read(CONFIG)
    need(c.get("role")=="iran" and c.get("peerfp") and c.get("mode")=="monitor","Switch to monitor with 17 > 7 first")
    old=path.read_bytes()
    new=Path(__file__).read_bytes()
    if old==new:
        print("Monitor already current.")
        return
    need(hashlib.sha256(old).hexdigest()==OLD5,"Unknown or edited agent. Keeping it unchanged.")
    need(input("Upgrade only the v5.0 Iran monitor for sensitivity profiles? Type UPDATE: ").strip()=="UPDATE","Cancelled")
    with lock("menu.lock"):
        need(read(CONFIG)==c and path.read_bytes()==old,"Monitor changed during update")
        atomic(ETC/"agent-5.0.bak",old.decode(),0o700)
        atomic(path,new.decode(),0o700)
        try:
            cmd("systemctl","restart",WATCH,timeout=40)
            for _ in range(12):
                time.sleep(1)
                if read(STATE).get("operator")==51 and cmd("systemctl","is-active","--quiet",WATCH,check=False).returncode==0:
                    print("Monitor upgraded. Settings and tunnel keys retained.")
                    return
            raise RuntimeError("New monitor did not produce fresh state")
        except BaseException:
            atomic(path,old.decode(),0o700)
            cmd("systemctl","restart",WATCH,timeout=40)
            print("Rolled back to v5.0 monitor.")
            raise

def op_menu(choice):
    op_private()
    if choice=="menu":
        print("""
  NETPLAS 5.1   |   Telegram operator
  1  IRAN      Create public request and choose permissions
  2  FOREIGN   Pair, set dedicated bot token and admin ID
  3  IRAN      Complete pairing
  4  ON        Start local operator + enable on boot
  5  OFF       Stop local operator + disable on boot
  6  STATUS    Local service / public code
  7  FOREIGN   Change bot token / admin ID
  8  IRAN      Read-only / controls / restart permission / pilot
  9  REMOVE    Delete local operator only
 10  IRAN      Optional 5.0 monitor upgrade for profiles
  0  Back (exit)
  ON and OFF affect the operator on THIS host. They never stop a tunnel.""")
        choice=input("Choose [0-10]: ").strip()
    if choice in ("0",""):
        return
    with lock("operator.lock"):
        c=read(PARAMS)
        if choice in ("1","request"):
            return op_first()
        if choice in ("2","pair"):
            return op_foreign()
        if choice in ("10","upgrade"):
            return upgrade_watch()
        if not c and choice in ("6","status"):
            print("Operator not configured")
            return
        need(c,"Pair this server first")
        if choice in ("3","finish"):
            return op_finish(c)
        if choice in ("4","on","5","off"):
            return op_toggle(c,choice in ("4","on"))
        if choice in ("6","status"):
            unit=op_svc(c)
            print("Local role:",c["side"]," | service:",unit)
            for query in ("is-active","is-enabled"):
                print(query,cmd("systemctl",query,unit,check=False).stdout.strip() or "not installed")
            report_file=(LINKRUN if c["side"]=="iran" else LEDGER)/"last-report"
            if report_file.is_file():
                print("Last authenticated report:",max(0,int(time.time()-report_file.stat().st_mtime)),"seconds ago")
            else:
                print("No authenticated report recorded here yet.")
            print("Dedicated TCP port:",c.get("port","awaiting reply"))
            if c["side"]=="iran":
                print("Controls:",c["write"],"| Restart:",c.get("can_restart"),"| Test port:",c["pilot"])
            else:
                print("Allowed Iran source:",c["source"],"| admin:",c["admin"])
            print("Certificate:",cmd("openssl","x509","-in",ADMIN/"local.crt","-noout","-enddate").stdout.strip())
            print("Public pairing code:",pairing(c))
            print("Logs: journalctl -u",unit,"-n 40 --no-pager")
        elif choice in ("7","token"):
            need(c["side"]=="foreign","Token belongs only on foreign host")
            new=credentials()
            was_on=cmd("systemctl","is-active","--quiet",BOT,check=False).returncode==0
            if was_on:
                op_toggle(c,False)
            cmd("systemctl","clean","--what=state",BOT,timeout=30)
            atomic(PARAMS,dict(c,**new))
            if was_on:
                op_toggle(c,True)
            print("Operator credentials changed. Start a private chat with /start.")
        elif choice in ("8","access"):
            need(c["side"]=="iran","Permissions belong on the Iran host")
            new=op_access(c)
            with lock("menu.lock"):
                atomic(PARAMS,new)
            print("Local permissions updated for the next report.")
        elif choice in ("9","remove"):
            op_remove(c)
        else:
            raise ValueError("Unknown operator command")

def operator_test():
    """Local only. Real mutually authenticated loopback TLS, fake Telegram and synthetic reports."""
    count=0
    def verify(ok,label):
        nonlocal count
        need(ok,"Failed: "+label)
        print("PASS",label)
        count+=1
    def reject(fn,label):
        try:
            fn()
        except (ValueError,ssl.SSLError,KeyError,TypeError):
            verify(True,label)
            return
        raise RuntimeError("Not rejected: "+label)
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        a,b,rogue=root/"a",root/"b",root/"wrong"
        for p in (a,b,rogue):
            p.mkdir(mode=0o700)
        ir={"side":"iran","idx":0,"public":pack_pub(issue(a,"iran"))}
        idx,der=request_info(pairing(ir))
        fr={"side":"foreign","idx":idx,"port":21195,"request":hashlib.sha256(der).hexdigest(),
            "public":pack_pub(issue(b,"foreign")),"admin":123456789,"title":"Test"}
        port,pub=response_info(pairing(fr),ir)
        verify(port==21195 and idx==0,"public credential round-trip")
        verify("PRIVATE" not in pairing(fr)+pairing(ir) and "123456789" not in pairing(fr),"no bot or server secrets in public codes")
        reject(lambda:response_info(pairing(fr),dict(ir,idx=5)),"wrong AWG index rejected")
        reject(lambda:request_info("np; cat /etc/passwd"),"invalid request rejected")
        issue(rogue,"iran")
        reject(lambda:response_info(pairing(fr),dict(ir,public=pack_pub(ssl.PEM_cert_to_DER_cert((rogue/"local.crt").read_text())))),"reply cannot pair a different client")
        atomic(a/"peer.crt",ssl.DER_cert_to_PEM_cert(pub))
        atomic(rogue/"peer.crt",ssl.DER_cert_to_PEM_cert(pub))
        atomic(b/"peer.crt",ssl.DER_cert_to_PEM_cert(der))
        server,client=secure_context(b,True),secure_context(a,False)
        verify(client[0].check_hostname and client[0].verify_mode==server[0].verify_mode==ssl.CERT_REQUIRED,"two-way certificate requirements")
        verify((a/"local.key").stat().st_mode&0o777==0o600,"private key permissions")
        manager=Operator(fr,root)
        verify(not manager.online() and manager.job is None,"offline on startup")
        sample={"info":{"master":"awg0","ms":{"awg0":15,"awg100":18,DEV:20},"path":"MONITOR",
                "hybrid":True,"mode":"monitor","actions":list(ACTIONS),"controls":True,"pilot":25000,"probe":0,"mtu":1380},
                "system":{"ram":53,"cpu":14,"disk":24,"net":{"awg0":{"daily":[1000,2000,3000],"up":True}}}}
        def wire_round(creds,allowed="127.0.0.1",ack=None):
            data=dict(sample,nonce=secrets.token_hex(16),ack=ack)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                sock.listen(1)
                sock.settimeout(4)
                def incoming():
                    raw,addr=sock.accept()
                    with raw:
                        handle_report(raw,addr,allowed,server,manager.report)
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    job=pool.submit(incoming)
                    try:
                        ans=push(sock.getsockname(),creds,data)
                    except (OSError,ValueError):
                        ans=None
                    try:
                        job.result(timeout=6)
                    except (OSError,ValueError):
                        return None
                    return ans
        verify(wire_round(secure_context(rogue,False)) is None and not manager.online(),"untrusted client rejected on loopback")
        verify(wire_round(client,"192.0.2.4") is None and not manager.online(),"wrong source refused")
        verify(wire_round(client)["job"] is None and manager.online(),"real encrypted report accepted on loopback")
        def update(key,who=fr["admin"],kind="private",chat=None):
            return {"callback_query":{"data":key,"id":"local","from":{"id":who},
                    "message":{"chat":{"type":kind,"id":chat if chat is not None else who}}}}
        calls=[]
        manager.api=lambda method,**payload:calls.append((method,payload))
        manager.update(update("act:auto",999999999))
        manager.update(update("act:auto",kind="group"))
        manager.update(update("act:auto",chat=44444444))
        verify(not calls and manager.pending is None,"non-owner, group and mismatched chat rejected")
        manager.update({"message":{"text":"/start","chat":{"id":fr["admin"],"type":"private"},"from":{"id":fr["admin"]},"date":time.time()}})
        verify(calls[-1][0]=="sendMessage" and "reply_markup" in calls[-1][1],"private /start produces dashboard")
        for key in ("home","system","tunnels","usage","alerts","manage","history","help"):
            text,keys=manager.screen(key)
            verify(0<len(text)<=4096 and all(0<len(btn["callback_data"].encode())<=64 for row in keys["inline_keyboard"] for btn in row),"Telegram screen: "+key)
        manager.update(update("act:monitor"))
        p=manager.pending
        verify(p and not manager.job and calls[-2][0]=="answerCallbackQuery","a button alone does not run an action")
        manager.update(update("yes:wrong"))
        verify(not manager.job,"invented confirmation rejected")
        manager.pending["until"]=MONO()-1
        manager.update(update("yes:"+p["code"]))
        verify(not manager.job,"expired confirmation rejected")
        manager.screen("act:auto")
        key="yes:"+manager.pending["code"]
        manager.screen("cancel")
        manager.screen(key)
        verify(manager.job is None,"cancel invalidates pending changes")
        manager.screen("act:restart")
        key="yes:"+manager.pending["code"]
        manager.report(dict(sample,info=dict(sample["info"],path="UDP")))
        manager.screen(key)
        verify(not manager.job,"state changed before confirmation")
        manager.report(sample)
        manager.screen("act:auto")
        key="yes:"+manager.pending["code"]
        manager.screen(key)
        verify(manager.job and manager.job["action"]=="auto","confirmed action queued")
        j=wire_round(client)["job"]
        verify(j["action"]=="auto" and "id" in j,"one action delivered over real local TLS")
        verify(wire_round(client)["job"] is None,"no second delivery")
        wire_round(client,ack={"id":j["id"],"result":"saved"})
        manager.screen(key)
        verify(manager.job is None and manager.pending is None,"acknowledgment and replay protection")
        manager.screen("act:monitor")
        manager.screen("yes:"+manager.pending["code"])
        manager.job["until"]=MONO()-1
        verify(wire_round(client)["job"] is None and not manager.job,"undelivered command expires")
        manager.screen("act:auto")
        manager.screen("yes:"+manager.pending["code"])
        manager.report(dict(sample,info=dict(sample["info"],actions=[],controls=False)))
        verify(not manager.job,"permission revocation cancels delivery")
        manager.screen("act:restart")
        verify(not manager.pending,"read-only cannot change a tunnel")
        manager.report(sample)
        manager.screen("act:__import__('os')")
        verify(not manager.pending,"unsupported command blocked")
        reject(lambda:run_action({"write":False},"auto"),"agent enforces local read-only policy")
        reject(lambda:run_action({"write":True},"shell"),"agent rejects unknown operations")
        manager.received=MONO()-35
        manager.tick()
        before=len(manager.log)
        manager.tick()
        verify(manager.lost and len(manager.log)==before,"one alarm per interrupted link")
        manager.screen("act:auto")
        verify(manager.pending is None,"no operations with stale data")
        manager.report(sample)
        verify(not manager.lost and manager.online(),"report link restored")
        outage=dict(sample,info=dict(sample["info"],ms={"awg0":None,DEV:None}))
        for _ in range(3):
            manager.report(outage)
        verify(manager.problems["awg"][1] and manager.problems["tcp"][1],"primary and standby failure alarms")
        manager.report(sample)
        verify(not manager.problems["awg"][1] and not manager.problems["tcp"][1],"path recovery alarms")
        manager.screen("mute")
        qsize=manager.out.qsize()
        manager.note("local only")
        verify(qsize==manager.out.qsize(),"mute holds alerts while preserving history")
        manager.screen("unmute")
        manager.screen("threshold80")
        for _ in range(3):
            manager.check_resources({"cpu":82},"test")
        verify(manager.problems["testcpu"][1],"resource threshold after 3 reports")
        manager.check_resources({"cpu":73},"test")
        verify(not manager.problems["testcpu"][1],"resource alert hysteresis")
        verify(Operator(fr,root).threshold==80,"preferences persist")
        for name,(n,stable) in PROFILES.items():
            pol=Policy(n,stable)
            seq=[pol.advance(x*5,[],True) for x in range(n)]
            verify(seq==["UDP"]*(n-1)+["TCP"] and pol.stable==stable,"profile "+name)
        mc={"mode":"auto","manual_boot":"A","manual_end":300}
        obs={"awg0":11,DEV:23}
        verify(decision(mc,Policy(),obs,0,"A")=="MAINT","temporary manual standby")
        verify(decision(mc,Policy(),obs,300,"A")=="UDP","maintenance timeout restores auto")
        verify(decision(mc,Policy(),obs,22,"B")=="UDP","maintenance cannot survive reboot")
        verify(decision(mc,Policy(),{"awg0":1,DEV:None},12,"A")=="UDP","stop maintenance when TCP fails")
        verify("DynamicUser=yes" in op_unit("foreign") and "LoadCredential" in op_unit("foreign"),"unprivileged bot service, file credentials")
        verify("LoadCredential" not in op_unit("iran") and "api.telegram" not in op_unit("iran"),"no bot credentials for reporter")
    print(f"PASS {count}/{count} operator tests. TLS over localhost, simulated Telegram, no live tunnels.")


def main():
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) > 1 else "menu"
    if action in ("self-test", "bot-test"):
        if action=="self-test":
            self_test()
        operator_test()
        return
    if action=="operator-bot":
        return run_bot(Path(os.environ["CREDENTIALS_DIRECTORY"]),LEDGER)
    need(os.geteuid() == 0, "Root required")
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if action == "lab-test":
        return lab_test()
    if action == "_isolated_lab":
        return isolated_lab()
    for path in (ETC, RUN):
        path.mkdir(mode=0o700, exist_ok=True)
        need(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o077,
             "Expected private root directory " + str(path))
    if action=="operator-link":
        return link_loop(ADMIN)
    if action=="operator":
        return op_menu(sys.argv[2] if len(sys.argv)>2 else "menu")
    if action == "watch":
        watch()
    elif action == "clear":
        with lock("route.lock"):
            clear_route()
    elif action in ("firewall-on", "firewall-off"):
        set_firewall(read(CONFIG), action == "firewall-on")
    else:
        menu(action)

if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Cancelled")
    except (OSError, ValueError, RuntimeError, KeyError, sp.SubprocessError, IndexError) as e:
        sys.exit("Netplas: " + str(e))
NETPLAS_STANDBY_PY
  /usr/bin/python3 -I -u "$tmp/agent.py" "$@"
)
case "${1:-}" in
  --self-test) np_hybrid self-test; exit $? ;;
  --bot-test) np_hybrid bot-test; exit $? ;;
  --version) echo "NETPLAS 5.1.0"; exit 0 ;;
  --help|-h)
    printf '%s\n' 'NETPLAS 5.1.0 | Run without arguments for the main menu.' \
      '--self-test  Offline checks. No root required.' \
      '--lab-test   Root, TUN, OpenVPN 2.5+, nft, iptables-nft, iproute2, ping and util-linux.' \
      '--bot        Operator menu (18). Shortcuts: request pair finish on off status token access remove upgrade.' \
      '--bot-test   Local operator tests with real loopback TLS and simulated Telegram.' \
      '--hybrid     Standby menu. Shortcuts: request listen pair status pilot auto monitor telegram remove.'
    exit 0 ;;
esac
[[ $EUID -eq 0 ]] || die "Run this script as root."
case "${1:-}" in
  --bot) np_hybrid operator "${2:-menu}"; exit $? ;;
  --lab-test) np_hybrid lab-test; exit $? ;;
  --hybrid)
    case "${2:-menu}" in
      menu|request|listen|pair|status|pilot|auto|monitor|telegram|remove) np_hybrid "${2:-menu}"; exit $? ;;
      *) die "Invalid hybrid command. See --help." ;;
    esac ;;
esac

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
# One port per line, unique, sorted. (The tunnel being created has no .meta yet,
# and $META is excluded anyway so re-runs never conflict with themselves.)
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

# v4.4 layout: new fields are always APPENDED so old fields never shift.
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
    v4.5)  # ...|S3|S4|MTU|PORTS|IDX|ROT_OFFSET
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
# When systemd is available the interface is ALWAYS owned by the unit, so
# `systemctl restart` (watchdog) and `systemctl is-active` (diagnostics) stay truthful.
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
    # clear any leftover (unit state or an interface created outside systemd)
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

# NAT servers keep one conntrack entry per flow; the default table is small and
# silently drops packets when full. Scaled by RAM, never lowers an existing value.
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

  # load the module before systemd-sysctl runs at boot, otherwise the keys don't exist yet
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
# Spreads receive-side processing of the tunnel interfaces (awg*) over all CPUs.
# The main NIC gets RPS only if it has a single RX queue (NIC_RPS=auto).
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
  # hash UDP on ports too, so parallel tunnels can use different RX queues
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
  if (( ${#args[@]} )); then # may reset the link for a moment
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
    if [[ "$NIC_RPS" != "off" ]]; then   # auto = on: RPS re-hashes by IP+PORT even if the NIC (e.g. vmxnet3) only hashes IPs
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
        sysctl_tuning     # also applies the new conntrack timeouts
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
  if [[ "$role" == "foreign" ]]; then # keep the stored token in sync
    decode_token "$(meta_get TOKEN)"
    S4=$new; PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
    ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
    MTU=${MTU:-$(meta_get MTU)}
    meta_set TOKEN "$(encode_token)"
  fi
  bring_up
  warn "The tunnel stays down until the OTHER server has S4=${new} too."
}

# ---------- apply v4.9 changes to already-configured tunnels ----------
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
  # the LB jump must stay above the per-tunnel chains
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
          # dead for a long time: forget pinned connections so they move over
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
    host=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "${CFG_DIR}/${x}.conf")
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
  if [[ "$(meta_get ROLE)" == "foreign" ]]; then # keep the stored token in sync
    decode_token "$(meta_get TOKEN)"
    MTU=$new; PORTS=$(meta_get PORTS); PSK=$(meta_get PSK)
    ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
    meta_set TOKEN "$(encode_token)"
  fi
  ok "MTU of ${IFACE} is ${new}. Set the same on the other server."
}

# ---------- UFW (foreign) ----------
# Opens the single port, or ALL pool ports when rotation is enabled.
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
# Pings the foreign side through the tunnel; restarts the interface after
# 3 consecutive failures.  Modes:  (default) loop forever | --once (cron)
# Failures are ignored while a port rotation is running / just finished.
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
    else
      awg-quick down "$IFACE" >/dev/null 2>&1 || true
      ip link del "$IFACE" >/dev/null 2>&1 || true
      awg-quick up "$IFACE" 9>&-   # daemon (amneziawg-go) must not inherit the lock FD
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
# Idempotent: computes today's port, and if the config differs, rewrites it and
# restarts the tunnel. Safe against missed runs, reboots and downtime.
# rot-v4
# Modes: (default) loop every 5s | --once (cron / emergency) | --print

meta_get() { sed -n "s/^$1=//p" "$META" 2>/dev/null | head -n1; }
load_meta() {
  PORTS=$(meta_get PORTS); PSK=$(meta_get PSK); ROLE=$(meta_get ROLE)
  ROT_OFFSET=$(meta_get ROT_OFFSET); ROT_OFFSET=${ROT_OFFSET:-0}
}
load_meta
cur_port() { awk -F' *= *' '/^ListenPort/{print $2; exit}' "$CFG" 2>/dev/null; }

if [[ "${1:-}" == "--print" ]]; then
  now=$(date -u +%s)
  left=$(( 86400 - ( (now - 9000) % 86400 ) ))
  printf 'Pool           : %s\n' "$PORTS"
  printf 'Emergency shift: %s\n' "$ROT_OFFSET"
  printf 'Port today     : %s\n' "$(rot_port 0)"
  printf 'Port tomorrow  : %s\n' "$(rot_port 1)"
  printf 'Configured port: %s\n' "$(cur_port)"
  printf 'Next change    : in %dh %02dm (06:00 Iran time)\n' $((left / 3600)) $(( (left % 3600) / 60 ))
  exit 0
fi

stagger_delay() { # seconds after 06:00 Iran time at which THIS tunnel switches
  local idx pos; idx=$(meta_get IDX); idx=${idx:-0}
  if (( idx >= 100 )); then pos=$(( (idx - 100) % 8 + 1 )); else pos=$(( idx % 8 )); fi
  echo $(( pos * 120 ))
}

rotate_once() {
  load_meta   # re-read: ROT_OFFSET can change at runtime (emergency switch)
  [[ -n "$PORTS" && -n "$PSK" && -f "$CFG" ]] || return 0
  local new cur
  new=$(rot_port 0)
  [[ "$new" =~ ^[0-9]+$ ]] || return 0
  cur=$(cur_port)
  # done only if the port matches AND the tunnel is really up
  # (a failed restart must be retried on the next loop)
  [[ "$new" == "$cur" ]] && ip link show "$IFACE" >/dev/null 2>&1 && return 0

  # Spread the daily switch of parallel tunnels over time: main tunnel at 06:00,
  # each extra tunnel 2 minutes after the previous one. Both servers use the same
  # absolute schedule, so they stay in step. After a reboot / missed run (more than
  # 16 minutes past 06:00) a tunnel is corrected immediately.
  if [[ "${1:-}" == "stagger" && "$new" != "$cur" ]]; then
    local since; since=$(( ( $(date -u +%s) - 9000 ) % 86400 ))
    (( since < $(stagger_delay) )) && return 0
  fi

  exec 9>"$LOCK"
  flock -w 120 9 || { exec 9>&-; return 1; }
  # re-check under the lock: the watchdog/another run may have fixed it meanwhile
  load_meta; new=$(rot_port 0); cur=$(cur_port)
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

  # zero-downtime: change the listen port (and on Iran the endpoint) on the LIVE interface;
  # a restart is only the fallback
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
    awg-quick up "$IFACE" 9>&-   # daemon (amneziawg-go) must not inherit the lock FD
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
  warn "No handshake yet. Check provider firewall for UDP port ${AWG_PORT}."
  return 1
}

# ---------- diagnostics ----------
meta_get() { sed -n "s/^$1=//p" "$META" 2>/dev/null | head -n1; }

# service state helper: systemd template -> active/inactive, cron -> "cron"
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
  local role peer_ip mode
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
  (( w <= 15 ))   # iptables multiport limit (a range counts twice)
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
# The config file is patched AND the iptables chain is replaced atomically
# (iptables-restore --noflush), so the tunnel is NOT restarted.
edit_forwarding() {
  pick_existing_iface
  [[ "$(meta_get ROLE)" == "iran" ]] || die "${IFACE} is not an Iran-side tunnel (forwarding exists only on the Iran server)."
  [[ -f "$CFG" ]] || die "No config at ${CFG}."

  local kp specs pool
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

  # do not race with the rotation service while rewriting the config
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

  # sanity: the new file must still hold the DNAT rules, else keep the old one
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

  # live apply (atomic chain replacement, no tunnel restart)
  if iptables -t nat -L "$DNAT_CHAIN" -n >/dev/null 2>&1; then
    pool=$(meta_get PORTS); pool=${pool:-$(meta_get PORT)}
    if {
         echo "*nat"
         echo "-F ${DNAT_CHAIN}"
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

fmt_age() { # seconds -> "12s ago", "3m05s ago", "2h10m ago", "1d03h ago"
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

  printf '%s%-8s %-14s %-8s %-12s %-6s %-6s %-14s %-22s %s%s\n' "$BOLD" \
    IFACE LABEL ROLE SUBNET PORT STATE HANDSHAKE "RX / TX" PING "$RESET"
  printf '%s\n' "----------------------------------------------------------------------------------------------------"

  for x in "${l[@]}"; do
    m="${CFG_DIR}/${x}.meta"
    role=$(meta_of "$m" ROLE); idx=$(meta_of "$m" IDX); idx=${idx:-0}
    label=$(meta_of "$m" LABEL); label=${label:--}
    peer=$(meta_of "$m" PEER_ADDR)
    port=$(awg show "$x" listen-port 2>/dev/null)
    [[ -n "$port" ]] || port=$(awk -F' *= *' '/^ListenPort/{print $2; exit}' "${CFG_DIR}/${x}.conf" 2>/dev/null)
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

    printf '%-8s %-14s %-8s %-12s %-6s %s %s %s %s\n' \
      "$x" "$label" "${role:-?}" "10.0.${idx}.0/30" "$port" "$st" "$hs" "$traffic" "$pg"
  done

  echo
  echo "${#l[@]} tunnel(s).  PING = 1 packet (timeout 2s) through the tunnel to the peer; handshake older than 4 min is yellow."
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

# Adds/replaces the Iran peer of the CURRENT tunnel ($IFACE, $IR_PUB must be set).
# Zero-downtime (awg syncconf); falls back to a full restart. Used by option 3
# and by Quick-Add.
apply_iran_peer() {
  local psk
  psk=$(sed -n 's/^PSK=//p' "$META" 2>/dev/null | head -n1)
  [[ -n "$psk" ]] || psk=$(awk '/^PresharedKey/{print $3; exit}' "$CFG")
  [[ -n "$psk" ]] || die "Could not recover PresharedKey."

  # do not race with the rotation service while rewriting the config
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
    # Zero-downtime: only the peer list is synced, the interface stays up.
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

find_foreign_src() { # first foreign-side tunnel (template for Quick-Add)
  local x
  for x in $(list_ifaces); do
    if [[ "$(meta_of "${CFG_DIR}/${x}.meta" ROLE)" == "foreign" ]]; then echo "$x"; return 0; fi
  done
  return 1
}

next_free_idx() { # lowest tunnel number whose name AND subnet are free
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

  # --- inherited settings ---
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

  # --- next free interface / subnet ---
  n=$(next_free_idx) || die "No free tunnel number left (0-255)."
  set_iface "awg${n}"
  assign_subnet "$n"
  nic=$(main_iface); [[ -n "$nic" ]] || die "Cannot detect default network interface."

  # --- the only question ---
  ask_label

  # --- keys, rotation pool (no overlap with other tunnels), obfuscation ---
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

  # --- register the Iran key right here (this script stays open) ---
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

# Registers interfaces in the vnstat database. Safe to call repeatedly; the
# daemon is only restarted when something new was actually added.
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
  elif (( ${#f[@]} >= 11 )); then   # older vnstat without byte mode: show its own units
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
  if [[ -r /etc/netplas-hybrid/settings.json && -d /sys/class/net/nptcp0 ]]; then
    vnstat_register nptcp0
  fi

  menu_section "Traffic Summary (vnstat)" "$w"
  printf '  %s%-26s  %-36s  %12s%s\n' "$BOLD" "INTERFACE" "TODAY (RX / TX = TOTAL)" "THIS MONTH" "$RESET"
  echo "  ${GRAY}$(hline "$w")${RESET}"
  [[ -n "$nic" ]] && traffic_row "${nic} (SERVER/DC)" "${BOLD}${YELLOW}" "$nic"
  for x in $(list_ifaces); do
    label=$(meta_of "${CFG_DIR}/${x}.meta" LABEL)
    traffic_row "${x}${label:+ (${label})}" "$CYAN" "$x"
  done
  if [[ -r /etc/netplas-hybrid/settings.json ]]; then
    traffic_row "nptcp0 (TCP standby)" "$GREEN" nptcp0
  fi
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

hline() { # N -> N thin-rule characters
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

menu_section() { # TITLE [WIDTH]  ->  "── Title ─────────"
  local t=$1 w=${2:-$MENU_W}
  echo
  printf '  %s%s%s %s%s%s %s%s%s\n' "$GRAY" "$(hline 2)" "$RESET" "${BOLD}${YELLOW}" "$t" "$RESET" \
    "$GRAY" "$(hline $(( w - ${#t} - 4 )))" "$RESET"
}

menu_item() { # NUMBER LABEL [HINT] [danger]   (numbers are FIXED, see the case below)
  if [[ "${4:-}" == "danger" ]]; then
    printf '  %s%-4s%s %s%-40s%s' "$CYAN" "[$1]" "$RESET" "$RED" "$2" "$RESET"
  else
    printf '  %s%-4s%s %-40s' "$CYAN" "[$1]" "$RESET" "$2"
  fi
  [[ -n "${3:-}" ]] && printf '%s%s%s' "$GRAY" "$3" "$RESET"
  echo
}

# Static menu: every option always shows with the same number, whatever the role.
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
  menu_item 13 "Change S4 padding"                      "run on BOTH servers"
  menu_item 14 "IRAN: multi-tunnel load balance"
  menu_item 15 "Change tunnel MTU"                      "run on BOTH servers"
  menu_item 16 "Parallel tunnels (auto-add on CPU load)" "run on BOTH servers"
  menu_item 17 "Hybrid TCP standby / failover"            "optional, start on IRAN"
  menu_item 18 "Telegram operator / Iran reports"       "pair, ON / OFF, status"
  menu_item 5  "Uninstall & clean up" "" danger

  echo
  printf '  %s%-4s %s%s\n' "$GRAY" "[0]" "Exit" "$RESET"
}

# ---------- NOTRACK for the tunnel's outer UDP ports ----------
# The encrypted UDP flow of every tunnel port must not go through conntrack:
# that lookup/insert per packet is what pins one CPU core at 100%.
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

# Patches already-installed tunnels (config + live rules, no restart). Idempotent.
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
# Every extra tunnel is DERIVED from the main tunnel's PSK (keys, obfuscation
# profile, port pool), so both servers compute identical settings on their own:
# nothing has to be copied between servers.  The foreign server pre-stages all
# extra tunnels (idle); the Iran server creates them one by one - at once and/or
# automatically when a single CPU core is saturated - and load-balances them.
PAR_CONF="${CFG_DIR}/parallel.conf"
PAR_MAIN="/usr/local/bin/netplas.sh"
AS_BIN="/usr/local/bin/awg-autoscale.sh"
AS_UNIT="/etc/systemd/system/awg-autoscale.service"
NIGHT_BIN="/usr/local/bin/awg-night.sh"
NIGHT_UNIT="/etc/systemd/system/awg-night.service"

par_auto_max() { # extra tunnels allowed = CPU cores - 1, between 1 and 7
  local c m; c=$(nproc --all 2>/dev/null || nproc); m=$((c - 1))
  (( m < 1 )) && m=1; (( m > 7 )) && m=7
  echo "$m"
}

par_hash() { printf '%s' "$1" | sha256sum | cut -c1-64; }

par_num() { # SEED MIN MAX -> deterministic integer
  local h; h=$(par_hash "$1")
  echo $(( $2 + (0x${h:0:12} % ($3 - $2 + 1)) ))
}

par_b64() { # SEED -> deterministic 32-byte key in base64
  local h; h=$(par_hash "$1")
  if command -v perl >/dev/null 2>&1; then
    perl -e 'print pack("H*", $ARGV[0])' "$h" | base64 -w0
  else
    printf '%s' "$h" | xxd -r -p | base64 -w0
  fi
}

par_load() { # reads parallel.conf + main tunnel data into P_* ; 1 = not usable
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

par_cidx() { echo $(( 100 + P_IDX * 8 + $1 - 1 )); } # child K (1-7) -> tunnel number

par_pool() { # K -> PORTS (10 unique ports, never overlapping the main pool or earlier children)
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

par_profile() { # SEED -> JC.. H4 (same S3/S4 usage as the main tunnel)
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

# Creates extra tunnel K (1-7) on THIS server. Run it inside a subshell: ( par_make_child K )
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
    FOREIGN_IP=$(sed -n 's/^Endpoint = \(.*\):[0-9]*$/\1/p' "${CFG_DIR}/${PAR_MASTER}.conf" | head -n1)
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
  ok "Parallel tunnel ${IFACE} (10.0.${IDX}.0/30) is up."
}

# Non-interactive load balancer setup (merges with an existing LB_IFACES list).
lb_apply() { # "awg0 awg100 ..."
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

par_lb_update() { # Iran: balance the main tunnel + every existing extra tunnel
  local ifs="$PAR_MASTER" k
  for (( k = 1; k <= PAR_MAX; k++ )); do
    [[ -f "${CFG_DIR}/awg$(par_cidx "$k").meta" ]] && ifs+=" awg$(par_cidx "$k")"
  done
  [[ "$ifs" == *" "* ]] || return 0
  lb_apply "$ifs"
}

par_show_ports() { # foreign: the provider firewall must allow every pool port
  local k all="" p
  for (( k = 1; k <= PAR_MAX; k++ )); do
    p=$(meta_of "${CFG_DIR}/awg$(par_cidx "$k").meta" PORTS)
    [[ -n "$p" ]] && all+="${all:+,}${p}"
  done
  [[ -n "$all" ]] && warn "Open ALL these UDP ports in your PROVIDER's firewall/security group too (parallel tunnels): ${all}"
}

par_ensure() { # foreign: stage all extra tunnels | Iran: create the initial ones
  local k n
  par_load || die "Parallel tunnel settings or the main tunnel are missing."
  if [[ "$P_ROLE" == "foreign" ]]; then n=${PAR_MAX}; else n=${PAR_INIT:-0}; fi
  for (( k = 1; k <= n; k++ )); do
    info "Parallel tunnel ${k}/${n}..."
    ( par_make_child "$k" ) || warn "Parallel tunnel ${k} failed."
  done
  if [[ "$P_ROLE" == "foreign" ]]; then par_show_ports; else par_lb_update; fi
}

# Iran: called by the autoscale service when a core is saturated.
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

par_install_self() { # the autoscale service re-runs this script: keep a copy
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
# Watches every CPU core. When one core spends >= PAR_THR % of its time in
# kernel/softirq work (packet processing) for 30 s, one more parallel tunnel
# is created and added to the load balancer.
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

par_conf_set() { # KEY VALUE
  if grep -q "^$1=" "$PAR_CONF" 2>/dev/null; then sed -i -E "s|^$1=.*|$1=$2|" "$PAR_CONF"; else echo "$1=$2" >> "$PAR_CONF"; fi
}

par_in_night() { # true while the nightly pause of parallel tunnels is active (Iran time = UTC+3:30)
  local h st en
  [[ "${PAR_NIGHT:-on}" == "off" ]] && return 1
  st=${PAR_NIGHT_START:-1}; en=${PAR_NIGHT_END:-7}
  h=$(( ( $(date -u +%s) + 12600 ) % 86400 / 3600 ))
  if (( st < en )); then (( h >= st && h < en )); else (( h >= st || h < en )); fi
}

# Parallel tunnels (idx >= 100) are switched OFF during the night window and
# switched ON again afterwards; runs on BOTH servers with the same schedule.
par_install_night() {
  [[ -d /run/systemd/system ]] || return 0
  cat > "$NIGHT_BIN" <<'NT_EOF'
#!/usr/bin/env bash
# awg-night v1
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
        systemctl stop "awg-watchdog@$x" "awg-rotate@$x" >/dev/null 2>&1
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

par_night_wake() { # bring back tunnels that the night pause stopped
  local m x
  for m in /run/awg-night/*; do
    [[ -e "$m" ]] || continue
    x=$(basename "$m")
    systemctl start "awg-quick@$x" "awg-rotate@$x" "awg-watchdog@$x" >/dev/null 2>&1 || true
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

par_enable() { # MASTER_IFACE ROLE
  local master=$1 role=$2 max init=0 thr=90
  if (( AUTO )); then
    max=$(par_auto_max)   # CPU cores - 1 (1..7)
    # both servers must agree: the foreign server's value travels inside the token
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

par_install_prompt() { # ROLE  (called at the end of options 1 and 2)
  local a AUTO=1   # everything below is chosen automatically (CPU based)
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

# Re-installs the rotation service of every tunnel (picks up script fixes).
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

# Removes ONE tunnel ($IFACE / $CFG / $META must be set by set_iface). Used by option 5.
uninstall_tunnel() {
  local p UFW_LIST
  if [[ -r "$PAR_CONF" && "$IFACE" == "$(sed -n 's/^PAR_MASTER=//p' "$PAR_CONF")" ]]; then
    par_disable; warn "Auto parallel tunnels disabled (the main tunnel is being removed). Remove extra tunnels separately with option 5."
  fi
  UFW_LIST=$(meta_get UFW_PORTS)
  if [[ -z "$UFW_LIST" && "$(meta_get UFW_OPENED)" == "1" ]]; then
    UFW_LIST=$(meta_get PORT)   # config written by v4.3
  fi
  if grep -qw "$IFACE" "$LB_CONF" 2>/dev/null; then
    lb_remove; warn "Load balancing removed; enable it again with option 14 if needed."
  fi
  remove_rotation     # first, so it cannot re-create the interface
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
  if ! ls "${CFG_DIR}"/*.meta >/dev/null 2>&1; then   # last tunnel gone -> shared files too
    remove_rps
    rm -rf "$CFG_DIR" /etc/sysctl.d/99-awg.conf /etc/sysctl.d/99-awg-conntrack.conf \
       /etc/modules-load.d/amneziawg.conf /etc/modules-load.d/nf_conntrack.conf /etc/modprobe.d/awg-nf_conntrack.conf
  fi
  ok "Cleaned up ${IFACE}."
}

# ============================ MENU ============================
case "${1:-}" in
  --par-add)    par_cli_add; exit $? ;;
  --par-ensure) par_ensure; exit $? ;;
esac
detect_roles
banner
status_bar
build_menu
echo
read -rp "  Select [0-18]: " CHOICE || exit 0
echo
case "$CHOICE" in
  0) exit 0 ;;
  17) np_hybrid menu; exit $? ;;
  18) np_hybrid operator menu; exit $? ;;
esac
# Only run the original AWG housekeeping for the original AWG menu.
[[ -r "$PAR_CONF" ]] && par_refresh_self
if [[ -r "$PAR_CONF" ]] && ! grep -q 'awg-night v1' "$NIGHT_BIN" 2>/dev/null; then par_install_night >/dev/null 2>&1; fi
if [[ -x "$RPS_BIN" ]] && ! grep -q 'rps-v2' "$RPS_BIN" 2>/dev/null; then install_rps >/dev/null 2>&1; fi
if [[ -x "$ROTATE_BIN" ]] && ! grep -q 'rot-v4' "$ROTATE_BIN" 2>/dev/null; then rot_refresh_all; fi
detect_roles
(( N_TUNNELS > 0 )) && ensure_notrack >/dev/null 2>&1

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

  # The foreign side already decided about S3/S4. If it uses them we MUST support them.
  if [[ $S3 -gt 0 || $S4 -gt 0 ]] && [[ $USE_S34 -ne 1 ]]; then
    die "Token uses S3/S4 but the AmneziaWG installed here does not support them (1.x). Upgrade amneziawg, or re-run option 2 on the foreign server using a version without S3/S4."
  fi

  # tunnel number comes from the token (subnet must match the foreign side)
  assign_subnet "$TOKEN_IDX"
  pick_new_iface "awg${TOKEN_IDX}"
  ask_label

  # Rotation: compute today's port ourselves (the token's port may be a day old)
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

  if (( AUTO )); then rps_ans=""; else read -rp "Enable RPS tuning (spread packet load over all CPU cores)? [Y/n]: " rps_ans; fi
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
  if [[ -e /etc/netplas-operator/config.json ]]; then
    die "Remove the local operator first (18 > 9), then remove AWG."
  fi
  if [[ -e /etc/netplas-hybrid/settings.json ]]; then
    die "Remove the local TCP standby first (17 > 9), then remove AWG."
  fi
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
*)
  die "Invalid choice."
  ;;
esac
