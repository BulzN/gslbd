#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs on the server host, as root, for scripts/compare/run.py. Gives gslbd,
# gdnsd, Knot DNS and NSD the same zone, one thread for each online CPU, and no
# rate limit, on ports 5301 to 5304. Knot and NSD get the zone signed with
# gslbd's own key. gdnsd cannot sign.
#
#   servers.sh setup            once. Needs ./gslbd and the packages gdnsd knot nsd ldnsutils
#   servers.sh start NAME N     only this server runs, on N physical cores, with
#                               one NIC queue for each CPU
#   servers.sh stop             stop the servers, all CPUs online
#
# NAME is gdnsd, knot, knot-xdp, nsd, or a gslbd binary in this folder, with
# -xdp for its filter and -bypass for xdp.bypass. It takes CPUs offline, stops
# irqbalance and changes the MTU and the NIC's queues. Use a host you can throw
# away. IRQ_SHIFT=N moves every interrupt N CPUs on.
set -u
cd "$(dirname "$0")" && dir=$PWD
dev=$(ip -o route get 192.0.2.1 | sed 's/.* dev \([^ ]*\).*/\1/')
ip=$(ip -4 -o addr show "$dev" | awk '{print $4}' | cut -d/ -f1 | sed -n 1p)

setup() {
  set -e
  systemctl disable --now irqbalance gdnsd knot nsd 2>/dev/null || true
  sysctl -qw net.core.rmem_max=8388608 net.core.wmem_max=8388608 net.core.rmem_default=4194304 net.core.wmem_default=4194304
  ip link set "$dev" mtu 1500 # XDP does not take ena's 9001
  mkdir -p zone knot nsd/x gdnsd/zones gdnsd/run gdnsd/state

  # 1000 names nI with one address, and for gslbd and gdnsd 1000 names wI
  # that answer one of three backends by weight.
  # shellcheck disable=SC2016 # $ORIGIN and $TTL are zone file directives
  { printf '$ORIGIN bench.test.\n$TTL 60\n@ 300 IN SOA ns1.example.net. hostmaster.example.net. 1 3600 600 604800 60\n@ 300 NS ns1.example.net.\n@ 300 NS ns2.example.net.\n'
    for i in $(seq 0 999); do echo "n$i 60 A 192.0.2.$((i % 250 + 1))"; done; } > zone/plain
  { cat zone/plain; for i in $(seq 0 999); do echo "w$i 60 DYNA weighted!res"; done; } > gdnsd/zones/bench.test

  top() { printf 'listen: {dns: ["%s:5301"], admin: "127.0.0.1:5391"}\nrate_limit: {responses_per_second: 0}\nzones: [{name: bench.test, ns: [ns1.example.net, ns2.example.net]%s}]\ndomains:\n' "$ip" "$1"; }
  { top ""; echo '  - {name: x.bench.test, backends: [{addr: 192.0.2.1}]}'; } > gslbd.yaml
  local key; key=$(./gslbd -config gslbd.yaml -dnssec-keygen bench.test -ksk -keydir "$dir/zone" | sed -n 1p)
  { top ", dnssec: {keys: [\"$key\"]}"
    for i in $(seq 0 999); do
      echo "  - {name: n$i.bench.test, ttl: 60, backends: [{addr: 192.0.2.$((i % 250 + 1))}]}"
      echo "  - {name: w$i.bench.test, ttl: 60, backends: [{addr: 192.0.2.1, weight: 50}, {addr: 192.0.2.2, weight: 30}, {addr: 192.0.2.3, weight: 20}]}"
    done; } > gslbd.yaml
  # A test from a few addresses would otherwise measure the filter's budget.
  { cat gslbd.yaml; echo "xdp: {interface: $dev, mode: native, queries_per_second: 1000000000, exempt: [0.0.0.0/0]}"; } > gslbd-xdp.yaml
  { cat gslbd.yaml; echo "xdp: {interface: $dev, mode: native, queries_per_second: 1000000000, exempt: [0.0.0.0/0], bypass: true}"; } > gslbd-bypass.yaml
  ldns-signzone -o bench.test -f zone/signed zone/plain "$key"

  cat > gdnsd/config.in <<C
options => { listen => 0.0.0.0:5302, udp_threads => THREADS, tcp_threads => 1, run_dir => $dir/gdnsd/run, state_dir => $dir/gdnsd/state }
plugins => { weighted => { service_types => up, res => { a = [192.0.2.1, 50], b = [192.0.2.2, 30], c = [192.0.2.3, 20] } } }
C
  cat > knot/conf.in <<C
server:
    rundir: $dir/knot
    listen: 0.0.0.0@5303
    udp-workers: THREADS
    tcp-workers: 1
    background-workers: 1
database:
    storage: $dir/knot
zone:
  - domain: bench.test
    storage: $dir/zone
    file: signed
    zonefile-sync: -1
C
  sed "s/^    listen: .*/    listen: 127.0.0.1@5303/; s/^database:/xdp:\n    listen: $dev@5303\ndatabase:/" knot/conf.in > knot/xdp.in
  cat > nsd/conf.in <<C
server:
    ip-address: 0.0.0.0@5304
    server-count: THREADS
    reuseport: yes
    username: ""
    chroot: ""
    zonesdir: "$dir/zone"
    pidfile: "$dir/nsd/pid"
    xfrdfile: "$dir/nsd/xfrd"
    zonelistfile: "$dir/nsd/zl"
    xfrdir: "$dir/nsd/x"
    minimal-responses: yes
    rrl-ratelimit: 0
    rrl-whitelist-ratelimit: 0
    logfile: "$dir/nsd/log"
remote-control:
    control-enable: no
zone:
    name: bench.test
    zonefile: signed
C
}

stop() {
  pkill gslbd; pkill -x gdnsd; pkill -x knotd; pkill nsd
  for _ in $(seq 50); do pgrep 'gslbd|gdnsd|knotd|nsd' > /dev/null || break; sleep .1; done
  ip link set "$dev" xdp off # knotd leaves its program behind
  for f in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 1 > "$f"; done
}

# The CPUs of the first N cores, first threads first, are the only ones online.
cores() {
  local all=() second=() c s seen=0
  keep=()
  for f in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 1 > "$f"; done
  for c in $(seq 0 $(($(nproc --all) - 1))); do
    all+=("$c"); s=$(tr '-' ',' < "/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list")
    [ "${s%%,*}" = "$c" ] || continue
    [ "$seen" -lt "$1" ] || continue
    seen=$((seen + 1)); keep+=("$c"); [ "${s##*,}" = "$c" ] || second+=("${s##*,}")
  done
  keep+=(${second[@]+"${second[@]}"})
  for c in "${all[@]}"; do [[ " ${keep[*]} " == *" $c "* ]] || echo 0 > "/sys/devices/system/cpu/cpu$c/online"; done
}

# One NIC queue for each CPU, as far as the NIC has them. A driver that needs a
# second transmit queue for each one with XDP (ena) has only half of them then.
queues() {
  local max n=${#keep[@]}
  max=$(ethtool -l "$dev" | awk '/Combined/ {print $2; exit}')
  [ "$1" = xdp ] && max=$((max / 2))
  [ "$n" -le "$max" ] || n=$max
  ethtool -L "$dev" combined "$n" 2>/dev/null
  echo "$n"
}

# Interrupt i goes to the i-th CPU. The driver forgets this when an XDP program
# comes or goes, so it is set when the server runs.
interrupts() {
  local i=0 q
  for q in $(awk -v d="$dev-" 'index($0, d) {sub(":", "", $1); print $1}' /proc/interrupts); do
    echo "${keep[$(((i + ${IRQ_SHIFT:-0}) % ${#keep[@]}))]}" > "/proc/irq/$q/smp_affinity_list"; i=$((i + 1))
  done
}

start() {
  local n port kind=plain
  stop; cores "$2"
  case $1 in *-xdp | *-bypass) kind=xdp ;; esac
  n=$(queues $kind)
  for f in gdnsd/config knot/conf knot/xdp nsd/conf; do sed "s/THREADS/${#keep[@]}/; s/QUEUES/$n/" "$f.in" > "$f"; done
  ulimit -n 100000; ulimit -l unlimited; : > servers.log
  run() { setsid nohup "$@" >> servers.log 2>&1 < /dev/null & }
  case $1 in
    gdnsd) port=5302; run gdnsd -c "$dir/gdnsd" start ;;
    knot) port=5303; run knotd -c knot/conf ;;
    knot-xdp) port=5303; run knotd -c knot/xdp ;;
    nsd) port=5304; run nsd -d -c nsd/conf ;;
    *-xdp) port=5301; run "./${1%-xdp}" -config gslbd-xdp.yaml ;;
    *-bypass) port=5301; run "./${1%-bypass}" -config gslbd-bypass.yaml ;;
    *) port=5301; run "./$1" -config gslbd.yaml ;; # gslbd, or another build of it
  esac
  for _ in $(seq 50); do [ -n "$(ss -lunH "sport = :$port")" ] && break; sleep .1; done
  sleep .5
  interrupts
  sleep .5
  echo "$1: CPUs $(cat /sys/devices/system/cpu/online), $n queues, port $port $([ -n "$(ss -lunH "sport = :$port")" ] && echo open || tail -n 3 servers.log)"
}

case "${1:-}" in
  setup) setup ;;
  start) start "$2" "$3" ;;
  stop) stop ;;
  *) sed -n '3,19p' "$0"; exit 2 ;;
esac
