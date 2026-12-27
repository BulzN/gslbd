#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs on the server host, as root, for scripts/compare/run.py. Gives gslbd,
# gdnsd, Knot DNS and NSD the same zone, one thread for each online CPU, and no
# rate limit, on ports 5301 to 5304. Knot and NSD get the zone signed with
# gslbd's own key. gdnsd cannot sign.
#
#   servers.sh setup          once. Needs ./gslbd and the packages gdnsd knot nsd ldnsutils
#   servers.sh cores N        N physical cores online, NIC interrupts spread over them, servers restarted
#   servers.sh stop           stop the servers, all CPUs online
#
# It takes CPUs offline and stops irqbalance. Use a host you can throw away.
set -u
cd "$(dirname "$0")" && dir=$PWD
dev=$(ip -o route get 192.0.2.1 | sed 's/.* dev \([^ ]*\).*/\1/')
ip=$(ip -4 -o addr show "$dev" | awk '{print $4}' | cut -d/ -f1 | sed -n 1p)

setup() {
  set -e
  systemctl disable --now irqbalance gdnsd knot nsd 2>/dev/null || true
  sysctl -qw net.core.rmem_max=8388608 net.core.wmem_max=8388608 net.core.rmem_default=4194304 net.core.wmem_default=4194304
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
  pkill -x gslbd; pkill -x gdnsd; pkill -x knotd; pkill nsd
  sleep .5
  for f in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 1 > "$f"; done
}

cores() {
  stop
  # The CPUs of the first N cores, first threads first.
  local keep=() second=() all=() c s seen=0
  for c in $(seq 0 $(($(nproc --all) - 1))); do
    all+=("$c"); s=$(tr '-' ',' < "/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list")
    [ "${s%%,*}" = "$c" ] || continue
    [ "$seen" -lt "$1" ] || continue
    seen=$((seen + 1)); keep+=("$c"); [ "${s##*,}" = "$c" ] || second+=("${s##*,}")
  done
  keep+=(${second[@]+"${second[@]}"})
  for c in "${all[@]}"; do [[ " ${keep[*]} " == *" $c "* ]] || echo 0 > "/sys/devices/system/cpu/cpu$c/online"; done
  local i=0 q
  for q in $(awk -v d="$dev-" 'index($0, d) {sub(":", "", $1); print $1}' /proc/interrupts); do
    echo "${keep[$((i % ${#keep[@]}))]}" > "/proc/irq/$q/smp_affinity_list"; i=$((i + 1))
  done
  for f in gdnsd/config knot/conf nsd/conf; do sed "s/THREADS/${#keep[@]}/" "$f.in" > "$f"; done
  ulimit -n 100000; : > servers.log
  run() { setsid nohup "$@" >> servers.log 2>&1 < /dev/null & }
  run ./gslbd -config gslbd.yaml
  run gdnsd -c "$dir/gdnsd" start
  run knotd -c knot/conf
  run nsd -d -c nsd/conf
  sleep 2
  echo "CPUs $(cat /sys/devices/system/cpu/online), $i interrupts of $dev, ports $(ss -lunH | grep -oE ':530[1-4] ' | sort -u | tr -d ' \n')"
}

case "${1:-}" in
  setup) setup ;;
  cores) cores "$2" ;;
  stop) stop ;;
  *) sed -n '3,16p' "$0"; exit 2 ;;
esac
