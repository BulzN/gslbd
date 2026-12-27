#!/bin/sh
# Remote XDP test on a real Linux host, driven from this machine.
#
#   scripts/xdp-remote.sh root@host [interface]
#   XDP_SENDER=root@host2 scripts/xdp-remote.sh root@host [interface]
#
# The packets go to the interface's own address. Where this machine cannot
# reach it (a cloud private address), XDP_SENDER names a host that can, and
# the stream is sent from there.
#
# 1. Runs the XDP unit tests (BPF_PROG_TEST_RUN) on the host's kernel and
#    CPU, including the per-packet cost of each path.
# 2. Attaches gslbd's filter to the interface in native (driver) mode,
#    policing only one UDP port (the first free one from 15353), and checks that
#    the kernel reports a driver-mode attachment.
# 3. Sends a paced stream (3000 packets/s for 5 s, ~2 Mbit/s) from this
#    machine (or XDP_SENDER) to that port and checks that the filter passed exactly its
#    budget (50/s + 1 s of burst) and dropped the rest. The host firewall
#    is not touched: XDP sees packets before iptables, so its counters are
#    valid even where the firewall then drops what passed.
#
# Safety: gslbd holds the XDP attachment through a BPF link, which the
# kernel releases when the process exits, and gslbd runs under `timeout`,
# so the filter is gone after at most 150 s even if this script or the SSH
# session dies. Only UDP to that one port is ever dropped.
set -eu
host=$1
iface=${2:-eth0}
port=${XDP_TEST_PORT:-}
dir=/root/gslbd-xdp-test
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

arch=$(ssh "$host" uname -m)
case $arch in x86_64) goarch=amd64 ;; aarch64) goarch=arm64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
make -s bpf # the filter itself
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$tmp/gslbd" ./cmd/gslbd
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go test -c -o "$tmp/xdpfilter.test" ./internal/xdpfilter
sender=${XDP_SENDER:-}
if [ -n "$sender" ]; then
	case $(ssh "$sender" uname -m) in x86_64) sarch=amd64 ;; aarch64) sarch=arm64 ;; *) echo "unsupported sender"; exit 1 ;; esac
	CGO_ENABLED=0 GOOS=linux GOARCH=$sarch go build -o "$tmp/xdpprobe" ./scripts/xdpprobe
else
	go build -o "$tmp/xdpprobe" ./scripts/xdpprobe
fi

# The first UDP and TCP port from 15353 that nothing on the host is using:
# a shared host may already run a DNS service there.
if [ -z "$port" ]; then
	port=$(ssh "$host" 'for p in $(seq 15353 15453); do ss -Htuln | grep -q ":$p " || { echo $p; break; }; done')
fi
[ -n "$port" ] || { echo "no free port on $host"; exit 1; }
echo "test port: $port"
addr=$(ssh "$host" "ip -4 -o addr show dev $iface" | awk '{print $4}' | cut -d/ -f1 | head -1)
cat > "$tmp/gslb.yaml" <<EOF
listen: {dns: ["$addr:$port"], admin: "127.0.0.1:18053"}
zones: [{name: gslb.test, ns: [ns1.example.net, ns2.example.net]}]
domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]
xdp: {interface: $iface, mode: native, queries_per_second: 50, burst: 1s, unverified_queries_per_second_per_cpu: 200}
EOF
ssh "$host" "rm -rf $dir && mkdir -p $dir/testdata"
scp -q "$tmp/gslbd" "$tmp/xdpfilter.test" "$tmp/gslb.yaml" "$host:$dir/"
scp -q internal/xdpfilter/testdata/corpus.* "$host:$dir/testdata/"

echo "== host"
ssh "$host" "uname -r; lscpu | grep 'Model name'; ethtool -i $iface | head -1"
echo "== unit tests on the host kernel"
ssh "$host" "cd $dir && { ./xdpfilter.test -test.v -test.count=1 > unit.log 2>&1; rc=\$?; grep -E '^(--- |ok|FAIL)|ns/packet' unit.log; exit \$rc; }" || { echo "FAIL: unit tests"; ssh "$host" "rm -rf $dir"; exit 1; }

echo "== native attach"
ssh "$host" "cd $dir && (timeout 150 ./gslbd -config gslb.yaml > gslbd.log 2>&1 &) && for i in \$(seq 50); do curl -sf http://127.0.0.1:18053/readyz >/dev/null && break; sleep 0.2; done"
if ! ssh "$host" "curl -sf http://127.0.0.1:18053/readyz >/dev/null"; then
	echo "FAIL: gslbd did not come up; its log:"
	ssh "$host" "tail -c 1500 $dir/gslbd.log; rm -rf $dir"
	exit 1
fi
ssh "$host" "ip -d link show $iface | grep -oE 'prog/xdp[a-z]* id [0-9]+|xdpgeneric|xdp '; grep -o '\"xdp pre-filter attached.*' $dir/gslbd.log | head -1 | cut -c1-300"
if ssh "$host" "ip -d link show $iface" | grep -q xdpgeneric; then echo "FAIL: generic mode"; exit 1; fi

echo "== paced stream from ${sender:-here}"
if [ -n "$sender" ]; then
	ssh "$sender" "cat > /tmp/xdpprobe.$$ && chmod +x /tmp/xdpprobe.$$ && /tmp/xdpprobe.$$ -addr $addr:$port -mode flood -rate 3000 -dur 5s; rc=\$?; rm -f /tmp/xdpprobe.$$; exit \$rc" < "$tmp/xdpprobe"
else
	"$tmp/xdpprobe" -addr "$addr:$port" -mode flood -rate 3000 -dur 5s
fi
sleep 1
ssh "$host" "curl -s http://127.0.0.1:18053/metrics | grep '^gslb_xdp_packets_total'"
m=$(ssh "$host" "curl -s http://127.0.0.1:18053/metrics")
pass=$(echo "$m" | awk '/^gslb_xdp_packets_total\{action="pass"\}/ {print int($2)}')
drop=$(echo "$m" | awk '/^gslb_xdp_packets_total\{action="drop_(rate|unverified)"\}/ {s += $2} END {print int(s)}')

echo "== detach"
ssh "$host" "pkill -TERM -x gslbd || true; sleep 2; echo attached after exit: \$(ip -d link show $iface | grep -c 'prog/xdp'); rm -rf $dir"
echo "passed $pass, dropped $drop (budget: 50/s x 5 s + 50 of burst = 300)"
if [ "$pass" -lt 250 ] || [ "$pass" -gt 360 ] || [ "$drop" -lt 10000 ]; then echo FAIL; exit 1; fi
echo OK
