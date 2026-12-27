// SPDX-License-Identifier: AGPL-3.0-or-later

// Command failover measures how long gslbd takes to stop answering with a
// dead backend, and how often it takes out a healthy one, over a real network.
// It is the backends, the fault and the DNS client in one process, so every
// time comes from one clock. The gslbd nodes run elsewhere.
//
//	failover -mode serve    -ports 20000-23499 [-lossy 21000-21999 -loss .01 -burst 3]
//	failover -mode kill     -nodes a:15353,b:15353 -ports 20000-20249 [-fault drop|close]
//	failover -mode bursts   -ports 22000-22999 -sources ip,ip -outage 6s -share .01 -dur 8m
//
// serve answers health checks on every port, and is told to close and open
// ports over HTTP on 127.0.0.1:19998. On the lossy ports each probe of each
// client is lost as a Gilbert channel says. kill takes every backend down
// once, at a random moment, then up again, and prints one JSON line for each
// change each node made. The fault is either packets dropped by nftables
// (table inet failover_kill) or a closed port. bursts drops the packets
// of one client to one port for random periods.
//
// Name bN.gslb.test must have backend port N with priority 0, and the spare
// 198.51.100.254 with priority 1, pinned up on every node:
//
//	curl -X PUT 'http://127.0.0.1:18053/api/v1/pins/198.51.100.254?state=up&was_state=auto&was_weight=100'
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BulzN/gslbd/internal/qos"
)

const control = "127.0.0.1:19998"

func main() {
	mode := flag.String("mode", "", "serve, kill or bursts")
	ports := flag.String("ports", "", "first-last")
	lossy := flag.String("lossy", "", "first-last: which of the ports lose probes (serve)")
	loss := flag.Float64("loss", 0.01, "share of probes lost (serve)")
	burst := flag.Float64("burst", 3, "mean run of lost probes (serve)")
	nodes := flag.String("nodes", "", "gslbd nodes, host:port, comma separated (kill)")
	fault := flag.String("fault", "drop", "drop or close (kill)")
	spread := flag.Duration("spread", 10*time.Second, "the faults start at random within this (kill)")
	sources := flag.String("sources", "", "client addresses as the backend sees them (bursts)")
	outage := flag.Duration("outage", 6*time.Second, "mean outage (bursts)")
	share := flag.Float64("share", 0.01, "share of time out (bursts)")
	dur := flag.Duration("dur", 8*time.Minute, "duration (bursts)")
	flag.Parse()
	first, last := portRange(*ports)
	switch *mode {
	case "serve":
		serve(first, last, *lossy, qos.NewGilbert(*loss, *burst))
	case "kill":
		kill(strings.Split(*nodes, ","), first, last, *fault, *spread)
	case "bursts":
		bursts(strings.Split(*sources, ","), first, last, *outage, *share, *dur)
	default:
		log.Fatal("-mode serve, kill or bursts")
	}
}

func portRange(s string) (first, last int) {
	if s == "" {
		return 0, -1
	}
	if _, err := fmt.Sscanf(s, "%d-%d", &first, &last); err != nil {
		log.Fatalf("ports %q: %v", s, err)
	}
	return first, last
}

// nft applies commands in one transaction.
func nft(commands string) {
	cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(commands)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Fatalf("nft: %v\n%s", err, out)
	}
}

// serve

func serve(first, last int, lossy string, g qos.Gilbert) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	var mu sync.Mutex
	open := map[int]*http.Server{}
	start := func(port int, h http.Handler) {
		l, err := new(net.ListenConfig).Listen(context.Background(), "tcp4", fmt.Sprintf(":%d", port))
		if err != nil {
			log.Fatal(err)
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		mu.Lock()
		open[port] = s
		mu.Unlock()
		go func() { _ = s.Serve(l) }()
	}
	f, l := portRange(lossy)
	for p := first; p <= last; p++ {
		if p >= f && p <= l {
			start(p, lossyHandler(g))
		} else {
			start(p, ok)
		}
	}
	http.HandleFunc("/close", func(_ http.ResponseWriter, r *http.Request) {
		p, _ := strconv.Atoi(r.FormValue("port"))
		mu.Lock()
		s := open[p]
		mu.Unlock()
		_ = s.Close()
	})
	http.HandleFunc("/open", func(_ http.ResponseWriter, r *http.Request) {
		p, _ := strconv.Atoi(r.FormValue("port"))
		start(p, ok)
	})
	fmt.Println("ready")
	log.Fatal((&http.Server{Addr: control, ReadHeaderTimeout: time.Second}).ListenAndServe())
}

// lossyHandler keeps one channel for each client, moved on by each probe. A
// lost probe is never answered.
func lossyHandler(g qos.Gilbert) http.Handler {
	var mu sync.Mutex
	bad := map[string]bool{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		mu.Lock()
		if bad[host] {
			bad[host] = rand.Float64() >= g.B
		} else {
			bad[host] = rand.Float64() < g.A
		}
		lost := bad[host]
		mu.Unlock()
		if lost {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
}

// kill

type change struct {
	Node  string  `json:"node"`
	Port  int     `json:"port"`
	Fault string  `json:"fault"`
	Event string  `json:"event"` // down or up
	Secs  float64 `json:"secs"`  // from the fault to the first new answer, at the node
	RTT   float64 `json:"rtt"`
	Gap   float64 `json:"gap"` // between the last old and the first new answer: the resolution
}

func kill(nodes []string, first, last int, fault string, spread time.Duration) {
	if fault == "drop" {
		nft("table inet failover_kill\ndelete table inet failover_kill\ntable inet failover_kill { set dead { type inet_service; }\n chain input { type filter hook input priority -300; tcp dport @dead drop; }\n}\n")
		defer nft("delete table inet failover_kill\n")
	}
	set := func(port int, dead bool) {
		var err error
		switch {
		case fault == "drop" && dead:
			nft(fmt.Sprintf("add element inet failover_kill dead { %d }\n", port))
		case fault == "drop":
			nft(fmt.Sprintf("delete element inet failover_kill dead { %d }\n", port))
		default:
			action := map[bool]string{true: "close", false: "open"}[dead]
			var c net.Conn
			if c, err = new(net.Dialer).DialContext(context.Background(), "tcp", control); err == nil {
				_, _ = fmt.Fprintf(c, "GET /%s?port=%d HTTP/1.0\r\n\r\n", action, port)
				_, err = io.Copy(io.Discard, c)
				_ = c.Close()
			}
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	var out sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	for _, event := range []string{"down", "up"} {
		var wg sync.WaitGroup
		for port := first; port <= last; port++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(rand.Float64() * float64(spread)))
				before := time.Now()
				set(port, event == "down")
				at := before.Add(time.Since(before) / 2)
				for _, node := range nodes {
					wg.Add(1)
					go func() {
						defer wg.Done()
						c := watch(node, port, event == "down", at)
						c.Node, c.Port, c.Fault, c.Event = node, port, fault, event
						out.Lock()
						_ = enc.Encode(c)
						out.Unlock()
					}()
				}
			}()
		}
		wg.Wait()
		time.Sleep(2 * time.Second)
	}
}

// watch asks node for bPORT every 25 ms until the answer is the spare (down)
// or the backend again (up). The backend's address is in the first answer
// before the fault of a "down".
func watch(node string, port int, down bool, at time.Time) change {
	conn, err := new(net.Dialer).DialContext(context.Background(), "udp", node)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	q := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{fmt.Sprintf("b%d", port), "gslb", "test"} {
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	sent := make([]time.Time, 1<<16)
	var mu sync.Mutex
	go func() {
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for id := uint16(1); ; id++ {
			binary.BigEndian.PutUint16(q, id)
			mu.Lock()
			sent[id] = time.Now()
			mu.Unlock()
			_, _ = conn.Write(q)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	buf := make([]byte, 512)
	var lastOld time.Time
	for {
		deadline, _ := ctx.Deadline()
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			return change{Secs: -1}
		}
		now := time.Now()
		mu.Lock()
		asked := sent[binary.BigEndian.Uint16(buf)]
		mu.Unlock()
		// One A record, last in the message: its data is the last 4 bytes.
		if n < 16 || binary.BigEndian.Uint16(buf[6:]) != 1 {
			continue
		}
		spare := buf[n-1] == 254 && netip.AddrFrom4([4]byte(buf[n-4:n])) == spareAddr
		if spare != down {
			lastOld = asked
			continue
		}
		rtt := now.Sub(asked)
		if lastOld.IsZero() {
			lastOld = at
		}
		mid := lastOld.Add(asked.Sub(lastOld) / 2).Add(rtt / 2)
		return change{Secs: mid.Sub(at).Seconds(), RTT: rtt.Seconds(), Gap: asked.Sub(lastOld).Seconds()}
	}
}

// spareAddr is the address of the spare backend, with no check of its own.
var spareAddr = netip.MustParseAddr("198.51.100.254")

// bursts

func bursts(sources []string, first, last int, outage time.Duration, share float64, dur time.Duration) {
	nft("table inet failover_bursts\ndelete table inet failover_bursts\ntable inet failover_bursts { set lost { type ipv4_addr . inet_service; }\n chain input { type filter hook input priority -300; ip saddr . tcp dport @lost drop; }\n}\n")
	defer nft("delete table inet failover_bursts\n")
	ctx, stop := context.WithTimeout(context.Background(), dur)
	defer stop()
	commands := make(chan string, 1024)
	calm := time.Duration(float64(outage) * (1 - share) / share)
	var wg sync.WaitGroup
	for _, src := range sources {
		for port := first; port <= last; port++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out := rand.Float64() < share
				for {
					if out {
						commands <- fmt.Sprintf("add element inet failover_bursts lost { %s . %d }\n", src, port)
					}
					mean := calm
					if out {
						mean = outage
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Duration(rand.ExpFloat64() * float64(mean))):
					}
					if out {
						commands <- fmt.Sprintf("delete element inet failover_bursts lost { %s . %d }\n", src, port)
					}
					out = !out
				}
			}()
		}
	}
	go func() { wg.Wait(); close(commands) }()
	n := 0
	for c := range commands {
		for len(commands) > 0 {
			c += <-commands
			n++
		}
		nft(c)
		n++
	}
	fmt.Printf("{\"changes\": %d}\n", n)
}
