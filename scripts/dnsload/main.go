// SPDX-License-Identifier: AGPL-3.0-or-later

// Command dnsload loads a DNS server with ordinary queries and measures how
// long the answers take. It covers what dnsperf cannot do: a different EDNS
// Client Subnet in every query, and latency at a fixed rate counted from the
// moment a query was due, so a server that stalls cannot hide it by slowing
// the client down. Standard library only.
//
//	dnsload -addr host:port [-rate 0] [-dur 5s] [-conns 64] [-inflight 1000]
//	        [-name app.gslb.test] [-do] [-ecs]
//
// With -rate 0 it keeps -inflight queries open and finds the throughput. It
// never sends more than that, so it is a load test and not a flood.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// histogram has 32 buckets for each power of two of nanoseconds, so a value
// is off by 3% at most.
type histogram [64 * 32]uint64

func (h *histogram) add(d time.Duration) {
	v := uint64(max(d, 1)) //nolint:gosec // positive
	e := max(bits.Len64(v)-6, 0)
	h[e*32+int(v>>e)]++ //nolint:gosec // below 64
}

func (h *histogram) quantile(p float64) float64 {
	var total, seen uint64
	for _, n := range h {
		total += n
	}
	for i, n := range h {
		if seen += n; n > 0 && float64(seen) >= p*float64(total) {
			if i < 64 {
				return float64(i) / 1e3
			}
			e := i/32 - 1
			return float64(uint64(i-e*32)<<e) / 1e3 //nolint:gosec // positive
		}
	}
	return 0
}

type result struct {
	sent, answered, late, lost uint64
	rcodes                     [16]uint64
	bytes                      uint64
	lat                        histogram
}

func main() {
	addr := flag.String("addr", "", "server host:port")
	name := flag.String("name", "app.gslb.test", "query name")
	rate := flag.Float64("rate", 0, "queries per second in all, 0: as many as -inflight allows")
	dur := flag.Duration("dur", 5*time.Second, "duration")
	conns := flag.Int("conns", 64, "sockets")
	inflight := flag.Int("inflight", 1000, "queries open at once, in all")
	do := flag.Bool("do", false, "ask for DNSSEC signatures")
	ecs := flag.Bool("ecs", false, "send a random client network with every query")
	flag.Parse()

	q, subnet := query(*name, *do, *ecs)
	var wg sync.WaitGroup
	results := make([]result, *conns)
	begin := time.Now()
	for i := range *conns {
		c, err := new(net.Dialer).DialContext(context.Background(), "udp", *addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		s := &socket{c: c.(*net.UDPConn), q: append([]byte(nil), q...), subnet: subnet, end: begin.Add(*dur), r: &results[i]}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { _ = c.Close() }()
			if *rate > 0 {
				gap := time.Duration(float64(*conns) / *rate * 1e9)
				s.paced(gap, begin.Add(gap*time.Duration(i)/time.Duration(*conns)))
			} else {
				s.closed(max(*inflight / *conns, 1))
			}
		}()
	}
	wg.Wait()

	var all result
	for i := range results {
		r := &results[i]
		all.sent, all.answered, all.late, all.lost, all.bytes = all.sent+r.sent, all.answered+r.answered, all.late+r.late, all.lost+r.lost, all.bytes+r.bytes
		for j := range r.rcodes {
			all.rcodes[j] += r.rcodes[j]
		}
		for j := range r.lat {
			all.lat[j] += r.lat[j]
		}
	}
	rcodes := map[string]uint64{}
	for i, n := range all.rcodes {
		if n > 0 {
			rcodes[fmt.Sprint(i)] = n
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"qps": float64(all.answered) / dur.Seconds(), "sent": all.sent, "answered": all.answered, "lost": all.lost, "rcodes": rcodes,
		"answer_bytes": float64(all.bytes) / float64(max(all.answered, 1)),
		"p50_us":       all.lat.quantile(.5), "p90_us": all.lat.quantile(.9), "p99_us": all.lat.quantile(.99), "p999_us": all.lat.quantile(.999), "max_us": all.lat.quantile(1),
	})
}

// socket is one client. due holds when each open query was due, by its ID.
type socket struct {
	c      *net.UDPConn
	q      []byte
	subnet int
	id     uint16
	end    time.Time
	due    [1 << 16]atomic.Int64
	r      *result
}

func (s *socket) send(due time.Time) {
	s.id++
	binary.BigEndian.PutUint16(s.q, s.id)
	if s.subnet > 0 {
		n := rand.Uint32()
		s.q[s.subnet], s.q[s.subnet+1], s.q[s.subnet+2] = byte(n>>16)|1, byte(n>>8), byte(n) //nolint:gosec // bytes of a random number
	}
	s.due[s.id].Store(due.UnixNano())
	s.r.sent++
	_, _ = s.c.Write(s.q)
}

// receive waits for one answer and records it. It reports whether there was
// one before the deadline.
func (s *socket) receive(buf []byte) bool {
	n, err := s.c.Read(buf)
	if err != nil {
		return false
	}
	if n < 12 {
		return true
	}
	if due := s.due[binary.BigEndian.Uint16(buf)].Swap(0); due != 0 {
		s.r.lat.add(time.Duration(time.Now().UnixNano() - due))
		s.r.answered++
		s.r.bytes += uint64(n) //nolint:gosec // positive
		s.r.rcodes[buf[3]&15]++
	}
	return true
}

func (s *socket) closed(open int) {
	buf := make([]byte, 4096)
	for range open {
		s.send(time.Now())
	}
	for {
		_ = s.c.SetReadDeadline(time.Now().Add(time.Second))
		ok := s.receive(buf)
		now := time.Now()
		if !now.Before(s.end) {
			break
		}
		if ok {
			s.send(now)
			continue
		}
		for range open { // everything open is lost
			s.send(now)
		}
	}
	s.drain(buf)
}

func (s *socket) paced(gap time.Duration, next time.Time) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		_ = s.c.SetReadDeadline(s.end.Add(time.Second))
		for s.receive(buf) {
		}
	}()
	for ; next.Before(s.end); next = next.Add(gap) {
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		s.send(next)
	}
	<-done
	s.r.lost = s.r.sent - s.r.answered
}

func (s *socket) drain(buf []byte) {
	_ = s.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for s.r.answered < s.r.sent && s.receive(buf) {
	}
	s.r.lost = s.r.sent - s.r.answered
}

// query packs an A query, and returns where its client network starts, or 0.
func query(name string, do, ecs bool) (q []byte, subnet int) {
	q = []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1}
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		q = append(append(q, byte(len(label))), label...) //nolint:gosec // a DNS label
	}
	q = append(q, 0, 0, 1, 0, 1, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
	if do {
		q[len(q)-2] = 0x80
	}
	if !ecs {
		return append(q, 0, 0), 0
	}
	q = append(q, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0)
	return append(q, 10, 0, 0), len(q)
}
