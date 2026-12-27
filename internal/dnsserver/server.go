// Package dnsserver is the authoritative DNS data plane.
//
// Concurrency model:
//   - UDP: on Linux, one SO_REUSEPORT socket per GOMAXPROCS, each drained by
//     its own goroutine with recvmmsg/sendmmsg batches. The CPU that
//     receives a packet answers it, and idle readers help the ones that are
//     behind (see readers). Elsewhere one socket is drained by GOMAXPROCS
//     goroutines. Either way each goroutine owns its buffers: no channel
//     hand-off, no pool round trip, no allocation per packet.
//   - TCP: a goroutine per connection, capped by a semaphore, with an idle
//     deadline, and buffers from a sync.Pool.
//   - State: one atomic pointer load per query (see package state).
//   - Counters: one shard per goroutine, padded against false sharing,
//     summed only when scraped.
package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/rrl"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
)

// Options tunes the server.
type Options struct {
	MaxUDPSize           int
	MaxUDPNoCookie       int // the same for a client that has not proven its address; 0: no difference
	MaxTCPConns          int
	MaxTCPConnsPerSource int // RFC 9210 4.5 suggests 25
	TCPIdle              time.Duration
	NSID                 []byte   // RFC 5001 identifier; empty: never sent
	CookieSecret         [16]byte // RFC 9018; share across anycast instances
	PrevCookieSecret     [16]byte // previous secret, accepted during rollover (RFC 9018 §5)
	HasPrevCookie        bool
	RateLimit            *rrl.Config   // nil: no response rate limiting
	ShedAfter            time.Duration // drop UDP queries older than this in the socket buffer; 0: never
}

// Server serves DNS over UDP and TCP from the current snapshot.
type Server struct {
	snap       *atomic.Pointer[state.Snapshot]
	opts       Options
	log        *slog.Logger
	tcpSem     chan struct{}
	workers    sync.Pool
	wg         sync.WaitGroup // TCP goroutines
	udpWG      sync.WaitGroup // UDP readers
	closing    atomic.Bool    // readers finish their batch and stop
	tcpSigning sync.Mutex     // held by the connection whose answer is being signed
	qlog       *querylog.Hub
	queueDelay telemetry.Histogram
	rrl        *rrl.Limiter // nil when rate limiting is off

	mu        sync.Mutex
	shards    []*shard
	conns     map[net.Conn]struct{}
	perSource map[netip.Addr]int
	bound     map[string]Sockets
	readers   []*readers
	rings     []func() uint64 // packets lost by each AF_XDP socket
	closed    bool

	reportLogged atomic.Int64 // health.Mono of the last error report logged
}

// shard is the counter set of one goroutine. Atomic adds on a shard nobody
// else writes are uncontended; the padding keeps neighbouring shards off
// each other's cache line (128 bytes covers Apple silicon and x86 pairs).
type shard struct {
	rcodes    [2][rcodeMax + 1]atomic.Uint64 // [udp, tcp][rcode]
	dropped   [len(dropNames)]atomic.Uint64  // by drop reason
	truncated atomic.Uint64
	allDown   atomic.Uint64
	limited   [3]atomic.Uint64                // RRL actions: drop, slip, badcookie
	helped    atomic.Uint64                   // queries taken from the socket of a reader that was behind
	reports   [len(reportNames)]atomic.Uint64 // RFC 9567 error reports, by class
	_         [128]byte
}

// Reasons a packet gets no answer.
const (
	dropMalformed   = iota // too short to carry a DNS header
	dropResponse           // QR set: answering would allow reflection loops
	dropTCPCapacity        // TCP connection refused at max_tcp_conns
	dropStale              // waited longer than shed_after in the socket buffer
	dropSendBuffer         // the reply found the socket send buffer full
	dropSendError          // the kernel refused the reply: no route, a firewall
	dropSigning            // more new signatures asked for than this host can make
	dropReceiveRing        // xdp.bypass: the reader was too slow. Counted by the kernel
)

var dropNames = [...]string{"malformed", "response", "tcp_capacity", "stale", "send_buffer", "send_error", "signing", "receive_ring"}

// RRL actions, for metrics.
const (
	limitDrop = iota
	limitSlip
	limitBadCookie
)

var limitNames = [...]string{"drop", "slip", "badcookie"}

// New returns a server answering from snap.
func New(snap *atomic.Pointer[state.Snapshot], opts Options, log *slog.Logger) *Server {
	if opts.MaxTCPConnsPerSource <= 0 {
		opts.MaxTCPConnsPerSource = opts.MaxTCPConns
	}
	s := &Server{
		snap:   snap,
		opts:   opts,
		log:    log,
		tcpSem: make(chan struct{}, opts.MaxTCPConns),
		conns:  map[net.Conn]struct{}{},
		qlog:   querylog.NewHub(),

		perSource: map[netip.Addr]int{},
	}
	if opts.RateLimit != nil {
		s.rrl = rrl.New(*opts.RateLimit)
	}
	tcpShard := s.newShard()
	s.workers.New = func() any { return newWorker(s, tcpShard) }
	return s
}

// Start binds every address (UDP and TCP on the same port) and serves them.
// It binds everything before serving anything, so a bad address fails fast.
// Sockets are the listening sockets of one configured address. They can be
// handed to a new process for a zero-loss upgrade.
type Sockets struct {
	UDP []*UDPSocket
	TCP *net.TCPListener
}

// Start serves every address (UDP and TCP on the same port). Sockets in
// inherited, keyed by configured address, are used as they are; the others
// are bound. Everything is bound before anything is served, so a bad
// address fails fast. Inherited sockets for addresses no longer configured
// are closed.
func (s *Server) Start(addrs []string, inherited map[string]Sockets) error {
	n := udpWorkers(max(1, len(addrs)))
	want := n // Linux: one SO_REUSEPORT socket per core
	if !reusePort {
		want = 1
	}
	bound := map[string]Sockets{}
	fail := func(err error) error {
		for _, socks := range bound {
			socks.close()
		}
		for addr, socks := range inherited {
			if _, ok := bound[addr]; !ok {
				socks.close()
			}
		}
		return err
	}
	for _, addr := range addrs {
		if socks, ok := inherited[addr]; ok {
			bound[addr] = socks
			continue
		}
		conns, err := listenUDP(addr, want)
		if err != nil {
			return fail(fmt.Errorf("udp %s: %w", addr, err))
		}
		// Same port as UDP even when addr asks for an ephemeral one.
		l, err := listenConfig.Listen(context.Background(), "tcp", conns[0].LocalAddr().String())
		if err != nil {
			Sockets{UDP: conns}.close()
			return fail(fmt.Errorf("tcp %s: %w", addr, err))
		}
		bound[addr] = Sockets{UDP: conns, TCP: l.(*net.TCPListener)} //nolint:forcetypeassert // "tcp" yields *net.TCPListener
	}
	for addr, socks := range inherited {
		if _, ok := bound[addr]; !ok {
			s.log.Warn("closing inherited sockets of an address no longer configured", "addr", addr)
			socks.close()
		}
	}

	s.mu.Lock()
	s.bound = bound
	s.mu.Unlock()
	for _, addr := range addrs {
		if err := s.serve(addr, bound[addr], max(1, n/len(bound[addr].UDP))); err != nil {
			return fmt.Errorf("udp %s: %w", addr, err)
		}
	}
	return nil
}

func (s *Server) serve(addr string, socks Sockets, readers int) error {
	local := socks.UDP[0].LocalAddr().String()
	// A wildcard socket must learn each datagram's destination address to
	// reply from it; otherwise the kernel picks the source by route, which
	// breaks anycast and multi-homed hosts.
	pktinfo := false
	if ap, err := netip.ParseAddrPort(local); err == nil && ap.Addr().IsUnspecified() {
		pktinfo = true
		for _, c := range socks.UDP {
			if err := c.enablePktinfo(); err != nil {
				pktinfo = false
				s.log.Warn("wildcard DNS bind without PKTINFO: on a host with several addresses, replies can leave from the wrong source; list explicit addresses", "addr", addr, "err", err)
				break
			}
		}
	}
	for _, c := range socks.UDP {
		c.setReadBuffer(4 << 20) // absorb bursts; the kernel may cap it
		// The send buffer keeps the kernel default on purpose. Replies to
		// sources forged inside an on-link prefix wait for ARP/ND; a large
		// buffer lets every one of them into neighbour resolution, where
		// forced garbage collection on a full table serialises all readers
		// on its lock (measured: 2% of queries processed). A small buffer
		// makes those replies fail fast with EAGAIN, which serveUDP drops.
	}
	g, steered, err := newReaders(socks.UDP, readers)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.readers = append(s.readers, g)
	s.mu.Unlock()
	for i := range g.all {
		w := newWorker(s, s.newShard())
		w.qdelay = s.queueDelay.Shard()
		s.udpWG.Add(1)
		go s.serveUDP(g, i, w, pktinfo)
	}
	s.wg.Add(1)
	go s.serveTCP(socks.TCP, s.shards[0])
	s.log.Info("dns listening", "addr", local, "udp_sockets", len(socks.UDP), "udp_readers", len(g.all), "cpu_steering", steered, "pktinfo", pktinfo)
	return nil
}

func (socks Sockets) close() {
	for _, c := range socks.UDP {
		_ = c.Close()
	}
	if socks.TCP != nil {
		_ = socks.TCP.Close()
	}
}

// Sockets returns the listening sockets by configured address.
func (s *Server) Sockets() map[string]Sockets {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Sockets, len(s.bound))
	for k, v := range s.bound {
		out[k] = v
	}
	return out
}

// QueryLog returns the live query log hub.
func (s *Server) QueryLog() *querylog.Hub { return s.qlog }

// Addrs returns the bound UDP addresses (TCP uses the same ones).
func (s *Server) Addrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]net.Addr, 0, len(s.bound))
	for _, socks := range s.bound {
		out = append(out, socks.UDP[0].LocalAddr())
	}
	return out
}

// Close stops serving and waits for every goroutine to exit.
//
// UDP readers stop reading but answer every datagram they already took off
// a socket before the socket is closed. That matters for an upgrade: the
// sockets live on in the new process, so whatever the old one leaves unread
// is served there, and whatever it read is answered here. Nothing is lost.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.closing.Store(true)
	bound := s.bound
	s.bound = nil
	groups := s.readers
	s.readers = nil
	s.rings = nil
	for _, g := range groups {
		g.wakeAll()
	}
	for _, socks := range bound {
		if socks.TCP != nil {
			_ = socks.TCP.Close() // the listening socket survives in a successor
		}
	}
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.udpWG.Wait() // every datagram taken off a socket is answered
	for _, g := range groups {
		g.close()
	}
	for _, socks := range bound {
		for _, c := range socks.UDP {
			_ = c.Close()
		}
	}
	s.wg.Wait()
	s.qlog.Close()
}

// listenUDP opens n sockets on addr; n > 1 needs reusePort.
func listenUDP(addr string, n int) ([]*UDPSocket, error) {
	socks := make([]*UDPSocket, 0, n)
	for range n {
		var u *UDPSocket
		pc, err := listenConfig.ListenPacket(context.Background(), "udp", addr)
		if err == nil {
			u, err = NewUDPSocket(pc.(*net.UDPConn)) // "udp" always yields *net.UDPConn
		}
		if err != nil {
			Sockets{UDP: socks}.close()
			return nil, err
		}
		socks = append(socks, u)
		addr = u.LocalAddr().String() // pin an ephemeral port for the others
	}
	return socks, nil
}

func (s *Server) newShard() *shard {
	st := &shard{}
	s.mu.Lock()
	s.shards = append(s.shards, st)
	s.mu.Unlock()
	return st
}

func (s *Server) serveTCP(l net.Listener, st *shard) {
	defer s.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond) // e.g. EMFILE: back off, don't spin
			continue
		}
		select {
		case s.tcpSem <- struct{}{}:
		default: // at capacity: shed load instead of queueing
			st.dropped[dropTCPCapacity].Add(1)
			_ = conn.Close()
			continue
		}
		src := remoteAddr(conn)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			<-s.tcpSem
			return
		}
		if s.perSource[src] >= s.opts.MaxTCPConnsPerSource {
			// RFC 9210 4.5: one client cannot take every connection.
			s.mu.Unlock()
			st.dropped[dropTCPCapacity].Add(1)
			_ = conn.Close()
			<-s.tcpSem
			continue
		}
		s.perSource[src]++
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(conn, src)
	}
}

func remoteAddr(conn net.Conn) netip.Addr {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// Answer answers one DNS message from src in-process, through the same
// worker code as UDP and TCP, appending the response to dst. nil: no
// response (dropped by policy). Safe for concurrent use; the deterministic
// simulator (internal/sim) drives the server this way.
func (s *Server) Answer(dst, req []byte, src netip.Addr, tcp bool) []byte {
	w := s.workers.Get().(*worker) // pool only holds *worker
	defer s.workers.Put(w)
	w.port = 0
	out := w.handleInto(dst, req, src, tcp)
	w.flushLog() // one message is a batch: hand over log records, read a fresh clock next time
	return out
}

func (s *Server) serveConn(conn net.Conn, src netip.Addr) {
	w := s.workers.Get().(*worker) // pool only holds *worker
	w.port = 0
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		w.port = uint16(a.Port) //nolint:gosec // a TCP port
	}
	defer func() {
		s.workers.Put(w)
		s.mu.Lock()
		delete(s.conns, conn)
		if s.perSource[src]--; s.perSource[src] <= 0 {
			delete(s.perSource, src)
		}
		s.mu.Unlock()
		_ = conn.Close()
		<-s.tcpSem
		s.wg.Done()
	}()
	for {
		// RFC 7766: length-prefixed messages, pipelining allowed.
		if conn.SetDeadline(time.Now().Add(s.opts.TCPIdle)) != nil {
			return
		}
		if _, err := io.ReadFull(conn, w.in[:2]); err != nil {
			return
		}
		n := int(be16(w.in))
		if n < headerLen || n > maxQuery {
			return
		}
		if _, err := io.ReadFull(conn, w.in[:n]); err != nil {
			return
		}
		resp := w.handle(w.in[:n], src, true)
		w.flushLog()
		if resp == nil {
			return
		}
		// resp aliases w.buf[2:] unless it outgrew it, so this copies nothing
		// and prefix and message go out in one write.
		msg := append(w.buf[:2], resp...)
		binary.BigEndian.PutUint16(msg, uint16(len(resp)))
		if _, err := conn.Write(msg); err != nil {
			return
		}
	}
}

var rcodeNames = map[int]string{
	rcodeSuccess: "NOERROR", rcodeFormErr: "FORMERR", rcodeServFail: "SERVFAIL",
	rcodeNXDomain: "NXDOMAIN", rcodeNotImp: "NOTIMP", rcodeRefused: "REFUSED", rcodeBadVers: "BADVERS", rcodeBadCookie: "BADCOOKIE",
}

// Collect reports the DNS counters. Cardinality is fixed in code: rcodes x
// transports, drop reasons, and so on. Shards are read, never locked.
func (s *Server) Collect(add func(telemetry.Metric)) {
	var rcodes [2][rcodeMax + 1]uint64
	var dropped [len(dropNames)]uint64
	var truncated, allDown, helped uint64
	var limited [3]uint64
	var reports [len(reportNames)]uint64
	s.mu.Lock()
	for _, st := range s.shards {
		for t := range rcodes {
			for i := range rcodes[t] {
				rcodes[t][i] += st.rcodes[t][i].Load()
			}
		}
		for i := range dropped {
			dropped[i] += st.dropped[i].Load()
		}
		truncated += st.truncated.Load()
		allDown += st.allDown.Load()
		helped += st.helped.Load()
		for i := range limited {
			limited[i] += st.limited[i].Load()
		}
		for i := range reports {
			reports[i] += st.reports[i].Load()
		}
	}
	for _, lost := range s.rings {
		dropped[dropReceiveRing] += lost()
	}
	s.mu.Unlock()

	queries := make([]telemetry.Point, 0, 16)
	for t, transport := range []string{"udp", "tcp"} {
		for _, code := range []int{rcodeSuccess, rcodeFormErr, rcodeServFail, rcodeNXDomain, rcodeNotImp, rcodeRefused, rcodeBadVers, rcodeBadCookie} {
			queries = append(queries, telemetry.Point{
				Attrs: []telemetry.Attr{{Key: "dns.rcode", Value: rcodeNames[code]}, {Key: "network.transport", Value: transport}},
				Value: int64(rcodes[t][code]), //nolint:gosec // counters fit
			})
		}
	}
	add(telemetry.Metric{Name: "gslb.dns.queries", Unit: "{query}", Help: "Queries answered, by response code and transport.", Kind: telemetry.Sum, Points: queries})
	drops := make([]telemetry.Point, len(dropNames))
	for i, n := range dropNames {
		drops[i] = telemetry.Point{Attrs: []telemetry.Attr{{Key: "reason", Value: n}}, Value: int64(dropped[i])} //nolint:gosec // counters fit
	}
	add(telemetry.Metric{Name: "gslb.dns.dropped", Unit: "{packet}", Help: "Packets not answered, by reason.", Kind: telemetry.Sum, Points: drops})
	add(telemetry.Metric{Name: "gslb.dns.truncated", Unit: "{response}", Help: "UDP responses sent with TC set.", Kind: telemetry.Sum, Points: []telemetry.Point{{Value: int64(truncated)}}}) //nolint:gosec // counters fit
	rl := make([]telemetry.Point, len(limitNames))
	for i, n := range limitNames {
		rl[i] = telemetry.Point{Attrs: []telemetry.Attr{{Key: "action", Value: n}}, Value: int64(limited[i])} //nolint:gosec // counters fit
	}
	add(telemetry.Metric{Name: "gslb.dns.ratelimited", Unit: "{response}", Help: "Responses limited by RRL, by action.", Kind: telemetry.Sum, Points: rl})
	rep := make([]telemetry.Point, len(reportNames))
	for i, n := range reportNames {
		rep[i] = telemetry.Point{Attrs: []telemetry.Attr{{Key: "error", Value: n}}, Value: int64(reports[i])} //nolint:gosec // counters fit
	}
	add(telemetry.Metric{Name: "gslb.dns.error_reports", Unit: "{report}", Help: "Errors that resolvers reported with the zones that name this server as their agent (RFC 9567): dnssec (could not validate), network (could not reach the servers), other.", Kind: telemetry.Sum, Points: rep})
	add(telemetry.Metric{Name: "gslb.dns.helped", Unit: "{query}", Help: "UDP queries answered by another CPU than the one they were steered to, because that one was behind (Linux). A high share means that the NIC spreads packets unevenly.", Kind: telemetry.Sum, Points: []telemetry.Point{{Value: int64(helped)}}}) //nolint:gosec // counters fit
	add(telemetry.Metric{Name: "gslb.dns.queue.delay", Unit: "s", Help: "Time UDP queries waited in the kernel socket buffer (Linux).", Kind: telemetry.ExpHistogram,
		Points: []telemetry.Point{{Hist: s.queueDelay.Point()}}})
	add(telemetry.Metric{Name: "gslb.dns.no_backend", Unit: "{response}", Help: "SERVFAIL answers because no backend could be answered.", Kind: telemetry.Sum, Points: []telemetry.Point{{Value: int64(allDown)}}}) //nolint:gosec // counters fit
}
