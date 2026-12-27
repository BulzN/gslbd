// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// waiting holds the queries of one address whose answer needs a signature that
// nobody made yet. A signature takes 20 to 60 us, over 100 times an ordinary
// answer, and with affinity and several answers the client decides how many are
// needed. In the order of arrival, one client could hold up all others.
//
// So ordinary queries go first. A reader answers what it received and makes one
// signature between two batches. An ordinary query then waits for one signature
// for each reader, however many are asked for. Interrupting the long work to
// get there (Kaffes et al., "Shinjuku", NSDI 2019) is not needed when it is
// known beforehand which requests are long (Demoulin et al., "When Idling is
// Ideal", SOSP 2021).
type waiting struct {
	n  atomic.Int64 // queries in q. Every reader looks at it before it sleeps
	_  [120]byte
	mu sync.Mutex
	at uint64 // position of the oldest one
	q  []waitingQuery
}

// waitingMax bounds the queue, and with it the wait to 60 ms on one CPU. When
// it is full, clients ask for more than this host can sign.
const waitingMax = 1024

// waitingQuery is a slot of a batch: a query, who sent it and what the kernel
// said about it.
type waitingQuery struct {
	from            unix.RawSockaddrInet6
	fromLen, reqLen uint32
	ctlLen          int
	ctl             [ctlWords]uint64
	req             [maxQuery]byte // any size may wait, or padding would be a way around the queue
}

// put copies query i of b into the queue. It reports false when there is no
// room.
func (q *waiting) put(b *batch, i int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := uint64(q.n.Load()) //nolint:gosec // not negative
	if n == waitingMax {
		return false
	}
	if q.q == nil { // 4 MB, which most servers never need
		q.q = make([]waitingQuery, waitingMax)
	}
	e, in := &q.q[(q.at+n)%waitingMax], &b.in[i]
	e.from, e.fromLen, e.reqLen = b.names[i], in.hdr.Namelen, in.len
	e.ctl, e.ctlLen = b.inCtl[i], int(in.hdr.Controllen)
	copy(e.req[:], b.reqs[i][:in.len])
	q.n.Add(1)
	return true
}

// take moves the oldest query into slot 0 of b, as if it had just been
// received. It returns how many queries it moved, 0 or 1.
func (q *waiting) take(b *batch) int {
	if q.n.Load() == 0 {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n.Load() == 0 {
		return 0
	}
	e, in := &q.q[q.at%waitingMax], &b.in[0]
	b.names[0], in.hdr.Namelen, in.len = e.from, e.fromLen, e.reqLen
	b.inCtl[0] = e.ctl
	in.hdr.SetControllen(e.ctlLen)
	copy(b.reqs[0][:], e.req[:e.reqLen])
	q.at++
	q.n.Add(-1)
	return 1
}
