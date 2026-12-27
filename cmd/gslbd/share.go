package main

import (
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/BulzN/gslbd/internal/admin"
	"github.com/BulzN/gslbd/internal/state"
)

// How long a peer may take. Before the first answer a wrong one is worse than a
// late one, so that read has time for a new connection over a long and lossy
// way: a lost SYN alone costs a second.
const (
	shareTimeout      = 500 * time.Millisecond
	shareStartTimeout = 3 * time.Second
)

// shareLoop takes over the overrides of the peers once a second.
func (d *daemon) shareLoop(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			d.share(shareTimeout)
		}
	}
}

// share reads the overrides of every peer at once and merges them. Every node
// does this with its peers, so one that is reached only through another gets
// them too, a round later (Demers et al., "Epidemic Algorithms for Replicated
// Database Maintenance", 1987).
func (d *daemon) share(timeout time.Duration) {
	h := d.running().cfg.Health
	if !h.ShareOverrides {
		return
	}
	type read struct {
		overrides map[netip.Addr]state.Stamped
		err       error
	}
	reads := make([]read, len(h.Peers))
	var wg sync.WaitGroup
	for i, base := range h.Peers {
		wg.Go(func() {
			reads[i].overrides, reads[i].err = d.fetchShared(base, timeout)
		})
	}
	wg.Wait()
	for i, base := range h.Peers {
		var merged []state.Merged
		err := reads[i].err
		if err == nil {
			merged, err = d.pins.Merge(reads[i].overrides)
		}
		for _, m := range merged {
			d.log.Info("override taken over", "peer", base, "addr", m.Addr, "from", m.From.String(), "to", m.To.String())
		}
		if err != nil {
			d.shareReads[1].Add(1)
		} else {
			d.shareReads[0].Add(1)
		}
		// Logged when it starts and when it ends, not on every read.
		if failing := err != nil; failing != d.shareDown[base] {
			d.shareDown[base] = failing
			if failing {
				d.log.Warn("overrides are not shared with a peer", "peer", base, "err", err)
			} else {
				d.log.Info("overrides are shared with the peer again", "peer", base)
			}
		}
	}
}

// fetchShared returns a peer's overrides, once it has proven that it holds the
// same admin token.
func (d *daemon) fetchShared(base string, timeout time.Duration) (map[netip.Addr]state.Stamped, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	nonce := crand.Text()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/shared?nonce="+nonce, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("it does not share them (health.share_overrides)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("it answers %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVotes))
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(resp.Header.Get(admin.ProofHeader)), []byte(admin.Proof(d.token, nonce, body))) {
		return nil, errors.New("its admin token is not the one of this node")
	}
	var m map[netip.Addr]state.Stamped
	return m, json.Unmarshal(body, &m)
}
