package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/state"
)

// quorumLoop pulls each peer's local probe results and withdraws a backend
// only when down votes are a strict majority. Silent peers abstain.
func (d *daemon) quorumLoop(stop <-chan struct{}) {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	d.vote(client)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			d.vote(client)
		}
	}
}

func (d *daemon) peerURLs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.gens {
		if g.id == d.active {
			return append([]string(nil), g.cfg.Health.Peers...)
		}
	}
	return nil
}

func (d *daemon) vote(client *http.Client) {
	peers := d.peerURLs()
	if len(peers) == 0 {
		return
	}
	snap := d.snap.Load()
	if snap == nil {
		return
	}
	views := make([]map[string]bool, 0, len(peers))
	for _, base := range peers {
		if m, ok := fetchLocal(client, base); ok {
			views = append(views, m)
		}
	}
	seen := map[*health.Status]struct{}{}
	for _, dom := range snap.Domains {
		for _, bs := range [][]state.Backend{dom.V4, dom.V6} {
			for i := range bs {
				b := &bs[i]
				if b.Health == nil {
					continue
				}
				if _, ok := seen[b.Health]; ok {
					continue
				}
				seen[b.Health] = struct{}{}
				info := b.Health.Info()
				localUp := info.Checked && info.Up
				down := 0
				for _, v := range views {
					if up, ok := v[b.Addr.String()]; ok && !up {
						down++
					}
				}
				b.Health.UseQuorum(true)
				b.Health.SetServing(health.ServingUp(localUp, down, len(peers)))
			}
		}
	}
}

// fetchLocal returns addr -> local_up for checked backends. A missing
// address is an abstention, not a down vote.
func fetchLocal(client *http.Client, base string) (map[string]bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/status", nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, false
	}
	var doc struct {
		Domains []struct {
			Backends []struct {
				Addr    string `json:"addr"`
				LocalUp bool   `json:"local_up"`
				Checked bool   `json:"checked"`
			} `json:"backends"`
		} `json:"domains"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil, false
	}
	out := map[string]bool{}
	for _, d := range doc.Domains {
		for _, b := range d.Backends {
			if b.Checked {
				out[b.Addr] = b.LocalUp
			}
		}
	}
	return out, true
}
