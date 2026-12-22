package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		m, err := fetchVotes(client, base)
		if err != nil {
			d.peerReads[1].Add(1)
			// Logged when a peer starts failing, not on every read.
			if !d.peerDown[base] {
				d.log.Warn("quorum: peer does not answer, it abstains", "peer", base, "err", err)
				d.peerDown[base] = true
			}
			continue
		}
		d.peerReads[0].Add(1)
		if d.peerDown[base] {
			d.log.Info("quorum: peer answers again", "peer", base)
			delete(d.peerDown, base)
		}
		views = append(views, m)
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

// maxVotes bounds what is read from a peer. The votes are about 20 bytes
// an address; the status a 0.1 peer answers with is about 460.
const maxVotes = 32 << 20

// fetchVotes returns a peer's local probe verdicts, address -> up, from
// GET /api/v1/votes, or from GET /api/v1/status on a peer that predates it.
// A missing address is an abstention, not a down vote.
func fetchVotes(client *http.Client, base string) (map[string]bool, error) {
	base = strings.TrimRight(base, "/")
	var votes map[string]bool
	found, err := getJSON(client, base+"/api/v1/votes", &votes)
	if err != nil || found {
		return votes, err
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
	if found, err = getJSON(client, base+"/api/v1/status", &doc); err != nil || !found {
		return nil, cmp.Or(err, errors.New("no /api/v1/status"))
	}
	votes = map[string]bool{}
	for _, d := range doc.Domains {
		for _, b := range d.Backends {
			if b.Checked {
				votes[b.Addr] = b.LocalUp
			}
		}
	}
	return votes, nil
}

// getJSON decodes url's JSON answer into v. found is false on a 404.
func getJSON(client *http.Client, url string, v any) (found bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("%s: %s", url, resp.Status)
	}
	// A body cut at the limit fails to decode: an error, never a partial view.
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxVotes)).Decode(v); err != nil {
		return false, fmt.Errorf("%s: %w", url, err)
	}
	return true, nil
}
