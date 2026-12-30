package main

import (
	"cmp"
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BulzN/gslbd/internal/admin"
	"github.com/BulzN/gslbd/internal/config"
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

// running is the active generation, empty before the first one is applied.
func (d *daemon) running() generation {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.gens {
		if g.id == d.active {
			return g
		}
	}
	return generation{cfg: &config.Config{}}
}

func (d *daemon) vote(client *http.Client) {
	peers := d.running().cfg.Health.Peers
	if len(peers) == 0 {
		return
	}
	snap := d.snap.Load()
	if snap == nil {
		return
	}
	// All peers at once: a round takes as long as the slowest peer (at most
	// the client's timeout), not the sum over the peers.
	type read struct {
		votes map[string]bool
		err   error
	}
	reads := make([]read, len(peers))
	var wg sync.WaitGroup
	for i, base := range peers {
		wg.Go(func() {
			reads[i].votes, reads[i].err = fetchVotes(client, base, d.token)
		})
	}
	wg.Wait()
	views := make([]map[string]bool, 0, len(peers))
	for i, base := range peers {
		if err := reads[i].err; err != nil {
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
		views = append(views, reads[i].votes)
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
				down, key := 0, b.VoteKey()
				for _, v := range views {
					up, ok := v[key]
					// A 0.1 peer keys by IP. A missing probe key is then
					// looked up as the address, which is what that peer sent.
					if !ok {
						up, ok = v[b.Addr.String()]
					}
					if ok && !up {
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
// an address, and the status a 0.1 peer answers with is about 460.
const maxVotes = 32 << 20

// fetchVotes returns a peer's local probe verdicts from GET /api/v1/votes
// (probe address:port -> up), or from GET /api/v1/status on a peer that
// predates it (address -> up). When token is long enough to share across
// nodes, /api/v1/votes must carry a matching Proof for a fresh nonce.
// A missing key is an abstention, not a down vote.
func fetchVotes(client *http.Client, base, token string) (map[string]bool, error) {
	base = strings.TrimRight(base, "/")
	var votes map[string]bool
	nonce := crand.Text()
	found, err := getJSON(client, base+"/api/v1/votes?nonce="+nonce, token, nonce, &votes)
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
	if found, err = getJSON(client, base+"/api/v1/status", "", "", &doc); err != nil || !found {
		return nil, cmp.Or(err, errors.New("no /api/v1/status"))
	}
	votes = map[string]bool{}
	for _, d := range doc.Domains {
		for _, b := range d.Backends {
			if b.Checked {
				// 0.1 status names the answer address, not the probe port.
				votes[b.Addr] = b.LocalUp
			}
		}
	}
	return votes, nil
}

// getJSON decodes url's JSON answer into v. found is false on a 404.
// When nonce is set and token is long enough, the answer must carry a Proof.
func getJSON(client *http.Client, url, token, nonce string, v any) (found bool, err error) {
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVotes))
	if err != nil {
		return false, fmt.Errorf("%s: %w", url, err)
	}
	if nonce != "" && len(token) >= admin.MinSharedToken && !hmac.Equal([]byte(resp.Header.Get(admin.ProofHeader)), []byte(admin.Proof(token, nonce, body))) {
		return false, errors.New("its admin token is not the one of this node")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return false, fmt.Errorf("%s: %w", url, err)
	}
	return true, nil
}
