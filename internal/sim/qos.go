package sim

import (
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/BulzN/gslbd/internal/qos"
)

// gilbertHandler answers 500 while the Gilbert channel g is in its bad state,
// moving the channel once per request, and counts requests.
func gilbertHandler(n *atomic.Int64, w *world, g qos.Gilbert) http.Handler {
	var mu sync.Mutex
	bad := false
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		mu.Lock()
		if bad {
			bad = w.float() >= g.B
		} else {
			bad = w.float() < g.A
		}
		lose := bad
		mu.Unlock()
		if lose {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		rw.WriteHeader(http.StatusOK)
	})
}
