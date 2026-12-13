package sim

import (
	"net/http"
	"sync/atomic"
)

// countingHandler answers 500 with probability p and counts requests.
func countingHandler(n *atomic.Int64, w *world, p float64) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		if w.float() < p {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		rw.WriteHeader(http.StatusOK)
	})
}
