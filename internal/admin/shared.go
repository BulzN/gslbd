package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// MinSharedToken is the shortest admin token that nodes may share overrides
// with. Whoever can reach the admin port can collect proofs and try tokens
// against them offline, so it has to be a random one.
const MinSharedToken = 32

// ProofHeader carries the Proof of an answer of GET /api/v1/shared and
// GET /api/v1/votes.
const ProofHeader = "Gslbd-Proof"

// Proof authenticates body as coming from a node that holds token, for the
// request that sent nonce, so that nobody between two nodes can make up,
// change or replay it. The token itself is never sent. HMAC-SHA-256 is
// RFC 2104 with FIPS 180-4.
func Proof(token, nonce string, body []byte) string {
	m := hmac.New(sha256.New, []byte(token))
	_, _ = m.Write([]byte("gslbd overrides 1\x00" + nonce + "\x00"))
	_, _ = m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}
