package health

// ServingUp is the DNS verdict for one backend given this node's local
// probe and the peer votes. nPeers is the number of configured peers, not
// the number that answered. A peer that did not answer, or that does not
// know the backend, abstains: it is not a down vote, and it still counts
// in the denominator. The backend is withdrawn only when down votes are a
// strict majority of (1 + nPeers). One isolated node therefore cannot
// withdraw a backend the others have not also seen fail.
func ServingUp(localUp bool, peerDown int, nPeers int) bool {
	down := peerDown
	if !localUp {
		down++
	}
	n := 1 + nPeers
	return down*2 <= n
}
