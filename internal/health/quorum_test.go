package health

import "testing"

func TestServingUp(t *testing.T) {
	// Two peers configured. Only the local probe says down: not a majority.
	if !ServingUp(false, 0, 2) {
		t.Fatal("isolated down vote withdrew the backend")
	}
	// Local and one peer down, the other abstains: 2 of 3.
	if ServingUp(false, 1, 2) {
		t.Fatal("majority down still serving")
	}
	// Local up, both peers down: 2 of 3 down.
	if ServingUp(true, 2, 2) {
		t.Fatal("peers' majority down was ignored")
	}
	// No peers: the local probe is the decision.
	if ServingUp(false, 0, 0) {
		t.Fatal("sole vantage did not withdraw")
	}
	if !ServingUp(true, 0, 0) {
		t.Fatal("sole vantage up was withdrawn")
	}
}

func TestQuorumDoesNotHideTheLocalProbe(t *testing.T) {
	s := &Status{}
	s.set(true)
	s.UseQuorum(true)
	if !s.Up() {
		t.Fatal("first quorum switch dropped the local up")
	}
	s.SetServing(false)
	if s.Up() {
		t.Fatal("majority down still served")
	}
	if !s.up.Load() {
		t.Fatal("majority decision overwrote the local probe")
	}
}
