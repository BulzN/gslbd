// Package qos is the mathematics of the health checker as a failure
// detector. It has no dependencies, so that the checker, the configuration
// check and the tests all use the same numbers.
//
// Two things are modelled.
//
// The loss of probes. A probe of a healthy backend can still fail, and
// failures come in bursts more than in a coin flip, because what causes them
// (a garbage collection pause, a flapping route, an overloaded queue) lasts
// longer than one probe interval. The standard model is the Gilbert channel
// (Gilbert 1960, with Elliott 1963 for the version with loss in both states),
// a two state Markov chain: in the good state probes succeed, in the bad state
// they fail, and the chain moves between them with fixed probabilities. Yajnik,
// Moon, Kurose and Towsley (INFOCOM 1999) measured the temporal dependence of
// packet loss and showed that a model of this kind fits it, and that
// independent loss does not.
//
// The detectors. The consecutive counter marks a backend down after fall
// failures in a row. The CUSUM of Page (1954) adds, for every failure, the
// log likelihood ratio of "this backend loses probes at the failed rate" to
// "at the healthy rate", subtracts the (smaller) ratio for every success, never
// lets the sum fall below zero, and marks the backend down when the sum
// reaches a threshold. Moustakides (1986) proved this is the fastest detector
// for a given time between false alarms, in Lorden's (1971) worst case sense,
// and Lorden proved that with threshold h the mean time between false alarms is
// at least e^h samples. The consecutive counter is a CUSUM that only sees
// total failure.
//
// Everything here is exact: the expected times are solved from the Markov
// chain of the detector and the channel, not simulated and not approximated.
package qos

import (
	"math"
)

// Gilbert is the two state loss channel. A is the probability of going from
// the good state to the bad one between two probes, B of coming back. The
// probe sees the state: it succeeds in the good state and fails in the bad.
type Gilbert struct{ A, B float64 }

// NewGilbert returns the channel with mean loss rate p and mean burst length
// burst, in probes. A burst is a run of consecutive failures. Independent
// loss is the case burst = 1/(1-p). It panics if the values are impossible
// (0 < p < 1, burst >= 1), which the callers check.
func NewGilbert(p, burst float64) Gilbert {
	if !(p > 0 && p < 1 && burst >= 1) {
		panic("qos: need 0 < p < 1 and burst >= 1")
	}
	b := 1 / burst
	return Gilbert{A: b * p / (1 - p), B: b}
}

// Independent returns the channel that loses each probe on its own with
// probability p.
func Independent(p float64) Gilbert { return NewGilbert(p, 1/(1-p)) }

// Loss is the long run share of failed probes, A / (A + B).
func (g Gilbert) Loss() float64 { return g.A / (g.A + g.B) }

// Burst is the mean length of a run of failures, 1 / B.
func (g Gilbert) Burst() float64 { return 1 / g.B }

// ToFall is the expected number of probes until fall failures in a row, from
// a backend that has just succeeded. It is the mean time to a false "down"
// when the backend is healthy. For independent loss it is
// (p^-fall - 1) / (1 - p), the closed form of Chen, Toueg and Aguilera (2002).
//
// The chain has the states G (good) and B_r (bad, r failures so far). From B_r
// the next probe fails again with probability 1-B, or ends the run. Writing
// E(B_r) = alpha_r + beta_r E(G) from r = fall-1 downwards, and solving the
// equation for G, gives E(G) = (1 + A alpha_1) / (A (1-B)^(fall-1)) where
// alpha_1 is the sum of (1-B)^i for i below fall-1. It is written without any
// subtraction of nearly equal numbers, so it stays exact when the answer is
// 10^24 probes and a direct solve of the chain would return noise.
func (g Gilbert) ToFall(fall int) float64 {
	return hit(g.A, g.B, fall)
}

// ToRise is the expected number of probes until rise successes in a row, from
// a backend whose last probe failed. It is how long a falsely downed healthy
// backend stays down. For independent loss it is ((1-p)^-rise - 1) / p. It is
// ToFall with the two states swapped.
func (g Gilbert) ToRise(rise int) float64 {
	return hit(g.B, g.A, rise)
}

// LostToRise is how many of the ToRise probes fail. Each run of failures has
// 1/B probes, of which the first run's first is the one that already failed,
// and after each run the next rise probes all succeed with probability
// (1-A)^(rise-1), or a new run starts.
func (g Gilbert) LostToRise(rise int) float64 {
	q := math.Pow(1-g.A, float64(rise-1))
	return (1-g.B)/g.B + (1-q)/q/g.B
}

// hit is the expected number of steps of a two state chain until n visits to
// one state in a row, starting from the other. enter is the probability of
// entering the counted state and leave of leaving it.
func hit(enter, leave float64, n int) float64 {
	stay := 1 - leave
	var alpha, pow float64 // sum and power of stay, for i < n-1
	pow = 1
	for i := 0; i < n-1; i++ {
		alpha += pow
		pow *= stay
	}
	return (1 + enter*alpha) / (enter * pow)
}

// Cycle is the mean time between false downs of the consecutive detector, in
// probes: one run of fall failures and one run of rise successes.
func (g Gilbert) Cycle(rise, fall int) float64 { return g.ToFall(fall) + g.ToRise(rise) }

// Cusum is Page's detector with integer increments, so its chain is finite.
// A failure adds Fail, a success subtracts Succ, the sum stays at or above 0,
// and reaching H raises the alarm.
type Cusum struct{ Fail, Succ, H int }

// NewCusum returns the detector for a healthy loss rate healthy and a failed
// loss rate failed (0 < healthy < failed < 1), with at least meanProbes probes
// between false alarms when probes are lost independently at the healthy rate.
//
// The exact increments are the log likelihood ratios
//
//	on a failure   ln(failed/healthy)
//	on a success   ln((1-healthy)/(1-failed))   (subtracted)
//
// They are scaled so that the second is the integer 4, and the first is
// rounded down. Then the integer sum never exceeds the exact sum divided by the
// scale, so the integer detector cannot alarm before the exact one does, and
// Lorden's bound still holds: the threshold is the exact one, h = ln
// meanProbes, rounded up. The price of rounding is a slightly slower alarm.
func NewCusum(healthy, failed, meanProbes float64) Cusum {
	lf := math.Log(failed / healthy)
	ls := math.Log((1 - healthy) / (1 - failed))
	u := ls / 4
	return Cusum{
		Fail: max(1, int(lf/u)),
		Succ: 4,
		H:    max(1, int(math.Ceil(math.Log(math.Max(meanProbes, math.E))/u))),
	}
}

// Drift is the loss rate at which the sum neither rises nor falls: above it
// the detector will alarm, below it it never will, however long it waits.
func (c Cusum) Drift() float64 { return float64(c.Succ) / float64(c.Fail+c.Succ) }

// ToAlarm is the expected number of probes until the alarm, starting from a
// sum of 0 and a channel in its stationary state. For a backend that works it
// is the mean time between false alarms. For a failing one, with the channel
// of its real loss, it is the detection delay.
func (c Cusum) ToAlarm(g Gilbert) float64 {
	h := c.H
	// State (s, ch): s in [0,h), ch 0 good, 1 bad, index ch*h + s. The channel
	// moves first, the probe sees the new state, and the sum follows.
	n := 2 * h
	m := newSystem(n)
	for ch := 0; ch < 2; ch++ {
		for s := 0; s < h; s++ {
			row := ch*h + s
			m.rhs[row] = 1
			m.a[row][row] += 1
			pBad := g.A
			if ch == 1 {
				pBad = 1 - g.B
			}
			// next channel bad: a failure
			if ns := s + c.Fail; ns < h {
				m.a[row][h+ns] -= pBad
			} // else: the alarm, absorbed
			// next channel good: a success
			m.a[row][max(0, s-c.Succ)] -= 1 - pBad
		}
	}
	e := m.solve()
	piBad := g.Loss()
	return (1-piBad)*e[0] + piBad*e[h]
}

// Duty is the share of time a backend that loses probes as channel g is
// served: the time up before the alarm over the time up plus the time down
// until rise successes in a row bring it back.
func (c Cusum) Duty(g Gilbert, rise int) float64 {
	up, down := c.ToAlarm(g), g.ToRise(rise)
	return up / (up + down)
}

// DutyConsecutive is Duty for the consecutive detector with fall failures.
func DutyConsecutive(g Gilbert, rise, fall int) float64 {
	up, down := g.ToFall(fall), g.ToRise(rise)
	return up / (up + down)
}

// system is a dense linear system a x = rhs.
type system struct {
	a   [][]float64
	rhs []float64
}

func newSystem(n int) *system {
	a := make([][]float64, n)
	for i := range a {
		a[i] = make([]float64, n)
	}
	return &system{a: a, rhs: make([]float64, n)}
}

// solve is Gaussian elimination with partial pivoting. The systems here are
// M-matrices (I minus a substochastic matrix), for which it is stable.
func (m *system) solve() []float64 {
	n := len(m.rhs)
	for col := 0; col < n; col++ {
		piv := col
		for r := col + 1; r < n; r++ {
			if math.Abs(m.a[r][col]) > math.Abs(m.a[piv][col]) {
				piv = r
			}
		}
		m.a[col], m.a[piv] = m.a[piv], m.a[col]
		m.rhs[col], m.rhs[piv] = m.rhs[piv], m.rhs[col]
		for r := col + 1; r < n; r++ {
			f := m.a[r][col] / m.a[col][col]
			if f == 0 {
				continue
			}
			for c := col; c < n; c++ {
				m.a[r][c] -= f * m.a[col][c]
			}
			m.rhs[r] -= f * m.rhs[col]
		}
	}
	x := make([]float64, n)
	for r := n - 1; r >= 0; r-- {
		v := m.rhs[r]
		for c := r + 1; c < n; c++ {
			v -= m.a[r][c] * x[c]
		}
		x[r] = v / m.a[r][r]
	}
	return x
}
