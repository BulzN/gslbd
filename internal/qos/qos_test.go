package qos

import (
	"math"
	"math/rand/v2"
	"testing"
)

func near(t *testing.T, what string, got, want, rel float64) {
	t.Helper()
	if math.Abs(got-want) > rel*math.Abs(want) {
		t.Errorf("%s = %.6g, want %.6g", what, got, want)
	}
}

// For independent loss the chain must give the closed forms of Chen, Toueg and
// Aguilera: (p^-fall - 1)/(1-p) and ((1-p)^-rise - 1)/p.
func TestIndependentLossMatchesTheClosedForm(t *testing.T) {
	for _, p := range []float64{0.001, 0.01, 0.1, 0.3, 0.5} {
		g := Independent(p)
		near(t, "loss", g.Loss(), p, 1e-12)
		for _, f := range []int{1, 2, 3, 5, 8} {
			near(t, "ToFall", g.ToFall(f), (math.Pow(p, -float64(f))-1)/(1-p), 1e-9)
		}
		for _, r := range []int{1, 2, 3, 6} {
			near(t, "ToRise", g.ToRise(r), (math.Pow(1-p, -float64(r))-1)/p, 1e-9)
		}
	}
}

// Bursts make false downs far more likely than the independent formula says.
func TestBurstsAreWorse(t *testing.T) {
	const p, fall = 0.01, 3
	ind := Independent(p).ToFall(fall)
	for _, burst := range []float64{2, 3, 5, 10} {
		g := NewGilbert(p, burst)
		near(t, "loss", g.Loss(), p, 1e-12)
		near(t, "burst", g.Burst(), burst, 1e-12)
		got := g.ToFall(fall)
		t.Logf("1%% loss in bursts of %v: a false down every %.0f probes, independent %.3g", burst, got, ind)
		// Not monotone in the burst length: longer bursts are rarer at the
		// same mean loss. All of them are far worse than independent loss.
		if got > ind/100 {
			t.Errorf("burst %v: %.0f probes is not far below the independent %.0f", burst, got, ind)
		}
	}
}

// A Monte Carlo of the channel and the counter agrees with the chain.
func TestChainAgreesWithSimulation(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	g := NewGilbert(0.2, 4)
	const fall, rise, runs = 4, 3, 40000
	var toFall, toRise, lost float64
	for range runs {
		bad := false // just succeeded
		run, n := 0, 0
		for run < fall {
			n++
			if bad {
				bad = r.Float64() >= g.B
			} else {
				bad = r.Float64() < g.A
			}
			if bad {
				run++
			} else {
				run = 0
			}
		}
		toFall += float64(n)
		bad, run, n = true, 0, 0 // just failed
		for run < rise {
			n++
			if bad {
				bad = r.Float64() >= g.B
			} else {
				bad = r.Float64() < g.A
			}
			if bad {
				run = 0
				lost++
			} else {
				run++
			}
		}
		toRise += float64(n)
	}
	near(t, "ToFall", toFall/runs, g.ToFall(fall), 0.03)
	near(t, "ToRise", toRise/runs, g.ToRise(rise), 0.03)
	near(t, "LostToRise", lost/runs, g.LostToRise(rise), 0.03)
}

func TestCusumIncrements(t *testing.T) {
	c := NewCusum(0.01, 0.25, 24*3600/2) // a day at a 2 s interval
	if c.Succ != 4 || c.Fail < 40 || c.Fail > 47 || c.H < 140 || c.H > 175 {
		t.Fatalf("%+v", c)
	}
	// The break-even loss: about 8%.
	if d := c.Drift(); d < 0.07 || d > 0.095 {
		t.Errorf("drift %.3f", d)
	}
}

// Lorden: the mean time between false alarms is at least e^h, and the integer
// detector rounds so that this holds for it.
func TestCusumMeetsTheFalseAlarmTarget(t *testing.T) {
	for _, target := range []float64{1e3, 1e4, 4e4} {
		c := NewCusum(0.01, 0.25, target)
		got := c.ToAlarm(Independent(0.01))
		if got < target {
			t.Errorf("target %.0f probes between false alarms, chain says %.0f (%+v)", target, got, c)
		}
		t.Logf("target %.0f: H=%d, exact %.3g", target, c.H, got)
	}
}

// A dead backend is found as fast as a small fall, and a lossy one in tens of
// probes, where the consecutive counter practically never sees it.
func TestCusumFindsGrayFailure(t *testing.T) {
	c := NewCusum(0.01, 0.25, 43200)
	dead := c.ToAlarm(Independent(0.999999))
	gray := c.ToAlarm(Independent(0.25))
	half := c.ToAlarm(Independent(0.5))
	t.Logf("delay in probes: dead %.1f, 50%% loss %.1f, 25%% loss %.1f", dead, half, gray)
	if dead > 6 || half > 12 || gray > 40 {
		t.Errorf("too slow: dead %.1f, half %.1f, gray %.1f", dead, half, gray)
	}
	// The consecutive counter at fall 3, for 25% loss: runs of 3 failures.
	if cons := Independent(0.25).ToFall(3); cons < 3*gray {
		t.Errorf("consecutive counter takes %.0f probes, cusum %.0f", cons, gray)
	}
	// Below the break-even loss the sum drifts down, so the time to alarm grows
	// exponentially as the loss falls.
	below, lower := c.ToAlarm(Independent(0.04)), c.ToAlarm(Independent(0.02))
	t.Logf("4%% loss alarms after %.0f probes, 2%% after %.0f", below, lower)
	if below < 10*gray || lower < 10*below {
		t.Errorf("below the break-even: 4%% %.0f, 2%% %.0f, 25%% %.0f", below, lower, gray)
	}
}

// How much of the time a lossy backend is still served.
func TestDutyCycle(t *testing.T) {
	g := Independent(0.25)
	c := NewCusum(0.01, 0.25, 43200)
	cons := DutyConsecutive(g, 2, 3)
	cus8 := c.Duty(g, 8)
	t.Logf("25%% loss: served %.0f%% of the time by fall 3 rise 2, %.0f%% by cusum with rise 8, %.0f%% with rise 2", cons*100, cus8*100, c.Duty(g, 2)*100)
	if cons < 0.9 || cus8 > 0.5 || c.Duty(g, 2) < cus8 {
		t.Errorf("duty: consecutive %.2f, cusum rise 8 %.2f", cons, cus8)
	}
}
