// Package detect scores session behavior with deterministic rules.
package detect

import (
	"fmt"
	"time"

	"github.com/adi-pr/mirage/internal/timeline"
)

// Config holds the thresholds for every rule.
type Config struct {
	PortBreadthWindow      time.Duration // how far back R1 looks
	PortBreadthBaseline    int           // distinct ports allowed before R1 scores
	PortBreadthMax         int           // most points R1 can give
	ConnectionRateWindow   time.Duration // how far back R2 looks
	ConnectionRateBaseline int           // amount of SYNs allowed before R2 scores
	ConnectionRateMax      int           // most points R2 can give
	SuspectUp              int           // score that raises a session to SUSPECTED (20)
	SuspectDown            int           // below this, SUSPECTED drops (10)
	ConfirmUp              int           // score that raises a session to CONFIRMED (40)
	ConfirmDown            int           // below this, CONFIRMED drops (25)
}

// DefaultConfig returns the thresholds from docs/phase2.md.
func DefaultConfig() Config {
	return Config{
		PortBreadthWindow:      60 * time.Second,
		PortBreadthBaseline:    5,
		PortBreadthMax:         100,
		ConnectionRateWindow:   time.Second,
		ConnectionRateBaseline: 10,
		ConnectionRateMax:      50,
		SuspectUp:              20,
		SuspectDown:            10,
		ConfirmUp:              40,
		ConfirmDown:            25,
	}
}

// Result is what one rule found.
type Result struct {
	Rule   string `json:"rule"`   // which rule produced this, e.g. "port_breadth"
	Points int    `json:"points"` // points this rule adds to the score
	Detail string `json:"detail"` // human-readable reason, e.g. "42 distinct ports in 60s"
}

// inWindow reports whether t is in (now − window, now]. Entries later than now
// are excluded, so an out-of-order event is never scored with later evidence.
func inWindow(t, now time.Time, window time.Duration) bool {
	return t.After(now.Add(-window)) && !t.After(now)
}

// PortBreadth (R1) counts distinct destination ports among timeline entries
// in (now − window, now]. Points are the count minus the baseline,
// at least 0 and at most the max.
func PortBreadth(tl timeline.Timeline, now time.Time, cfg Config) Result {
	distinctPorts := make(map[uint16]struct{})

	for _, e := range tl {
		if !inWindow(e.Time, now, cfg.PortBreadthWindow) {
			continue
		}

		distinctPorts[e.Port] = struct{}{}
	}

	count := len(distinctPorts)

	points := min(max(count-cfg.PortBreadthBaseline, 0), cfg.PortBreadthMax)

	return Result{
		Rule:   "port_breadth",
		Points: points,
		Detail: fmt.Sprintf("%d distinct ports in %s", count, cfg.PortBreadthWindow),
	}
}

// ConnectionRate (R2) counts SYNs among timeline entries in (now − window, now].
// Points are the count minus the baseline,
// at least 0 and at most the max.
func ConnectionRate(tl timeline.Timeline, now time.Time, cfg Config) Result {
	count := 0

	for _, e := range tl {
		if !inWindow(e.Time, now, cfg.ConnectionRateWindow) {
			continue
		}
		count++
	}

	points := min(max(count-cfg.ConnectionRateBaseline, 0), cfg.ConnectionRateMax)

	return Result{
		Rule:   "connection_rate",
		Points: points,
		Detail: fmt.Sprintf("%d SYNs in %s", count, cfg.ConnectionRateWindow),
	}
}

// Evaluation is the combined outcome of every rule.
type Evaluation struct {
	Score   int      // sum of every rule's points
	Results []Result // one per rule, in rule order
}

// Evaluate runs every rule over tl as of now.
func Evaluate(tl timeline.Timeline, now time.Time, cfg Config) Evaluation {
	r1 := PortBreadth(tl, now, cfg)
	r2 := ConnectionRate(tl, now, cfg)

	s := r1.Points + r2.Points

	return Evaluation{
		Score:   s,
		Results: []Result{r1, r2},
	}
}
