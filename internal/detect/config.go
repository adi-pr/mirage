package detect

import (
	"errors"
	"fmt"
	"time"
)

// Validate reports every threshold that is out of range or inconsistent
// with another, joined into one error. It returns nil for a usable Config.
func (c Config) Validate() error {
	var errs []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}

	check(c.PortBreadthWindow > 0, "port-breadth window must be positive, got %s", c.PortBreadthWindow)
	check(c.PortBreadthBaseline >= 0, "port-breadth baseline must not be negative, got %d", c.PortBreadthBaseline)
	check(c.PortBreadthMax >= 0, "port-breadth max must not be negative, got %d", c.PortBreadthMax)
	check(c.ConnectionRateWindow > 0, "connection-rate window must be positive, got %s", c.ConnectionRateWindow)
	check(c.ConnectionRateBaseline >= 0, "connection-rate baseline must not be negative, got %d", c.ConnectionRateBaseline)
	check(c.ConnectionRateMax >= 0, "connection-rate max must not be negative, got %d", c.ConnectionRateMax)

	// A threshold of 0 would put every host in that state on its first packet,
	// or keep it there forever.
	check(c.SuspectDown >= 1, "suspect-down must be at least 1, got %d", c.SuspectDown)
	check(c.ConfirmDown >= 1, "confirm-down must be at least 1, got %d", c.ConfirmDown)

	// Each state must be harder to enter than to stay in, or it flaps.
	check(c.SuspectDown <= c.SuspectUp, "suspect-down (%d) must not be above suspect-up (%d)", c.SuspectDown, c.SuspectUp)
	check(c.ConfirmDown <= c.ConfirmUp, "confirm-down (%d) must not be above confirm-up (%d)", c.ConfirmDown, c.ConfirmUp)
	check(c.SuspectUp <= c.ConfirmUp, "suspect-up (%d) must not be above confirm-up (%d)", c.SuspectUp, c.ConfirmUp)

	// A threshold above the highest possible score can never be reached.
	maxScore := c.PortBreadthMax + c.ConnectionRateMax
	check(c.ConfirmUp <= maxScore, "confirm-up (%d) is above the highest possible score (%d)", c.ConfirmUp, maxScore)

	return errors.Join(errs...)
}

// TimelineNeeds returns how far back and how many entries a session's timeline
// must keep for every rule to see all its evidence and reach its max.
func (c Config) TimelineNeeds() (window time.Duration, entries int) {
	window = max(c.PortBreadthWindow, c.ConnectionRateWindow)
	// R1 needs baseline+max distinct ports; R2 needs baseline+max SYNs.
	entries = max(c.PortBreadthBaseline+c.PortBreadthMax, c.ConnectionRateBaseline+c.ConnectionRateMax)
	return window, entries
}
