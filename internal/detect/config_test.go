package detect

import (
	"strings"
	"testing"
	"time"
)

func TestDefaultConfigIsValid(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Errorf("DefaultConfig().Validate() = %v, want nil", err)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*Config)
		wantErr string // a piece of the expected message
	}{
		{"zero port window", func(c *Config) { c.PortBreadthWindow = 0 }, "port-breadth window"},
		{"negative rate window", func(c *Config) { c.ConnectionRateWindow = -time.Second }, "connection-rate window"},
		{"negative port baseline", func(c *Config) { c.PortBreadthBaseline = -1 }, "port-breadth baseline"},
		{"negative rate max", func(c *Config) { c.ConnectionRateMax = -1 }, "connection-rate max"},
		{"suspect-down 0", func(c *Config) { c.SuspectDown = 0 }, "suspect-down must be at least 1"},
		{"confirm-down 0", func(c *Config) { c.ConfirmDown = 0 }, "confirm-down must be at least 1"},
		{"suspect-down above suspect-up", func(c *Config) { c.SuspectDown = 30 }, "suspect-down (30)"},
		{"confirm-down above confirm-up", func(c *Config) { c.ConfirmDown = 45 }, "confirm-down (45)"},
		{"suspect-up above confirm-up", func(c *Config) { c.SuspectUp = 41 }, "suspect-up (41)"},
		{"confirm-up unreachable", func(c *Config) { c.ConfirmUp = 151 }, "highest possible score (150)"},
		// Boundaries that are allowed.
		{"downs equal ups", func(c *Config) { c.SuspectDown, c.ConfirmDown = 20, 40 }, ""},
		{"confirm-up at max score", func(c *Config) { c.ConfirmUp = 150 }, ""},
		{"zero baselines", func(c *Config) { c.PortBreadthBaseline, c.ConnectionRateBaseline = 0, 0 }, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.change(&cfg)
			err := cfg.Validate()

			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("Validate() = nil, want an error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("Validate() = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// Every problem is reported at once, not just the first.
func TestValidateReportsAllErrors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PortBreadthWindow = 0
	cfg.SuspectDown = 0

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "port-breadth window") || !strings.Contains(err.Error(), "suspect-down") {
		t.Errorf("Validate() = %v, want both problems", err)
	}
}

func TestTimelineNeeds(t *testing.T) {
	// Defaults: R1 looks back 60s and needs 5+100 ports; R2 needs 10+50 SYNs.
	window, entries := DefaultConfig().TimelineNeeds()
	if window != 60*time.Second || entries != 105 {
		t.Errorf("TimelineNeeds() = %s, %d; want 1m0s, 105", window, entries)
	}

	cfg := DefaultConfig()
	cfg.ConnectionRateWindow = 2 * time.Minute
	cfg.ConnectionRateMax = 200
	window, entries = cfg.TimelineNeeds()
	if window != 2*time.Minute || entries != 210 {
		t.Errorf("TimelineNeeds() = %s, %d; want 2m0s, 210", window, entries)
	}
}
