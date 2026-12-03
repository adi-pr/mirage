package main

import (
	"errors"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/adi-pr/mirage/internal/detect"
	"github.com/adi-pr/mirage/internal/session"
)

// With no flags, every setting has its default.
func TestParseFlagsDefaults(t *testing.T) {
	cfg, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if cfg.detect != detect.DefaultConfig() {
		t.Errorf("detect = %+v, want detect.DefaultConfig()", cfg.detect)
	}
	if cfg.window != session.DefaultWindow || cfg.limit != session.DefaultLimit {
		t.Errorf("timeline = %s, %d; want %s, %d", cfg.window, cfg.limit, session.DefaultWindow, session.DefaultLimit)
	}
	if err := validateDetection(cfg); err != nil {
		t.Errorf("defaults fail validation: %v", err)
	}
}

// Each detection flag sets its own field, and leaves the others at their defaults.
func TestParseFlagsDetection(t *testing.T) {
	cfg, err := parseFlags([]string{
		"-port-window", "30s", "-port-baseline", "3", "-port-max", "80",
		"-rate-window", "2s", "-rate-baseline", "20", "-rate-max", "40",
		"-suspect-up", "25", "-suspect-down", "12", "-confirm-up", "50", "-confirm-down", "30",
	})
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}

	want := detect.Config{
		PortBreadthWindow: 30 * time.Second, PortBreadthBaseline: 3, PortBreadthMax: 80,
		ConnectionRateWindow: 2 * time.Second, ConnectionRateBaseline: 20, ConnectionRateMax: 40,
		SuspectUp: 25, SuspectDown: 12, ConfirmUp: 50, ConfirmDown: 30,
	}
	if cfg.detect != want {
		t.Errorf("detect = %+v\nwant     %+v", cfg.detect, want)
	}

	// One flag changes one field.
	cfg, err = parseFlags([]string{"-confirm-up", "60"})
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	want = detect.DefaultConfig()
	want.ConfirmUp = 60
	if cfg.detect != want {
		t.Errorf("detect = %+v, want only ConfirmUp changed to 60", cfg.detect)
	}
}

func TestParseFlagsErrors(t *testing.T) {
	if _, err := parseFlags([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: err = %v, want flag.ErrHelp", err)
	}
	if _, err := parseFlags([]string{"-confirm-up", "lots"}); err == nil {
		t.Error("-confirm-up lots: want an error")
	}
	if _, err := parseFlags([]string{"-no-such-flag"}); err == nil {
		t.Error("-no-such-flag: want an error")
	}
}

func TestValidateDetection(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string // a piece of the expected message; "" means valid
	}{
		{"defaults", nil, ""},
		{"bad threshold", []string{"-suspect-down", "30"}, "detection thresholds"},
		{"timeline shorter than R1's window", []string{"-timeline-window", "30s"}, "-timeline-window 30s"},
		{"rule window longer than timeline", []string{"-port-window", "2m"}, "longest rule window (2m0s)"},
		{"timeline too small for R1", []string{"-timeline-limit", "100"}, "105 entries"},
		{"bigger R2 needs a bigger timeline", []string{"-rate-max", "300"}, "310 entries"},
		{"both grown together", []string{"-port-window", "2m", "-timeline-window", "2m"}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parseFlags(tt.args)
			if err != nil {
				t.Fatalf("parseFlags: %v", err)
			}
			err = validateDetection(cfg)

			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("validateDetection = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("validateDetection = nil, want an error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("validateDetection = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
