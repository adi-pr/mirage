package detect

import (
	"encoding/json"
	"testing"
)

func TestNext(t *testing.T) {
	cfg := DefaultConfig() // SUSPECTED up 20 / down 10, CONFIRMED up 40 / down 25

	tests := []struct {
		prev  State
		score int
		want  State
	}{
		// From NEW: any score leaves NEW, and levels can be skipped.
		{StateNew, 0, StateNew},
		{StateNew, 1, StateObserving},
		{StateNew, 19, StateObserving},
		{StateNew, 20, StateSuspected},
		{StateNew, 39, StateSuspected},
		{StateNew, 40, StateConfirmed},
		{StateNew, 150, StateConfirmed},

		// From OBSERVING: it never goes back to NEW.
		{StateObserving, 0, StateObserving},
		{StateObserving, 19, StateObserving},
		{StateObserving, 20, StateSuspected},
		{StateObserving, 40, StateConfirmed},

		// From SUSPECTED: stays down to 10 (hysteresis), rises at 40.
		{StateSuspected, 10, StateSuspected},
		{StateSuspected, 9, StateObserving},
		{StateSuspected, 0, StateObserving},
		{StateSuspected, 39, StateSuspected},
		{StateSuspected, 40, StateConfirmed},

		// From CONFIRMED: stays down to 25 (hysteresis), and can drop two levels.
		{StateConfirmed, 150, StateConfirmed},
		{StateConfirmed, 25, StateConfirmed},
		{StateConfirmed, 24, StateSuspected},
		{StateConfirmed, 10, StateSuspected},
		{StateConfirmed, 9, StateObserving},
		{StateConfirmed, 0, StateObserving},
	}

	for _, tt := range tests {
		if got := Next(tt.prev, tt.score, cfg); got != tt.want {
			t.Errorf("Next(%v, %d) = %v, want %v", tt.prev, tt.score, got, tt.want)
		}
	}
}

// Next must use the thresholds it is given, not the default numbers.
func TestNextUsesConfig(t *testing.T) {
	cfg := Config{SuspectUp: 5, SuspectDown: 2, ConfirmUp: 8, ConfirmDown: 6}

	tests := []struct {
		prev  State
		score int
		want  State
	}{
		{StateNew, 5, StateSuspected},
		{StateNew, 8, StateConfirmed},
		{StateConfirmed, 6, StateConfirmed},
		{StateConfirmed, 5, StateSuspected},
		{StateSuspected, 2, StateSuspected},
		{StateSuspected, 1, StateObserving},
	}

	for _, tt := range tests {
		if got := Next(tt.prev, tt.score, cfg); got != tt.want {
			t.Errorf("Next(%v, %d) = %v, want %v", tt.prev, tt.score, got, tt.want)
		}
	}
}

func TestStateString(t *testing.T) {
	tests := map[State]string{
		StateNew:       "NEW",
		StateObserving: "OBSERVING",
		StateSuspected: "SUSPECTED",
		StateConfirmed: "CONFIRMED",
		State(9):       "State(9)",
	}

	for s, want := range tests {
		if got := s.String(); got != want {
			t.Errorf("State(%d).String() = %q, want %q", uint8(s), got, want)
		}
	}
}

// A state's name decodes back to the same state; anything else is an error.
func TestStateUnmarshalText(t *testing.T) {
	for _, want := range []State{StateNew, StateObserving, StateSuspected, StateConfirmed} {
		var got State
		if err := got.UnmarshalText([]byte(want.String())); err != nil || got != want {
			t.Errorf("UnmarshalText(%q) = %v, %v; want %v, nil", want, got, err, want)
		}
	}

	for _, bad := range []string{"", "suspected", "State(9)", "2"} {
		var got State
		if err := got.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("UnmarshalText(%q) = %v, want an error", bad, got)
		}
	}
}

// The telemetry log and the API show states by name, not by number.
func TestStateMarshalsAsName(t *testing.T) {
	got, err := json.Marshal(struct {
		State State `json:"state"`
	}{StateSuspected})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if want := `{"state":"SUSPECTED"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
