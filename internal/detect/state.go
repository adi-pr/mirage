package detect

import (
	"fmt"
	"slices"
)

// State is how suspicious a session currently is.
type State uint8

func (s State) String() string {
	switch s {
	case StateNew:
		return "NEW"
	case StateObserving:
		return "OBSERVING"
	case StateSuspected:
		return "SUSPECTED"
	case StateConfirmed:
		return "CONFIRMED"
	default:
		return fmt.Sprintf("State(%d)", s)
	}
}

// MarshalText makes JSON and slog show the state's name instead of its number.
func (s State) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText turns a state's name, such as "SUSPECTED", back into a State.
func (s *State) UnmarshalText(text []byte) error {
	states := []State{StateNew, StateObserving, StateSuspected, StateConfirmed}
	i := slices.IndexFunc(states, func(st State) bool { return st.String() == string(text) })
	if i < 0 {
		return fmt.Errorf("unknown state %q", text)
	}
	*s = states[i]
	return nil
}

const (
	StateNew State = iota
	StateObserving
	StateSuspected
	StateConfirmed
)

// Next returns the state that follows prev at the given score.
func Next(prev State, score int, cfg Config) State {
	if score >= cfg.ConfirmUp {
		return StateConfirmed
	}

	if prev == StateConfirmed && score >= cfg.ConfirmDown {
		return StateConfirmed
	}

	if score >= cfg.SuspectUp {
		return StateSuspected
	}

	if prev >= StateSuspected && score >= cfg.SuspectDown {
		return StateSuspected
	}

	if score > 0 || prev != StateNew {
		return StateObserving
	}

	return StateNew
}
