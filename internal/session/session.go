// Package session groups inbound connection events into per-remote-host sessions.
package session

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/adi-pr/mirage/internal/detect"
	"github.com/adi-pr/mirage/internal/event"
	"github.com/adi-pr/mirage/internal/timeline"
)

const (
	DefaultTimeout     = 300 * time.Second
	DefaultMaxSessions = 10000
	DefaultWindow      = 60 * time.Second
	DefaultLimit       = 256
)

// Session is everything seen from one remote host within an idle timeout.
type Session struct {
	ID         uint64
	RemoteAddr netip.Addr
	FirstSeen  time.Time
	LastSeen   time.Time
	EventCount int
	Ports      map[uint16]int          // destination port -> hit count
	PortOrder  []uint16                // distinct ports in first-touch order
	LocalAddrs map[netip.Addr]struct{} // local addresses this host contacted
	Timeline   timeline.Timeline       // recent SYNs within the window, oldest first
	Score      int                     // detection score after the latest event
	State      detect.State            // detection state after the latest event
}

// Duration is the time between the first and last event of the session.
func (s *Session) Duration() time.Duration {
	return s.LastSeen.Sub(s.FirstSeen)
}

// clone returns a deep copy, so callers can't modify the manager's state.
func (s *Session) clone() Session {
	c := *s // copies the plain fields; the maps and slice are still shared

	c.Ports = maps.Clone(s.Ports)
	c.PortOrder = slices.Clone(s.PortOrder)
	c.LocalAddrs = maps.Clone(s.LocalAddrs)
	c.Timeline = slices.Clone(s.Timeline)

	return c
}

// ObserveResult says what Observe did with an event.
type ObserveResult uint8

const (
	Ignored  ObserveResult = iota // not inbound, no session involved
	Created                       // started a new session
	Updated                       // added to an existing session
	Rejected                      // new host, but the session cap is reached
)

// Observation is everything Observe did with one event.
type Observation struct {
	Result ObserveResult
	ID     uint64            // the session involved, 0 if none
	Events int               // the session's event count, including this event
	From   detect.State      // the session's state before this event
	To     detect.State      // the session's state after this event
	Eval   detect.Evaluation // the score and rule results for this event
}

// StateChanged reports whether the event moved the session to a new state.
func (o Observation) StateChanged() bool {
	return o.From != o.To
}

// Manager tracks active sessions. It is not safe for concurrent use:
// a single goroutine must own it.
type Manager struct {
	timeout        time.Duration
	maxSessions    int
	timelineWindow time.Duration
	timelineLimit  int
	detectCfg      detect.Config
	nextID         uint64
	sessions       map[netip.Addr]*Session
	rejected       int
}

type Config struct {
	Timeout        time.Duration
	MaxSessions    int
	TimelineWindow time.Duration
	TimelineLimit  int
	Detect         detect.Config // rule thresholds; zero means detect.DefaultConfig()
}

// NewManager creates a Manager. Zero-valued Config fields use their defaults.
func NewManager(cfg Config) *Manager {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.TimelineWindow <= 0 {
		cfg.TimelineWindow = DefaultWindow
	}
	if cfg.TimelineLimit <= 0 {
		cfg.TimelineLimit = DefaultLimit
	}
	// A zero detect.Config has every threshold at 0, which would confirm
	// every host on its first packet.
	if cfg.Detect == (detect.Config{}) {
		cfg.Detect = detect.DefaultConfig()
	}

	return &Manager{
		timeout:        cfg.Timeout,
		maxSessions:    cfg.MaxSessions,
		timelineWindow: cfg.TimelineWindow,
		timelineLimit:  cfg.TimelineLimit,
		detectCfg:      cfg.Detect,
		nextID:         1,
		sessions:       make(map[netip.Addr]*Session),
	}
}

// Observe adds an event to its remote host's session, creating the session if
// needed, and re-scores the session. It returns what happened.
func (m *Manager) Observe(ev event.NetworkEvent) Observation {
	if ev.Direction != event.DirectionInbound {
		return Observation{Result: Ignored}
	}
	remote := ev.RemoteAddr()

	s, ok := m.sessions[remote]
	if !ok {
		if len(m.sessions) >= m.maxSessions {
			m.rejected++
			return Observation{Result: Rejected}
		}
		session := &Session{
			ID:         m.nextID,
			RemoteAddr: remote,
			FirstSeen:  ev.Timestamp,
			Ports:      make(map[uint16]int),
			LocalAddrs: make(map[netip.Addr]struct{}),
		}

		m.nextID++
		m.sessions[remote] = session
		s = session
	}

	s.LastSeen = ev.Timestamp
	s.EventCount += 1

	if s.Ports[ev.DestPort] == 0 {
		s.PortOrder = append(s.PortOrder, ev.DestPort)
	}

	// out-of-order events are skipped by the timeline but are still counted in the EventCount/Ports
	s.Timeline.Add(
		timeline.Entry{Port: ev.DestPort, Time: ev.Timestamp},
		m.timelineWindow,
		m.timelineLimit,
	)

	s.Ports[ev.DestPort]++
	s.LocalAddrs[ev.DestIP] = struct{}{}

	obs := Observation{
		Result: Updated,
		ID:     s.ID,
		Events: s.EventCount,
		From:   s.State,
		To:     s.State,
	}
	if !ok {
		obs.Result = Created
	}

	eval := detect.Evaluate(s.Timeline, ev.Timestamp, m.detectCfg)
	s.Score = eval.Score

	next := detect.Next(s.State, s.Score, m.detectCfg)
	s.State = next

	obs.To = next
	obs.Eval = eval

	return obs
}

// Expire removes and returns sessions idle for longer than the timeout as of now.
func (m *Manager) Expire(now time.Time) []Session {
	var closed []Session
	for remote, s := range m.sessions {
		if now.Sub(s.LastSeen) > m.timeout {
			closed = append(closed, *s)
			delete(m.sessions, remote)
		}
	}
	sortByID(closed)
	return closed
}

// CloseAll removes and returns every active session. Used at shutdown.
func (m *Manager) CloseAll() []Session {
	var closed []Session
	for _, s := range m.sessions {
		closed = append(closed, *s)
	}

	m.sessions = make(map[netip.Addr]*Session)

	sortByID(closed)
	return closed
}

// Snapshot returns deep copies of all active sessions.
func (m *Manager) Snapshot() []Session {
	var out []Session
	for _, s := range m.sessions {
		out = append(out, s.clone())
	}
	sortByID(out)
	return out
}

// sortByID puts sessions in creation order. Map iteration order is random,
// so without this the output order would change from run to run.
func sortByID(sessions []Session) {
	slices.SortFunc(sessions, func(a, b Session) int {
		return cmp.Compare(a.ID, b.ID)
	})
}

// Rejected returns how many new sessions were refused because of the cap.
func (m *Manager) Rejected() int {
	return m.rejected
}
