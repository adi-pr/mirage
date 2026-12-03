package session

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/adi-pr/mirage/internal/detect"
	"github.com/adi-pr/mirage/internal/event"
)

var (
	t0      = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	localIP = netip.MustParseAddr("192.168.1.10")
)

// inbound builds an inbound SYN from src to localIP on the given port.
func inbound(src string, port uint16, at time.Time) event.NetworkEvent {
	return event.NetworkEvent{
		Timestamp:  at,
		SourceIP:   netip.MustParseAddr(src),
		SourcePort: 40000,
		DestIP:     localIP,
		DestPort:   port,
		Protocol:   "tcp",
		TCPFlags:   event.FlagSYN,
		Direction:  event.DirectionInbound,
	}
}

// 1. Three events from one host on different ports -> one session, three ports.
func TestObserveGroupsByRemote(t *testing.T) {
	m := NewManager(Config{Timeout: 5 * time.Minute, MaxSessions: 100})

	for i, port := range []uint16{22, 80, 443} {
		m.Observe(inbound("203.0.113.5", port, t0.Add(time.Duration(i)*time.Second)))
	}

	snap := m.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("got %d sessions, want 1", len(snap))
	}
	if got := len(snap[0].Ports); got != 3 {
		t.Errorf("got %d distinct ports, want 3", got)
	}
	if got := snap[0].EventCount; got != 3 {
		t.Errorf("got %d events, want 3", got)
	}
	if got := snap[0].Duration(); got != 2*time.Second {
		t.Errorf("got duration %v, want 2s", got)
	}
}

// 2. Events from two hosts -> two sessions.
func TestObserveSeparatesHosts(t *testing.T) {
	m := NewManager(Config{Timeout: 5 * time.Minute, MaxSessions: 100})

	m.Observe(inbound("203.0.113.5", 8000, t0.Add(time.Duration(1)*time.Second)))
	m.Observe(inbound("243.7.134.15", 3000, t0.Add(time.Duration(2)*time.Second)))

	if got := len(m.Snapshot()); got != 2 {
		t.Errorf("got %d sessions, want 2", got)
	}
}

// 3. An outbound event -> Ignored, and no session exists.
func TestObserveIgnoresOutbound(t *testing.T) {
	m := NewManager(Config{Timeout: 5 * time.Minute, MaxSessions: 100})

	ev := inbound("203.0.113.5", 8000, t0.Add(time.Duration(1)*time.Second))
	ev.Direction = event.DirectionOutbound

	if got := m.Observe(ev).Result; got != Ignored {
		t.Errorf("got %d Observe Respose, want Ignored", got)
	}
	if got := len(m.Snapshot()); got != 0 {
		t.Errorf("got %d sessions, want 0", got)
	}
}

// 4. The same port twice -> hit count 2, but still one distinct port.
func TestObserveCountsRepeatedPort(t *testing.T) {
	m := NewManager(Config{Timeout: 5 * time.Minute, MaxSessions: 100})

	for i := 0; i < 2; i++ {
		m.Observe(inbound("203.0.113.5", 22, t0.Add(time.Duration(i)*time.Second)))
	}

	snap := m.Snapshot()

	if len(snap) != 1 {
		t.Fatalf("got %d sessions, want 1", len(snap))
	}
	if got := len(snap[0].Ports); got != 1 {
		t.Errorf("got %d distinct ports, want 1", got)
	}
	if got := snap[0].Ports[22]; got != 2 {
		t.Errorf("port 22 got %d hits, want 2", got)
	}
	if got := len(snap[0].PortOrder); got != 1 {
		t.Errorf("got %d unique ports, want 1", got)
	}
}

// 5. Expire just before the timeout keeps the session; just after returns it.
func TestExpire(t *testing.T) {
	m := NewManager(Config{Timeout: time.Minute, MaxSessions: 100})

	m.Observe(inbound("203.0.113.5", 8000, t0))

	expSessions := m.Expire(t0.Add(time.Minute))

	if got := len(expSessions); got != 0 {
		t.Errorf("got %d expired sessions, want 0", got)
	}
	if got := len(m.Snapshot()); got != 1 {
		t.Errorf("got %d sessions, want 1", got)
	}

	expSessions = m.Expire(t0.Add(time.Minute + time.Second))

	if got := len(expSessions); got != 1 {
		t.Fatalf("got %d expired sessions, want 1", got)
	}
	if got := len(m.Snapshot()); got != 0 {
		t.Errorf("got %d sessions, want 0", got)
	}
}

// 6. The same host after expiry -> Created again, with a different ID.
func TestNewSessionAfterExpiry(t *testing.T) {
	m := NewManager(Config{Timeout: time.Minute, MaxSessions: 100})

	oldID := m.Observe(inbound("203.0.113.5", 8000, t0)).ID

	expired := m.Expire(t0.Add(2 * time.Minute))
	if len(expired) != 1 {
		t.Fatalf("Expire() returned %d sessions, want 1", len(expired))
	}
	if expired[0].ID != oldID {
		t.Errorf("expired session ID = %d, want %d", expired[0].ID, oldID)
	}

	second := m.Observe(inbound("203.0.113.5", 8000, t0))
	if second.Result != Created {
		t.Errorf("second Observe() = %d, want Created", second.Result)
	}
	if second.ID == oldID {
		t.Errorf("new session reused expired ID %d", second.ID)
	}
}

// 7. Cap reached -> new hosts Rejected and counted, existing sessions still Updated.
func TestSessionCap(t *testing.T) {
	m := NewManager(Config{Timeout: time.Minute, MaxSessions: 1})

	hostAID := m.Observe(
		inbound("203.0.113.5", 8000, t0.Add(1*time.Second)),
	).ID

	hostBRes := m.Observe(
		inbound("203.0.13.5", 8000, t0.Add(1*time.Second)),
	).Result
	if hostBRes != Rejected {
		t.Errorf("Observe(hostB) = %d, want Rejected", hostBRes)
	}

	if got := m.Rejected(); got != 1 {
		t.Errorf("Rejected() = %d, want 1", got)
	}

	hostAUp := m.Observe(
		inbound("203.0.113.5", 8000, t0.Add(1*time.Second)),
	)
	hostAUpRes, hostAUpID := hostAUp.Result, hostAUp.ID

	if hostAUpRes != Updated {
		t.Errorf("Observe(hostA) = %d, want Updated", hostAUpRes)
	}

	if hostAUpID != hostAID {
		t.Errorf("hostA ID changed: got %v, want %v", hostAUpID, hostAID)
	}
}

// 8. Modifying a Snapshot result doesn't change the manager.
func TestSnapshotIsCopy(t *testing.T) {
	m := NewManager(Config{Timeout: time.Minute, MaxSessions: 100})

	m.Observe(inbound("203.0.113.5", 8000, t0))

	snap := m.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("Snapshot() returned %d sessions, want 1", len(snap))
	}

	// Modify the snapshot.
	snap[0].Ports[9999] = 1

	// Take a fresh snapshot from the manager.
	snap2 := m.Snapshot()
	if len(snap2) != 1 {
		t.Fatalf("second Snapshot() returned %d sessions, want 1", len(snap2))
	}

	if _, ok := snap2[0].Ports[9999]; ok {
		t.Errorf("port 9999 was added to manager through Snapshot()")
	}
}

// 9. CloseAll, Expire and Snapshot return sessions in ID order, every time.
func TestSessionsSortedByID(t *testing.T) {
	hosts := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"}

	// Map order is random, so repeat to make an unsorted result show up.
	for range 20 {
		m := NewManager(Config{Timeout: time.Minute, MaxSessions: 100})
		for _, h := range hosts {
			m.Observe(inbound(h, 80, t0))
		}

		checkOrder(t, "Snapshot", m.Snapshot(), len(hosts))
		checkOrder(t, "Expire", m.Expire(t0.Add(2*time.Minute)), len(hosts))

		for _, h := range hosts {
			m.Observe(inbound(h, 80, t0))
		}
		checkOrder(t, "CloseAll", m.CloseAll(), len(hosts))
	}
}

func checkOrder(t *testing.T, name string, got []Session, want int) {
	t.Helper()
	if len(got) != want {
		t.Fatalf("%s returned %d sessions, want %d", name, len(got), want)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].ID >= got[i].ID {
			t.Fatalf("%s not sorted by ID: %d before %d", name, got[i-1].ID, got[i].ID)
		}
	}
}

// 10. Observed event appears in session timeline
func TestObservedEventAppearsInSessionTimeline(t *testing.T) {
	var PORT uint16 = 8000

	m := NewManager(Config{Timeout: time.Minute, MaxSessions: 100})
	m.Observe(inbound("203.0.113.5", PORT, t0))

	snap := m.Snapshot()
	if got := len(snap); got != 1 {
		t.Fatalf("got %d sessions, want 1", got)
	}

	timeline := snap[0].Timeline

	if got := len(timeline); got != 1 {
		t.Fatalf("got %d timeline entries, want 1", got)
	}

	for _, e := range timeline {
		if e.Port != PORT {
			t.Errorf("got %d port, want %d", e.Port, PORT)
		}
	}
}

// 11. First event of a new session is in timeline
func TestFirstEventOfNewSessionIsInTimeline(t *testing.T) {
	m := NewManager(Config{})

	if res := m.Observe(inbound("203.0.113.5", 22, t0)).Result; res != Created {
		t.Fatalf("Observe = %v, want Created", res)
	}

	timeline := m.Snapshot()[0].Timeline
	if len(timeline) != 1 {
		t.Fatalf("got %d timeline entries, want 1", len(timeline))
	}
	if e := timeline[0]; !e.Time.Equal(t0) || e.Port != 22 {
		t.Errorf("entry = %v, want port 22 at %v", e, t0)
	}
}

// 12. Modifying a snapshot's timeline doesn't change the manager's.
func TestSnapshotTimelineIsCopy(t *testing.T) {
	m := NewManager(Config{})
	m.Observe(inbound("203.0.113.5", 22, t0))

	snap := m.Snapshot()
	if len(snap) != 1 || len(snap[0].Timeline) != 1 {
		t.Errorf("got %d entries, want 1", len(snap))
	}

	snap[0].Timeline[0].Port = 9999

	snap = m.Snapshot()
	if got := snap[0].Timeline[0].Port; got != 22 {
		t.Errorf("got %d port, want 22", got)
	}
}

// timelinePorts returns the ports in the only session's timeline, oldest first.
func timelinePorts(t *testing.T, m *Manager) []uint16 {
	t.Helper()
	snap := m.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("got %d sessions, want 1", len(snap))
	}
	var ports []uint16
	for _, e := range snap[0].Timeline {
		ports = append(ports, e.Port)
	}
	return ports
}

// 13. The configured limit caps the timeline, dropping the oldest entries.
func TestManagerAppliesWindowLimit(t *testing.T) {
	m := NewManager(Config{TimelineLimit: 2})
	for i := range 5 {
		m.Observe(inbound("203.0.113.5", uint16(i+1), t0.Add(time.Duration(i)*time.Second)))
	}

	if got, want := timelinePorts(t, m), []uint16{4, 5}; !slices.Equal(got, want) {
		t.Errorf("timeline ports = %v, want %v", got, want)
	}
}

// 14. The configured window drops entries that are too old.
func TestManagerUsesConfiguredTimelineWindow(t *testing.T) {
	m := NewManager(Config{TimelineWindow: time.Second})
	m.Observe(inbound("203.0.113.5", 1, t0))
	m.Observe(inbound("203.0.113.5", 2, t0.Add(600*time.Millisecond)))
	m.Observe(inbound("203.0.113.5", 3, t0.Add(1500*time.Millisecond)))

	// Port 1 is 1500ms old by now, so only it is dropped.
	if got, want := timelinePorts(t, m), []uint16{2, 3}; !slices.Equal(got, want) {
		t.Errorf("timeline ports = %v, want %v", got, want)
	}
}

// 15. Zero Config fields get their defaults.
func TestNewManagerFillsDefaults(t *testing.T) {
	m := NewManager(Config{})

	if m.timeout != DefaultTimeout {
		t.Errorf("timeout = %v, want %v", m.timeout, DefaultTimeout)
	}
	if m.maxSessions != DefaultMaxSessions {
		t.Errorf("maxSessions = %d, want %d", m.maxSessions, DefaultMaxSessions)
	}
	if m.timelineWindow != DefaultWindow {
		t.Errorf("timelineWindow = %v, want %v", m.timelineWindow, DefaultWindow)
	}
	if m.timelineLimit != DefaultLimit {
		t.Errorf("timelineLimit = %d, want %d", m.timelineLimit, DefaultLimit)
	}
	if m.detectCfg != detect.DefaultConfig() {
		t.Errorf("detectCfg = %+v, want detect.DefaultConfig()", m.detectCfg)
	}
}

// scan sends n inbound SYNs from src to ports 1..n, one every 10ms from start,
// like the genpcap scanner. It returns each event's Observation.
func scan(m *Manager, src string, n int, start time.Time) []Observation {
	var out []Observation
	for i := range n {
		at := start.Add(time.Duration(i) * 10 * time.Millisecond)
		out = append(out, m.Observe(inbound(src, uint16(i+1), at)))
	}
	return out
}

// 16. A fast port scan moves through the states at the events docs/phase2.md
// expects, and the session keeps its latest score and state.
func TestObserveScoresScanner(t *testing.T) {
	m := NewManager(Config{})
	obs := scan(m, "203.0.113.5", 30, t0)

	type change struct {
		events   int
		from, to detect.State
	}
	want := []change{
		{6, detect.StateNew, detect.StateObserving},
		{18, detect.StateObserving, detect.StateSuspected},
		{28, detect.StateSuspected, detect.StateConfirmed},
	}

	var got []change
	for _, o := range obs {
		if o.StateChanged() {
			got = append(got, change{o.Events, o.From, o.To})
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("state changes = %v, want %v", got, want)
	}

	// Event 30: R1 = 30 - 5 = 25, R2 = 30 - 10 = 20.
	last := obs[len(obs)-1]
	if last.Eval.Score != 45 {
		t.Errorf("last event score = %d, want 45", last.Eval.Score)
	}

	s := m.Snapshot()[0]
	if s.State != detect.StateConfirmed || s.Score != 45 {
		t.Errorf("session state %v, score %d; want CONFIRMED, 45", s.State, s.Score)
	}
}

// 17. Ordinary traffic (SSH retried 3 times, 1s apart) scores 0 and stays NEW.
func TestObserveQuietHostStaysNew(t *testing.T) {
	m := NewManager(Config{})

	for i := range 3 {
		o := m.Observe(inbound("198.51.100.7", 22, t0.Add(time.Duration(i)*time.Second)))
		if o.StateChanged() || o.To != detect.StateNew || o.Eval.Score != 0 {
			t.Errorf("event %d: %v -> %v, score %d; want NEW -> NEW, score 0", i+1, o.From, o.To, o.Eval.Score)
		}
	}
}

// 18. Observe uses the thresholds from Config.Detect, not the defaults.
func TestObserveUsesDetectConfig(t *testing.T) {
	// One point per distinct port, R2 off. With the defaults, 3 ports score 0.
	m := NewManager(Config{Detect: detect.Config{
		PortBreadthWindow:   time.Minute,
		PortBreadthBaseline: 0,
		PortBreadthMax:      100,
		SuspectUp:           1,
		SuspectDown:         1,
		ConfirmUp:           3,
		ConfirmDown:         2,
	}})

	var states []detect.State
	for i := range 3 {
		states = append(states, m.Observe(inbound("203.0.113.5", uint16(i+1), t0.Add(time.Duration(i)*time.Second))).To)
	}

	want := []detect.State{detect.StateSuspected, detect.StateSuspected, detect.StateConfirmed}
	if !slices.Equal(states, want) {
		t.Errorf("states = %v, want %v", states, want)
	}
}

// 19. Closed sessions keep their final state, and a host that returns after
// its session expired starts again at NEW.
func TestReturningHostStartsNew(t *testing.T) {
	m := NewManager(Config{Timeout: time.Minute})
	scan(m, "203.0.113.5", 30, t0)

	expired := m.Expire(t0.Add(2 * time.Minute))
	if len(expired) != 1 || expired[0].State != detect.StateConfirmed {
		t.Fatalf("expired = %d sessions, want 1 CONFIRMED", len(expired))
	}

	o := m.Observe(inbound("203.0.113.5", 22, t0.Add(2*time.Minute)))
	if o.Result != Created || o.From != detect.StateNew || o.To != detect.StateNew {
		t.Errorf("returning host: %v, %v -> %v; want Created, NEW -> NEW", o.Result, o.From, o.To)
	}
}

// 20. Ignored and rejected events report no state change.
func TestObserveWithoutSessionHasNoStateChange(t *testing.T) {
	m := NewManager(Config{MaxSessions: 1})
	scan(m, "203.0.113.5", 30, t0)

	out := inbound("203.0.113.5", 80, t0)
	out.Direction = event.DirectionOutbound

	for name, o := range map[string]Observation{
		"ignored":  m.Observe(out),
		"rejected": m.Observe(inbound("198.51.100.7", 22, t0)),
	} {
		if o.StateChanged() || o.ID != 0 {
			t.Errorf("%s: StateChanged %v, ID %d; want false, 0", name, o.StateChanged(), o.ID)
		}
	}
}
