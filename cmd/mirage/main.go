package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"github.com/adi-pr/mirage/internal/detect"
	"github.com/adi-pr/mirage/internal/event"
	"github.com/adi-pr/mirage/internal/inspect"
	"github.com/adi-pr/mirage/internal/session"
)

const (
	sweepInterval  = 10 * time.Second       // how often to check for idle sessions
	snapshotLength = 1600                   // bytes captured per packet
	shutdownGrace  = 3 * time.Second        // how long in-flight API requests get on shutdown
	readTimeout    = 500 * time.Millisecond // live capture wakes up at least this often
	// bpfFilter only narrows to TCP: libpcap's tcp[tcpflags] syntax does not
	// work for IPv6, so the SYN-only check happens in capture instead.
	bpfFilter = "tcp"
)

// config holds the command-line settings.
type config struct {
	device         string        // -i: live capture interface
	pcapFile       string        // -r: replay this pcap file instead of capturing live
	outPath        string        // -o: telemetry output file (JSON lines)
	localIPs       string        // -local: comma-separated local addresses (required with -r)
	sessionTimeout time.Duration // -timeout: close a session after this long idle
	listen         string        // -listen: inspection API address (loopback only, "" disables)
	maxSession     int           // -max-sessions: most sessions tracked at once
	window         time.Duration // -timeline-window: how long recent SYNs stay in a session's timeline
	limit          int           // -timeline-limit: most SYNs kept in a session's timeline
	detect         detect.Config // detection thresholds: the -port-*, -rate-*, -suspect-* and -confirm-* flags
}

// parseFlags reads the command-line arguments (without the program name).
// It returns flag.ErrHelp for -h, after printing the usage.
func parseFlags(args []string) (config, error) {
	cfg := config{detect: detect.DefaultConfig()}
	d := &cfg.detect

	fs := flag.NewFlagSet("mirage", flag.ContinueOnError)
	fs.StringVar(&cfg.device, "i", "wlo1", "network interface to capture on")
	fs.StringVar(&cfg.pcapFile, "r", "", "read packets from a pcap file instead of the interface")
	fs.StringVar(&cfg.outPath, "o", "mirage.jsonl", "telemetry output file (JSON lines)")
	fs.StringVar(&cfg.localIPs, "local", "", "comma-separated local IP addresses (default: the interface's addresses)")
	fs.DurationVar(&cfg.sessionTimeout, "timeout", session.DefaultTimeout, "close a session after this long without events")
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8787", `inspection API address, loopback only ("" disables)`)
	fs.IntVar(&cfg.maxSession, "max-sessions", session.DefaultMaxSessions, "maximum number of sessions tracked at once")
	fs.DurationVar(&cfg.window, "timeline-window", session.DefaultWindow, "how long recent SYNs stay in a session's timeline")
	fs.IntVar(&cfg.limit, "timeline-limit", session.DefaultLimit, "maximum number of SYNs in a session's timeline")

	// Detection thresholds. The defaults come from detect.DefaultConfig.
	fs.DurationVar(&d.PortBreadthWindow, "port-window", d.PortBreadthWindow, "R1 port breadth: how far back to count distinct ports")
	fs.IntVar(&d.PortBreadthBaseline, "port-baseline", d.PortBreadthBaseline, "R1 port breadth: distinct ports allowed before scoring")
	fs.IntVar(&d.PortBreadthMax, "port-max", d.PortBreadthMax, "R1 port breadth: most points it can give")
	fs.DurationVar(&d.ConnectionRateWindow, "rate-window", d.ConnectionRateWindow, "R2 connection rate: how far back to count SYNs")
	fs.IntVar(&d.ConnectionRateBaseline, "rate-baseline", d.ConnectionRateBaseline, "R2 connection rate: SYNs allowed before scoring")
	fs.IntVar(&d.ConnectionRateMax, "rate-max", d.ConnectionRateMax, "R2 connection rate: most points it can give")
	fs.IntVar(&d.SuspectUp, "suspect-up", d.SuspectUp, "score that raises a session to SUSPECTED")
	fs.IntVar(&d.SuspectDown, "suspect-down", d.SuspectDown, "a SUSPECTED session drops below this score")
	fs.IntVar(&d.ConfirmUp, "confirm-up", d.ConfirmUp, "score that raises a session to CONFIRMED")
	fs.IntVar(&d.ConfirmDown, "confirm-down", d.ConfirmDown, "a CONFIRMED session drops below this score")

	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// validateDetection checks the thresholds, and that the timeline keeps enough
// for every rule. A timeline that is too short or too small hides evidence,
// so a scan could score lower than its thresholds promise.
func validateDetection(cfg config) error {
	if err := cfg.detect.Validate(); err != nil {
		return fmt.Errorf("detection thresholds: %w", err)
	}

	needWindow, needEntries := cfg.detect.TimelineNeeds()
	if cfg.window < needWindow {
		return fmt.Errorf("-timeline-window %s is shorter than the longest rule window (%s)", cfg.window, needWindow)
	}
	if cfg.limit < needEntries {
		return fmt.Errorf("-timeline-limit %d is below the %d entries the rules need to reach their max", cfg.limit, needEntries)
	}
	return nil
}

// openHandle opens a pcap file when -r is given, otherwise the live interface.
func openHandle(cfg config) (*pcap.Handle, error) {
	if cfg.pcapFile != "" {
		handle, err := pcap.OpenOffline(cfg.pcapFile)
		if err != nil {
			return nil, fmt.Errorf("open pcap file: %w", err)
		}

		return handle, nil
	}

	handle, err := pcap.OpenLive(cfg.device, snapshotLength, false, readTimeout)
	if err != nil {
		return nil, fmt.Errorf("open device %s: %w", cfg.device, err)
	}
	return handle, nil
}

// resolveLocals decides which addresses count as "this host".
func resolveLocals(cfg config) (map[netip.Addr]struct{}, error) {
	var locals map[netip.Addr]struct{}
	var err error

	switch {
	case cfg.localIPs != "":
		locals, err = parseLocalList(cfg.localIPs)
	case cfg.pcapFile != "":
		return nil, errors.New("-local is required with -r (a pcap file has no interface to ask)")
	default:
		locals, err = localAddrs(cfg.device)
	}
	if err != nil {
		return nil, err
	}

	if len(locals) == 0 {
		return nil, fmt.Errorf("no local IP addresses (interface %s)", cfg.device)
	}
	return locals, nil
}

// parseLocalList parses a comma-separated list like "192.168.1.10,fe80::1".
func parseLocalList(list string) (map[netip.Addr]struct{}, error) {
	locals := make(map[netip.Addr]struct{})
	addrs := strings.Split(list, ",")

	for _, addr := range addrs {
		parsed, err := netip.ParseAddr(strings.TrimSpace(addr))
		if err != nil {
			return nil, err
		}
		locals[parsed.Unmap()] = struct{}{}
	}

	return locals, nil
}

// localAddrs returns the set of IP addresses assigned to the named interface.
func localAddrs(device string) (map[netip.Addr]struct{}, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}

	locals := make(map[netip.Addr]struct{})
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		localIP, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		localIP = localIP.Unmap()
		locals[localIP] = struct{}{}
	}

	return locals, nil
}

// decodePacket turns a raw packet into a NetworkEvent.
// It returns false if the packet lacks a usable IP or TCP layer.
func decodePacket(packet gopacket.Packet) (event.NetworkEvent, bool) {
	netLayer := packet.NetworkLayer()
	if netLayer == nil {
		return event.NetworkEvent{}, false
	}

	srcEndpoint, dstEndpoint := netLayer.NetworkFlow().Endpoints()
	srcIP, ok := netip.AddrFromSlice(srcEndpoint.Raw())
	if !ok {
		return event.NetworkEvent{}, false
	}

	dstIP, ok := netip.AddrFromSlice(dstEndpoint.Raw())
	if !ok {
		return event.NetworkEvent{}, false
	}

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return event.NetworkEvent{}, false
	}
	tcp := tcpLayer.(*layers.TCP)

	var flags uint8

	if tcp.FIN {
		flags |= event.FlagFIN
	}
	if tcp.SYN {
		flags |= event.FlagSYN
	}
	if tcp.RST {
		flags |= event.FlagRST
	}
	if tcp.PSH {
		flags |= event.FlagPSH
	}
	if tcp.ACK {
		flags |= event.FlagACK
	}
	if tcp.URG {
		flags |= event.FlagURG
	}
	if tcp.ECE {
		flags |= event.FlagECE
	}
	if tcp.CWR {
		flags |= event.FlagCWR
	}

	return event.NetworkEvent{
		Timestamp:  packet.Metadata().Timestamp,
		SourceIP:   srcIP.Unmap(),
		SourcePort: uint16(tcp.SrcPort),
		DestIP:     dstIP.Unmap(),
		DestPort:   uint16(tcp.DstPort),
		Protocol:   "tcp",
		TCPFlags:   flags,
	}, true
}

// captureStats counts what capture did with each packet.
type captureStats struct {
	captured int // events sent to the session goroutine
	skipped  int // packets that did not decode as IP + TCP
	filtered int // TCP packets that were not connection attempts (SYN without ACK)
	dropped  int // events lost because the channel buffer was full
}

// capture reads packets, decodes them, and sends connection attempts on the channel.
// It stops when ctx is cancelled or the packet source ends (end of a pcap file),
// and closes the channel on the way out.
func capture(ctx context.Context, source *gopacket.PacketSource, locals map[netip.Addr]struct{}, events chan<- event.NetworkEvent) captureStats {
	defer close(events)

	var stats captureStats
	packets := source.Packets()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop // Ctrl-C / SIGTERM

		case packet, ok := <-packets:
			if !ok {
				break loop // packet source finished (end of pcap file)
			}

			ev, ok := decodePacket(packet)
			if !ok {
				stats.skipped++
				continue
			}

			if ev.TCPFlags&(event.FlagSYN|event.FlagACK) != event.FlagSYN {
				stats.filtered++
				continue
			}

			ev.Direction = event.ClassifyDirection(ev.SourceIP, ev.DestIP, locals)

			select {
			case events <- ev:
				stats.captured++
			default:
				// channel buffer is full: consumer is too slow
				stats.dropped++
			}
		}
	}

	return stats
}

// runSessions owns the session manager. It logs every event, feeds inbound
// events into sessions, expires idle sessions on a timer, and answers snapshot
// requests from other goroutines. It returns when the events channel is closed.
func runSessions(events <-chan event.NetworkEvent, requests <-chan snapshotRequest, manager *session.Manager, tel *slog.Logger) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case ev, ok := <-events:
			if !ok {
				closed := manager.CloseAll()
				for _, s := range closed {
					logSessionClosed(tel, s)
				}

				tel.Info("sessions_rejected", "count", manager.Rejected())
				return
			}

			obs := manager.Observe(ev)
			if obs.Result == session.Created {
				tel.Info("session_opened",
					"session_id", obs.ID,
					"remote_ip", ev.RemoteAddr(),
				)
			}

			logEvent(tel, ev, obs.ID)

			if obs.StateChanged() {
				tel.Info("state_changed",
					"session_id", obs.ID,
					"remote_ip", ev.RemoteAddr(),
					"packet_time", ev.Timestamp,
					"events", obs.Events,
					"from", obs.From,
					"to", obs.To,
					"score", obs.Eval.Score,
					"results", obs.Eval.Results,
				)
			}

		case now := <-ticker.C:
			expSessions := manager.Expire(now)
			for _, s := range expSessions {
				logSessionClosed(tel, s)
			}

		case reply := <-requests:
			reply <- manager.Snapshot()
		}
	}
}

func logEvent(tel *slog.Logger, ev event.NetworkEvent, sID uint64) {
	tel.Info("connection_event",
		"session_id", sID,
		"packet_time", ev.Timestamp,
		"source_ip", ev.SourceIP,
		"source_port", ev.SourcePort,
		"dest_ip", ev.DestIP,
		"dest_port", ev.DestPort,
		"protocol", ev.Protocol,
		"tcp_flags", ev.TCPFlags,
		"direction", ev.Direction,
		"remote_ip", ev.RemoteAddr(),
	)
}

func logSessionClosed(tel *slog.Logger, s session.Session) {
	tel.Info("session_closed",
		"session_id", s.ID,
		"remote_ip", s.RemoteAddr,
		"first_seen", s.FirstSeen,
		"duration_ms", s.Duration().Milliseconds(),
		"events", s.EventCount,
		"distinct_ports", len(s.Ports),
		"score", s.Score,
		"state", s.State,
	)
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		// The flag package has already printed the error and the usage.
		os.Exit(2)
	}

	if err := run(cfg); err != nil {
		slog.Error("mirage failed", "error", err)
		os.Exit(1)
	}
}

// run does all the work. Returning an error (instead of calling os.Exit)
// lets every defer run, so the handle and telemetry file are closed properly.
func run(cfg config) error {
	slog.Info("MIRAGE starting")

	// Check the flags before opening anything, so bad settings fail fast.
	if cfg.listen != "" {
		if err := inspect.ValidateListenAddr(cfg.listen); err != nil {
			return err
		}
	}
	if err := validateDetection(cfg); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	handle, err := openHandle(cfg)
	if err != nil {
		return err
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(bpfFilter); err != nil {
		return fmt.Errorf("set BPF filter: %w", err)
	}

	locals, err := resolveLocals(cfg)
	if err != nil {
		return err
	}
	slog.Info("local_addresses", "addresses", slices.Collect(maps.Keys(locals)))

	file, err := os.OpenFile(cfg.outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("open telemetry file: %w", err)
	}
	defer file.Close()

	tel := slog.New(slog.NewJSONHandler(file, nil))

	source := gopacket.NewPacketSource(handle, handle.LinkType())
	events := make(chan event.NetworkEvent, 4096)

	manager := session.NewManager(session.Config{
		Timeout:        cfg.sessionTimeout,
		MaxSessions:    cfg.maxSession,
		TimelineWindow: cfg.window,
		TimelineLimit:  cfg.limit,
		Detect:         cfg.detect,
	})

	requests := make(chan snapshotRequest)
	sessionsDone := make(chan struct{}) // closed when runSessions returns

	getSessions := snapshotFunc(requests, sessionsDone)

	var server *inspect.Server
	if cfg.listen != "" {
		server, err = inspect.Start(cfg.listen, getSessions)
		if err != nil {
			return err
		}
		slog.Info("inspect_listening", "addr", server.Addr())
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		defer close(sessionsDone)
		runSessions(events, requests, manager, tel)
	})

	stats := capture(ctx, source, locals, events) // returns on Ctrl-C or end of file; closes events

	if server != nil {
		err := server.Shutdown(shutdownGrace)
		if err != nil {
			slog.Error("shutdown_error", "error", err)
		}
	}

	wg.Wait() // runSessions closes all sessions, then returns

	// Logged only after runSessions has finished, so a single goroutine writes
	// telemetry at a time and replays produce the same line order every run.
	tel.Info("capture_stats",
		"captured", stats.captured,
		"skipped", stats.skipped,
		"filtered", stats.filtered,
		"dropped", stats.dropped,
	)

	slog.Info("MIRAGE stopped")
	return nil
}
