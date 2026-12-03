# MIRAGE

**Adaptive network deception for Linux.**

MIRAGE is a Linux network security project that builds deceptive network environments in response to suspicious network behavior.

Instead of just blocking or logging reconnaissance, MIRAGE changes what a remote host perceives. A host scanning the network may find services, machines, and relationships that do not exist, and different remote hosts can be shown entirely different topologies, while the real infrastructure stays hidden behind the deception layer.

MIRAGE does not use AI or machine learning. Detection and adaptation are driven by deterministic rules, behavioral scoring, state machines, and network telemetry.

> **One real network. Multiple perceived networks.**

---

## The Idea

Traditional defensive systems respond to suspicious traffic by logging it, alerting an administrator, blocking the source, or redirecting it to a static honeypot. They all try to answer:

> **"What is this host doing?"**

MIRAGE explores a second question:

> **"What should this host be allowed to believe exists?"**

Instead of treating the network topology as fixed, MIRAGE treats each observer's view of the network as something that can be constructed on the fly.

---

## Status

> **Early development / research phase.** The architecture will change substantially.

**Phases 1 (Observe) and 2 (Detect) are complete.** MIRAGE currently:

- captures inbound TCP connection attempts (SYN without ACK) over IPv4 and IPv6, live from an interface or replayed from a pcap file
- decodes each into a connection event with source, destination, ports, flags, and a timestamp
- classifies each event's direction relative to this host (inbound, outbound, local, or transit)
- groups inbound events into **sessions**, one per remote host, recording which ports were hit, how often, and in what order
- writes events and session open/close records as JSON lines to a telemetry file
- scores every session on each new packet with two deterministic rules, port breadth and connection rate, and moves it through the states `NEW → OBSERVING → SUSPECTED → CONFIRMED`
- logs every state change with the score and the reason from each rule
- serves the live sessions, with their score and state, over a local, read-only HTTP API
- shuts down cleanly on Ctrl+C, closing and logging every open session

There is no deception yet: MIRAGE detects scans but does not respond to them.

---

## Roadmap

| Phase | Goal | Status |
|---|---|---|
| 1 — Observe | Capture connections, group them into sessions, make reconnaissance visible | Done |
| 2 — Detect | Score session behavior (e.g. port scans) with deterministic rules | Done |
| 3 — Deceive | Present fake services and hosts to flagged sessions | Next |
| 4 — Mutate | Give different observers different, evolving topologies | Planned |
| 5 — Visualize | Show sessions and perceived networks | Planned |

Dynamic deception comes only after the telemetry and behavioral foundations are stable.

---

## How Detection Works

Each session keeps a **timeline** of its recent SYNs: the packet time and destination port of each, for the last 60 seconds (at most 256 entries). On every new packet from that host, MIRAGE runs two rules over the timeline:

| Rule | Measures | Points | Normal traffic |
|---|---|---|---|
| R1 — Port breadth | Distinct destination ports in the last 60 s | ports − 5, from 0 to 100 | Under 5 ports a minute scores 0 |
| R2 — Connection rate | SYNs in the last 1 s | SYNs − 10, from 0 to 50 | Under 10 SYNs a second scores 0 |

The **score** is R1 + R2 (0 to 150), and it decides the session's **state**:

| State | Entered at | Left below |
|---|---|---|
| `OBSERVING` | score > 0 | never: it does not return to `NEW` |
| `SUSPECTED` | score ≥ 20 | 10 |
| `CONFIRMED` | score ≥ 40 | 25 |

- A state is harder to enter than to stay in. This **hysteresis** stops a score hovering near a threshold from flapping between two states.
- One packet can skip states, e.g. `NEW → CONFIRMED`, and a falling score can drop more than one.
- "Now" is always the packet's own timestamp, never the clock, so replaying the same pcap gives the same results every time.
- A host that returns after its session expired starts a new session at `NEW`.

Every threshold can be changed with flags; see below.

---

## Getting Started

### Requirements

- Linux
- Go 1.27+
- libpcap headers (`pacman -S libpcap` on Arch, `apt install libpcap-dev` on Debian/Ubuntu)
- Root, or the `CAP_NET_RAW` and `CAP_NET_ADMIN` capabilities, for live capture (replaying a pcap file needs neither)

### Build and run

```bash
go build -o mirage ./cmd/mirage

# either run as root...
sudo ./mirage -i eth0

# ...or grant capture capabilities once per build, then run as your user
sudo setcap cap_net_raw,cap_net_admin=eip ./mirage
./mirage -i eth0
```

`go build` produces a new file, so re-run `setcap` after every rebuild. Find your interface name with `ip link`.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `-i` | `wlo1` | Network interface to capture on |
| `-r` | | Read packets from a pcap file instead of the interface |
| `-local` | the interface's addresses | Comma-separated IPs that count as "this host". Required with `-r` |
| `-o` | `mirage.jsonl` | Telemetry output file (appended to, created with mode `0640`) |
| `-timeout` | `5m` | Close a session after this long without traffic from its host |
| `-listen` | `127.0.0.1:8787` | Inspection API address. Loopback IPs only; `""` disables it |
| `-max-sessions` | `10000` | Most sessions tracked at once. New hosts beyond this are rejected and counted |
| `-timeline-window` | `1m` | How long a SYN stays in its session's timeline |
| `-timeline-limit` | `256` | Most SYNs kept in a session's timeline |

Detection thresholds (see [How Detection Works](#how-detection-works)):

| Flag | Default | Meaning |
|---|---|---|
| `-port-window` | `1m` | R1: how far back to count distinct ports |
| `-port-baseline` | `5` | R1: distinct ports allowed before it scores |
| `-port-max` | `100` | R1: most points it can give |
| `-rate-window` | `1s` | R2: how far back to count SYNs |
| `-rate-baseline` | `10` | R2: SYNs allowed before it scores |
| `-rate-max` | `50` | R2: most points it can give |
| `-suspect-up` / `-suspect-down` | `20` / `10` | Score to enter `SUSPECTED` / score it drops below |
| `-confirm-up` / `-confirm-down` | `40` / `25` | Score to enter `CONFIRMED` / score it drops below |

MIRAGE checks these before it starts and refuses to run if they don't make sense: for example a `-down` value above its `-up`, a `-confirm-up` higher than the highest possible score, or a timeline too short or too small for the rules to see all their evidence (`-timeline-window` must be at least the longest rule window, and `-timeline-limit` at least each rule's baseline + max).

### Telemetry

Telemetry goes to the `-o` file as one JSON object per line. Operational messages (startup, errors) go to stderr. Record types, by `msg`:

| `msg` | When |
|---|---|
| `connection_event` | Every captured connection attempt, with its `session_id` (0 if it has no session, e.g. outbound) |
| `session_opened` | First connection attempt from a new remote host |
| `state_changed` | A session moved to a new state. Includes `events` (how many packets in), `from`, `to`, `score`, and `results`: each rule's `points` and `detail` |
| `session_closed` | Session idle past `-timeout`, or MIRAGE stopping. Includes `duration_ms`, `events`, `distinct_ports`, and the `score` and `state` after its last packet |
| `sessions_rejected` | At shutdown: how many new hosts were turned away because the session cap was reached |
| `capture_stats` | At shutdown: packets `captured`, `skipped` (not IP/TCP), `filtered` (not SYN-only), `dropped` (buffer full) |

```json
{"time":"…","level":"INFO","msg":"state_changed","session_id":1,"remote_ip":"203.0.113.5","packet_time":"2026-09-25T06:00:00.27-04:00","events":28,"from":"SUSPECTED","to":"CONFIRMED","score":41,"results":[{"rule":"port_breadth","points":23,"detail":"28 distinct ports in 1m0s"},{"rule":"connection_rate","points":18,"detail":"28 SYNs in 1s"}]}
{"time":"…","level":"INFO","msg":"session_closed","session_id":1,"remote_ip":"203.0.113.5","first_seen":"2026-09-25T06:00:00-04:00","duration_ms":1990,"events":200,"distinct_ports":200,"score":150,"state":"CONFIRMED"}
```

Query it with `jq`:

```bash
jq -c 'select(.msg == "session_closed")' mirage.jsonl       # all finished sessions
jq -c 'select(.msg == "state_changed" and .to == "CONFIRMED")' mirage.jsonl   # every confirmed scanner
jq -c 'select(.session_id == 1)' mirage.jsonl               # everything from one session
```

### Inspection API

While MIRAGE runs, the live sessions are available on the `-listen` address:

| Endpoint | Returns |
|---|---|
| `GET /healthz` | `ok` |
| `GET /sessions` | Summary of every active session: `id`, `remote_ip`, `first_seen`, `last_seen`, `duration_ms`, `events`, `distinct_ports`, `score`, `state` |
| `GET /sessions/{ip}` | One session in full: the summary plus `ports` (with hit counts, sorted), `port_order` (first-touch order), `local_addrs`, and `timeline` (recent SYNs, oldest first). 400 for an invalid IP, 404 if there is no active session |

```bash
curl -s localhost:8787/sessions | jq
curl -s localhost:8787/sessions | jq '.[] | select(.state == "CONFIRMED") | .remote_ip'
curl -s localhost:8787/sessions/203.0.113.5 | jq '.ports[:5]'
```

The API only binds to loopback addresses: session data shows who is scanning this host, so it is never served on a public interface.

---

## Testing

### Unit tests

```bash
go test -race ./...
```

### Replay a capture

`tools/genpcap` writes a small synthetic capture (a 200-port scanner, an SSH retry, a web visitor, an IPv6 scanner, one outbound connection, and a SYN-ACK that should be filtered out). Replaying it needs no root, and the output is the same on every run apart from each line's `time` field:

```bash
go run ./tools/genpcap testdata/scan.pcap
go run ./cmd/mirage -r testdata/scan.pcap -local 192.168.1.10,2001:db8::10 -listen "" -o replay.jsonl
```

Expect 4 sessions and `"captured":209,"filtered":1` in `capture_stats`, and exactly 3 state changes, all for the 200-port scanner:

```bash
jq -c 'select(.msg == "state_changed") | {remote_ip, events, from, to, score}' replay.jsonl
```

| `events` | `from` → `to` | `score` |
|---|---|---|
| 6 | `NEW` → `OBSERVING` | 1 |
| 18 | `OBSERVING` → `SUSPECTED` | 21 |
| 28 | `SUSPECTED` → `CONFIRMED` | 41 |

The other three hosts stay `NEW`. Change a threshold, e.g. `-confirm-up 100 -confirm-down 80`, and the `CONFIRMED` step moves (here to event 58).

Any real capture works too, e.g. one recorded with `sudo tcpdump -i eth0 -w scan.pcap`. Pass the recording host's IPs with `-local`.

### Live test with a port scan

**Scan from a different machine.** On Linux, traffic from a host to its own IP goes through the loopback interface (`lo`), not the network card, so MIRAGE never sees it. Even if it did, both ends would be local addresses, so the traffic is classified as `local` and never becomes a session.

Use a second device on the same network, or a VM with **bridged** networking (NAT won't work):

```bash
# on the MIRAGE host
sudo ./mirage -i eth0 -timeout 1m

# on another machine
nmap -sS -p 1-1000 <mirage-host-ip>

# back on the MIRAGE host, while the session is open
curl -s localhost:8787/sessions | jq
```

You should see one session for the scanning host with about 1,000 distinct ports and `"state": "CONFIRMED"`. It closes after the `-timeout` passes with no further traffic from that host, or when you press Ctrl+C.

---

## Known Limitations

- Only TCP SYN packets are observed. UDP, ICMP, and other scan types (FIN, NULL, Xmas) are not.
- Only inbound traffic forms sessions. Outbound, local, and transit events are logged but not grouped.
- Local addresses are read once at startup. If the interface's IP changes (DHCP, reconnecting to Wi-Fi), restart MIRAGE or use `-local`.
- The sweep interval (10 s) and the event buffer (4,096) are constants in [`cmd/mirage/main.go`](cmd/mirage/main.go). When the buffer is full, events are dropped and counted in `capture_stats`, also during replay, so a very large pcap may not score the same on every run.
- A session is only re-scored when its host sends a packet. A host that goes quiet keeps its last state until it sends again or its session expires, so `session_closed` shows the state after the last packet, not the highest one reached.
- A scan that stays under both rules at once (at most 5 distinct ports a minute and at most 10 SYNs a second) scores 0 and is not detected. Neither are scans spread across many source addresses, since each address is its own session.
- In replay mode, sessions close when the file ends rather than by timeout, because the idle timer runs on wall-clock time.

---

## Project Layout

```
cmd/mirage/         entry point: flags, packet capture and decoding, the session goroutine, shutdown
internal/event/     NetworkEvent, TCP flags, direction classification
internal/session/   session manager: groups inbound events per remote host
internal/inspect/   local HTTP inspection API
internal/timeline/  rolling window of recent SYNs per session
internal/detect/    detection rules, score and states
tools/genpcap/      writes the synthetic capture used for replay tests
```

---

## Non-Goals

MIRAGE is not intended to be:

- an autonomous offensive security system
- a vulnerability exploitation framework
- malware
- an AI-based intrusion detection system
- a replacement for a firewall
- a production-ready security appliance

The project is primarily an exploration of **Linux networking, cyber deception, behavioral detection, isolation, and dynamic network architecture**.

---

## Security

MIRAGE works directly with Linux networking and needs elevated privileges for packet capture, and later for network namespaces and firewall configuration.

Develop and test it in an isolated environment. Virtual machines or a dedicated lab network are strongly recommended. Do not expose experimental MIRAGE deployments directly to untrusted networks.

---

## AI Assistance

Claude (Anthropic's AI assistant) was used to help write some of the commit messages and code comments in this project.
