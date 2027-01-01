package routeros

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

// Internet health (#117). NetPulse answers each push of the main router with
// the addresses it wants measured. The router pings them, on a clock of its
// own, and the rounds travel in the next push.
//
// The native agent's monitor is not reused on purpose. It runs on the router,
// so a ping it cannot run is a ping with no answer. Here the router is at the
// other end of an API session: losing that session says nothing about the
// Internet line, and such a round must be dropped instead of being reported as
// an outage.
const (
	internetMinEvery  = 30 * time.Second
	internetMaxEvery  = 10 * time.Minute
	internetConfirm   = 10 * time.Second // repeat of a round nobody answered
	internetKeep      = 1440             // a day of rounds at the default pace
	internetPings     = 3
	internetTraceEach = 6 * time.Hour
	internetTraceHops = 12
	noRouteStatus     = "no route to host"
)

type internetMonitor struct {
	now func() time.Time

	mu      sync.Mutex
	targets []string
	every   time.Duration
	pending []probe.InternetRound
	last    *probe.InternetRound
	fails   int       // rounds in a row with no answer
	seenUp  bool      // some target has answered since the plan was set
	traced  time.Time // last trace with the line up
	broken  string    // why the last round could not be measured, "" if it was
	wake    chan struct{}
}

func newInternetMonitor() *internetMonitor {
	return &internetMonitor{now: time.Now, wake: make(chan struct{}, 1)}
}

// setPlan replaces what is measured. No plan stops the probing. Resolvers in
// the plan are ignored: RouterOS answers /resolve from its own cache, so the
// result would not describe the resolver.
func (m *internetMonitor) setPlan(plan *probe.InternetPlan) {
	var targets []string
	every := time.Minute
	if plan != nil {
		for _, t := range plan.Targets {
			if len(targets) < probe.InternetMaxTargets && probe.ValidInternetTarget(t) && !slices.Contains(targets, t) {
				targets = append(targets, t)
			}
		}
		if plan.IntervalS > 0 {
			every = min(max(time.Duration(plan.IntervalS)*time.Second, internetMinEvery), internetMaxEvery)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if every == m.every && slices.Equal(targets, m.targets) {
		return
	}
	m.targets, m.every = targets, every
	m.last, m.fails, m.seenUp, m.traced = nil, 0, false, time.Time{}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// ack forgets the rounds a push has delivered.
func (m *internetMonitor) ack(ts int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = slices.DeleteFunc(m.pending, func(r probe.InternetRound) bool { return r.Ts <= ts })
}

// fill adds the undelivered rounds to a payload and, unless ping_target
// already measured them, the latency and loss of the WAN: the best target of
// the last round. They stay unset while there is nothing trustworthy to say.
func (m *internetMonitor) fill(data *probe.PayloadData, line bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data.Internet = slices.Clone(m.pending)
	if !line || data.System == nil || m.last == nil || !m.seenUp || m.fails == 1 {
		return
	}
	for _, r := range m.last.Results {
		if data.System.LossPct == nil || r.LossPct < *data.System.LossPct {
			data.System.LossPct = floatPtr(r.LossPct)
		}
		if r.LatencyMs != nil && (data.System.LatencyMs == nil || *r.LatencyMs < *data.System.LatencyMs) {
			data.System.LatencyMs = floatPtr(*r.LatencyMs)
		}
	}
}

// Delivered is called after a push NetPulse accepted, with what was sent and
// the body of the answer, which carries what the server wants measured.
func (p *Poller) Delivered(sent *probe.PayloadData, answer []byte) {
	if sent != nil && len(sent.Internet) > 0 {
		p.internet.ack(sent.Internet[len(sent.Internet)-1].Ts)
	}
	var body struct {
		Internet *probe.InternetPlan `json:"internet"`
	}
	if json.Unmarshal(answer, &body) != nil {
		return // not an answer this version understands: keep the plan
	}
	p.internet.setPlan(body.Internet)
}

// RunInternet measures until ctx ends. It does nothing while there is no plan.
func (p *Poller) RunInternet(ctx context.Context) {
	for {
		var next <-chan time.Time
		if wait, active := p.internetRound(ctx); active {
			next = time.After(wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-p.internet.wake:
		case <-next:
		}
	}
}

// internetRound does one pass and says how long to wait for the next one.
func (p *Poller) internetRound(ctx context.Context) (wait time.Duration, active bool) {
	m := p.internet
	m.mu.Lock()
	targets, every := m.targets, m.every
	confirming := m.seenUp && m.fails == 1
	traceDue := m.now().Sub(m.traced) >= internetTraceEach
	m.mu.Unlock()
	if len(targets) == 0 {
		return 0, false
	}
	round, err := p.measureInternet(ctx, targets, confirming, traceDue)
	if ctx.Err() != nil {
		return 0, false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if reason := err.Error(); reason != m.broken {
			m.broken = reason
			if isPermissionDenied(err) {
				p.logger.Warn("routeros: internet health needs the \"test\" policy in the API user's group", "error", err)
			} else {
				p.logger.Warn("routeros: internet health not measured", "error", err)
			}
		}
		return every, true
	}
	m.broken = ""
	if !slices.Equal(targets, m.targets) {
		return 0, true // the plan changed meanwhile: start over
	}
	if len(m.pending) >= internetKeep {
		m.pending = m.pending[1:]
	}
	m.pending = append(m.pending, *round)
	m.last = round
	if !round.Failed() {
		if traceDue {
			m.traced = m.now()
		}
		m.fails, m.seenUp = 0, true
		return every, true
	}
	m.fails++
	if m.fails == 1 {
		return internetConfirm, true
	}
	return every, true
}

// measureInternet pings every target over one API session. An error means the
// round could not be measured, not that the line is down.
func (p *Poller) measureInternet(ctx context.Context, targets []string, confirming, traceDue bool) (*probe.InternetRound, error) {
	if p.err != nil {
		return nil, p.err
	}
	round := &probe.InternetRound{Ts: p.internet.now().Unix()}
	conn, err := p.dialAPI(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Reads do not watch ctx: closing the session is what stops them.
	defer context.AfterFunc(ctx, conn.Close)()

	noRoute := true
	for _, target := range targets {
		rows, err := conn.queryRows("/ping", "=address="+target, "=count="+strconv.Itoa(internetPings))
		if err != nil {
			return nil, err
		}
		latency, loss := routerOSPing(rows)
		if loss == nil {
			return nil, fmt.Errorf("routeros: /ping %s gave no packet-loss", target)
		}
		for _, row := range rows {
			noRoute = noRoute && row["status"] == noRouteStatus
		}
		round.Results = append(round.Results, probe.InternetResult{Target: target, LatencyMs: latency, LossPct: *loss})
	}

	// One trace now and then with the line up, and another when an outage is
	// confirmed: comparing them tells where it breaks. It is an extra, so a
	// failure only leaves it out.
	failed := round.Failed()
	switch {
	case failed && confirming && noRoute:
		round.Trace = &probe.InternetTrace{NoRoute: true}
	case failed && confirming, !failed && traceDue:
		rows, err := conn.queryRows("/tool/traceroute", "=address="+targets[0], "=count=1",
			"=use-dns=no", "=timeout=1s", "=max-hops="+strconv.Itoa(internetTraceHops))
		if err == nil {
			round.Trace = &probe.InternetTrace{Hops: routerOSHops(rows)}
		}
	}
	return round, nil
}

// routerOSHops reads the last snapshot of a traceroute. The API repeats the
// whole table every second, each copy with its own .section, and an address
// that is empty is a hop that did not answer.
func routerOSHops(rows []map[string]string) []probe.InternetHop {
	if len(rows) == 0 {
		return nil
	}
	section := rows[len(rows)-1][".section"]
	var hops []probe.InternetHop
	last := 0
	for _, row := range rows {
		if row[".section"] != section {
			continue
		}
		hop := probe.InternetHop{IP: strings.TrimSpace(row["address"])}
		if hop.IP != "" {
			if ms, ok := parseRouterOSMs(row["avg"]); ok {
				hop.Ms = floatPtr(ms)
			}
		}
		hops = append(hops, hop)
		if hop.IP != "" {
			last = len(hops)
		}
	}
	return hops[:last]
}
