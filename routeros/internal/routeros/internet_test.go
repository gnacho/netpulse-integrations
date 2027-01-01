package routeros

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

// Replies recorded from a CHR on RouterOS 7.25.1.
var (
	pingUp = [][]byte{
		testSentence("!re", "=seq=0", "=host=1.1.1.1", "=time=9ms228us", "=sent=1", "=received=1", "=packet-loss=0", "=avg-rtt=9ms228us"),
		testSentence("!re", "=seq=1", "=host=1.1.1.1", "=time=8ms718us", "=sent=2", "=received=2", "=packet-loss=0", "=avg-rtt=8ms973us"),
		testSentence("!done"),
	}
	pingTimeout = [][]byte{
		testSentence("!re", "=seq=0", "=host=203.0.113.9", "=status=timeout", "=sent=1", "=received=0", "=packet-loss=100"),
		testSentence("!done"),
	}
	pingNoRoute = [][]byte{
		testSentence("!re", "=seq=0", "=status=no route to host", "=sent=1", "=received=0", "=packet-loss=100"),
		testSentence("!done"),
	}
	pingRefused = [][]byte{testSentence("!trap", "=message=not enough permissions (9)"), testSentence("!done")}
	traceroute  = [][]byte{
		testSentence("!re", "=address=10.0.2.2", "=loss=0", "=avg=0.1", "=.section=0"),
		testSentence("!re", "=address=", "=loss=0", "=last=0", "=.section=0"),
		testSentence("!re", "=address=10.0.2.2", "=loss=0", "=avg=0.2", "=.section=1"),
		testSentence("!re", "=address=", "=loss=100", "=last=timeout", "=.section=1"),
		testSentence("!re", "=address=10.0.6.103", "=loss=0", "=avg=2.4", "=.section=1"),
		testSentence("!re", "=address=", "=loss=100", "=last=timeout", "=.section=1"),
		testSentence("!done"),
	}
)

const planAnswer = `{"ok":true,"internet":{"targets":["1.1.1.1","9.9.9.9"],"intervalS":60,"dns":["1.1.1.1"]}}`

func internetPoller(t *testing.T, ping *atomic.Pointer[[][]byte]) (*Poller, *fakeRouterOSAPI) {
	t.Helper()
	p, f := fakeAPIPoller(t, func(cmd string) [][]byte {
		switch cmd {
		case "/ping":
			return *ping.Load()
		case "/tool/traceroute":
			return traceroute
		}
		return fixtureAPIReplies()[cmd]
	}, 2*time.Second)
	// Every round gets its own second, as it does on the real clock.
	now := time.Unix(1_800_000_000, 0)
	p.internet.now = func() time.Time { now = now.Add(time.Second); return now }
	return p, f
}

func TestInternetNothingIsMeasuredWithoutAPlan(t *testing.T) {
	var ping atomic.Pointer[[][]byte]
	ping.Store(&pingUp)
	p, f := internetPoller(t, &ping)
	p.Delivered(nil, []byte(`{"ok":true}`))
	if _, active := p.internetRound(context.Background()); active || sawCommand(f.recorded(), "/ping") {
		t.Fatal("measured without being asked to")
	}
}

func TestInternetRoundsAreKeptUntilDelivered(t *testing.T) {
	var ping atomic.Pointer[[][]byte]
	ping.Store(&pingUp)
	p, f := internetPoller(t, &ping)
	p.Delivered(nil, []byte(planAnswer))
	if wait, active := p.internetRound(context.Background()); !active || wait != time.Minute {
		t.Fatalf("wait = %v active = %v, want the plan's minute", wait, active)
	}
	if sawCommand(f.recorded(), "/resolve") {
		t.Fatal("resolvers are not measured from RouterOS")
	}

	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Internet) != 1 || len(data.Internet[0].Results) != 2 {
		t.Fatalf("internet = %+v, want one round with both targets", data.Internet)
	}
	res := data.Internet[0].Results[0]
	if res.Target != "1.1.1.1" || res.LossPct != 0 || res.LatencyMs == nil || *res.LatencyMs != 8.973 {
		t.Fatalf("result = %+v", res)
	}
	if data.System.LatencyMs == nil || *data.System.LatencyMs != 8.973 || data.System.LossPct == nil {
		t.Fatal("the WAN latency and loss must come from the round when there is no ping_target")
	}
	// A hop that did not answer stays in the middle and is dropped at the end.
	tr := data.Internet[0].Trace
	if tr == nil || len(tr.Hops) != 3 || tr.Hops[1].IP != "" || tr.Hops[2].IP != "10.0.6.103" || *tr.Hops[2].Ms != 2.4 {
		t.Fatalf("trace = %+v", tr)
	}

	// The push failed: the round travels again. Once delivered, it does not.
	again, _ := p.Poll(context.Background())
	if len(again.Internet) != 1 {
		t.Fatal("an undelivered round was lost")
	}
	p.internetRound(context.Background())
	p.Delivered(again, []byte(planAnswer))
	rest, _ := p.Poll(context.Background())
	if len(rest.Internet) != 1 || rest.Internet[0].Ts <= again.Internet[0].Ts {
		t.Fatalf("internet = %+v, want only the round measured after that push", rest.Internet)
	}
}

func TestInternetOutageIsConfirmedAndTraced(t *testing.T) {
	for name, tc := range map[string]struct {
		down    [][]byte
		noRoute bool
	}{"timeout": {pingTimeout, false}, "no route": {pingNoRoute, true}} {
		t.Run(name, func(t *testing.T) {
			var ping atomic.Pointer[[][]byte]
			ping.Store(&pingUp)
			p, _ := internetPoller(t, &ping)
			p.Delivered(nil, []byte(planAnswer))
			p.internetRound(context.Background())
			ping.Store(&tc.down)
			if wait, _ := p.internetRound(context.Background()); wait != internetConfirm {
				t.Fatalf("wait = %v, want a quick second look", wait)
			}
			data, _ := p.Poll(context.Background())
			if data.System.LossPct != nil {
				t.Fatal("one lost round is not a figure to show yet")
			}
			if wait, _ := p.internetRound(context.Background()); wait != time.Minute {
				t.Fatalf("wait = %v, want the usual pace", wait)
			}
			data, _ = p.Poll(context.Background())
			r := data.Internet
			if len(r) != 3 || !r[1].Failed() || !r[2].Failed() || r[1].Trace != nil || r[2].Trace == nil {
				t.Fatalf("rounds = %+v, want the trace with the confirmed outage only", r)
			}
			if r[2].Trace.NoRoute != tc.noRoute {
				t.Fatalf("noRoute = %v, want %v", r[2].Trace.NoRoute, tc.noRoute)
			}
			if data.System.LossPct == nil || *data.System.LossPct != 100 || data.System.LatencyMs != nil {
				t.Fatal("a confirmed outage is 100% loss and no latency")
			}
		})
	}
}

// Losing the router is not losing the Internet.
func TestInternetRoundThatCannotBeMeasuredIsNotAnOutage(t *testing.T) {
	var ping atomic.Pointer[[][]byte]
	ping.Store(&pingRefused)
	p, f := internetPoller(t, &ping)
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	p.Delivered(nil, []byte(planAnswer))
	p.internetRound(context.Background())
	p.internetRound(context.Background())
	if got := strings.Count(logs.String(), "policy"); got != 1 {
		t.Fatalf("the missing policy was logged %d times, want once: %s", got, logs.String())
	}
	_ = f.listener.Close()
	if wait, active := p.internetRound(context.Background()); !active || wait != time.Minute {
		t.Fatalf("wait = %v active = %v, want to keep trying", wait, active)
	}
	data := &probe.PayloadData{System: &probe.SystemData{}}
	p.internet.fill(data, true)
	if len(data.Internet) != 0 || data.System.LossPct != nil {
		t.Fatalf("a round that was not measured was reported: %+v", data.Internet)
	}
}

func TestRunInternetStopsWithItsContext(t *testing.T) {
	var ping atomic.Pointer[[][]byte]
	ping.Store(&[][]byte{{}}) // the router never answers
	p, _ := internetPoller(t, &ping)
	p.cfg.Timeout = time.Minute
	p.Delivered(nil, []byte(planAnswer))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.RunInternet(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a ping in progress kept RunInternet alive")
	}
}
