package supervisor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/internal/push"
	"github.com/gnacho/netpulse/agent/probe"
)

type terminalTestError struct{}

func (terminalTestError) Error() string  { return "credentials rejected" }
func (terminalTestError) Terminal() bool { return true }

type plainTestError struct{}

func (plainTestError) Error() string { return "timeout" }

// A terminal failure pauses the poller with a doubling backoff instead of
// disabling it until a restart (#102), keeps the ALERT, and starts the backoff
// over after a good poll. Nil data and a non-terminal failure do not reset it.
// Fake time (synctest) pins the actual schedule.
func TestTerminalPollErrorBacksOffAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, err := push.NewClient("http://127.0.0.1:1", time.Second, "", "")
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type step struct {
			err  error
			data bool
		}
		script := []step{{err: terminalTestError{}}, {}, {err: plainTestError{}}, {err: terminalTestError{}}, {data: true}, {err: terminalTestError{}}}
		start := time.Now()
		var at []time.Duration
		runPoller(ctx, client, Poller{
			Vendor: "bbox", Slug: "hall", Token: "token", Interval: 10 * time.Second,
			TerminalBackoff: backoff.Terminal{Initial: time.Minute, Max: 4 * time.Minute},
			Collect: func(context.Context) (*probe.PayloadData, error) {
				at = append(at, time.Since(start))
				if len(at) > len(script) {
					cancel()
					return nil, terminalTestError{}
				}
				s := script[len(at)-1]
				if s.data {
					return &probe.PayloadData{}, nil
				}
				return nil, s.err
			},
		}, logger)
		// 0 terminal -> 1m; 60s nil data -> 10s; 70s timeout -> 10s;
		// 80s terminal -> 2m (not reset); 200s good poll -> 10s;
		// 210s terminal -> 1m (reset); 270s.
		want := []time.Duration{0, 60 * time.Second, 70 * time.Second, 80 * time.Second, 200 * time.Second, 210 * time.Second, 270 * time.Second}
		if fmt.Sprint(at) != fmt.Sprint(want) {
			t.Fatalf("polls at %v, want %v", at, want)
		}
		if got := strings.Count(logs.String(), "ALERT: integration paused after terminal poll failure"); got != 4 {
			t.Fatalf("ALERT lines = %d, want 4\n%s", got, logs.String())
		}
	})
}

// One poller in backoff does not delay its siblings.
func TestTerminalBackoffLeavesSiblingPollersAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, err := push.NewClient("http://127.0.0.1:1", time.Second, "", "")
		if err != nil {
			t.Fatal(err)
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
		defer cancel()
		var mu sync.Mutex
		polls := map[string]int{}
		poller := func(slug string, err error) Poller {
			return Poller{
				Vendor: "bbox", Slug: slug, Token: "token-" + slug, Interval: 10 * time.Second,
				TerminalBackoff: backoff.Terminal{Initial: time.Minute, Max: time.Minute},
				Collect: func(context.Context) (*probe.PayloadData, error) {
					mu.Lock()
					polls[slug]++
					mu.Unlock()
					if err != nil {
						return nil, err
					}
					return nil, plainTestError{}
				},
			}
		}
		if err := Run(ctx, client, []Poller{poller("rejected", terminalTestError{}), poller("healthy", nil)}, logger); err != nil {
			t.Fatalf("Run: %v", err)
		}
		// rejected: 0s, 60s. healthy: every 10 s from 0 to 90 s.
		if polls["rejected"] != 2 || polls["healthy"] != 10 {
			t.Fatalf("polls = %v, want rejected 2 and healthy 10", polls)
		}
	})
}

func TestRunRejectsNoPollers(t *testing.T) {
	err := Run(context.Background(), nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "no integrations are configured") {
		t.Fatalf("err = %v, want no integrations error", err)
	}
}

func TestRunRejectsInvalidPollerConfigs(t *testing.T) {
	collect := func(context.Context) (*probe.PayloadData, error) { return &probe.PayloadData{}, nil }
	cases := []struct {
		name string
		p    Poller
	}{
		{"missing vendor", Poller{Slug: "s", Token: "t", Interval: 10 * time.Second, Collect: collect}},
		{"missing slug", Poller{Vendor: "v", Token: "t", Interval: 10 * time.Second, Collect: collect}},
		{"missing token", Poller{Vendor: "v", Slug: "s", Interval: 10 * time.Second, Collect: collect}},
		{"interval below minimum", Poller{Vendor: "v", Slug: "s", Token: "t", Interval: 9 * time.Second, Collect: collect}},
		{"sub-second interval", Poller{Vendor: "v", Slug: "s", Token: "t", Interval: 1500 * time.Millisecond, Collect: collect}},
		{"missing collect", Poller{Vendor: "v", Slug: "s", Token: "t", Interval: 10 * time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Run(context.Background(), nil, []Poller{tc.p}, nil)
			if err == nil || !strings.Contains(err.Error(), "invalid configuration") {
				t.Fatalf("err = %v, want invalid configuration", err)
			}
		})
	}
}

func TestRunRejectsDuplicateSlugs(t *testing.T) {
	collect := func(context.Context) (*probe.PayloadData, error) { return &probe.PayloadData{}, nil }
	err := Run(context.Background(), nil, []Poller{
		{Vendor: "bbox", Slug: "hall", Token: "t1", Interval: 10 * time.Second, Collect: collect},
		{Vendor: "routeros", Slug: "hall", Token: "t2", Interval: 10 * time.Second, Collect: collect},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), `duplicate integration slug "hall"`) {
		t.Fatalf("err = %v, want duplicate slug error", err)
	}
}

func TestRunClosesPollersAfterContextCancellation(t *testing.T) {
	client, err := push.NewClient("http://127.0.0.1", time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	closed := make(chan string, 2)
	pollers := []Poller{
		{Vendor: "bbox", Slug: "hall", Token: "t1", Interval: 10 * time.Second,
			Collect: func(context.Context) (*probe.PayloadData, error) { return &probe.PayloadData{}, nil },
			Close:   func(context.Context) error { closed <- "hall"; return nil }},
		{Vendor: "routeros", Slug: "attic", Token: "t2", Interval: 10 * time.Second,
			Collect: func(context.Context) (*probe.PayloadData, error) { return &probe.PayloadData{}, nil },
			Close:   func(context.Context) error { closed <- "attic"; return nil }},
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, client, pollers, logger) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	close(closed)
	got := map[string]bool{}
	for slug := range closed {
		got[slug] = true
	}
	if len(got) != 2 {
		t.Fatalf("close called for %v, want both pollers", got)
	}
}
