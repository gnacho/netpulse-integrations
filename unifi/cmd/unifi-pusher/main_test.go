package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/internal/pusher"
	"github.com/gnacho/netpulse-integrations/unifi"
	"github.com/gnacho/netpulse/agent/probe"
)

func unifiPusherConfig(server string) pusher.Config {
	return pusher.Config{
		Name: "unifi-pusher", Token: "token", Slug: "ctrl",
		Version: "test", Interval: 20 * time.Millisecond,
	}
}

// End to end against the real poller: a controller that rejects the
// credentials must not get a login every cycle, because retrying the same
// failed login can trip its brute-force protection. The pusher pauses with a
// doubling backoff instead and tries again later, so a console that rejected
// the login only while it was updating is picked up without a restart (#102).
func TestRunBacksOffAfterRejectedLogin(t *testing.T) {
	var logins atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/api/auth/login", func(w http.ResponseWriter, _ *http.Request) {
		if logins.Add(1) >= 3 {
			cancel()
		}
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cfg := unifiPusherConfig("http://127.0.0.1:1")
	cfg.TerminalBackoff = backoff.Terminal{Initial: 50 * time.Millisecond, Max: time.Second}
	poller := unifi.New(unifi.Config{Host: ts.URL})
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		done <- pusher.Run(ctx, cfg, pusher.FromData(poller.Poll))
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Run did not retry the login after the backoff (logins: %d)", logins.Load())
	}
	// Three logins with a 20 ms interval would take 40 ms when retried every
	// cycle; with the backoff they are 50 ms and 100 ms apart.
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("three logins in %v: the rejection was retried every cycle", elapsed)
	}
	if got := logins.Load(); got != 3 {
		t.Fatalf("login endpoint hit %d times, want 3", got)
	}
}

// Transient failures keep being retried: an unreachable controller must not
// disable the pusher.
func TestRunKeepsRetryingTransientFailures(t *testing.T) {
	ts := httptest.NewServer(http.NewServeMux())
	url := ts.URL
	ts.Close() // nothing listens there anymore: connection refused every cycle

	poller := unifi.New(unifi.Config{Host: url})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner := pusher.FromData(poller.Poll)
	var polls atomic.Int64
	collect := func(ctx context.Context) (*probe.Payload, error) {
		if polls.Add(1) >= 3 {
			cancel()
		}
		return inner(ctx)
	}
	done := make(chan error, 1)
	go func() {
		done <- pusher.Run(ctx, unifiPusherConfig("http://127.0.0.1:1"), collect)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Run did not keep retrying transient failures")
	}
	if got := polls.Load(); got < 3 {
		t.Fatalf("collector ran %d times, want at least 3", got)
	}
}
