package pusher

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/internal/push"
	"github.com/gnacho/netpulse/agent/probe"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("NETPULSE_SERVER", "https://netpulse.example/")
	t.Setenv("NETPULSE_TOKEN", "secret")
	t.Setenv("NETPULSE_SLUG", "living-room")
	t.Setenv("NETPULSE_INTERVAL", "45s")
	t.Setenv("NETPULSE_SERVER_FP", strings.Repeat("01", 32))
	t.Setenv("NETPULSE_CA_FILE", "")
	cfg, err := ConfigFromEnv("test-pusher", "1.2.3")
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.Token != "secret" || cfg.Slug != "living-room" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.Interval != 45*time.Second || cfg.Name != "test-pusher" || cfg.Version != "1.2.3" {
		t.Fatalf("unexpected runtime config: %+v", cfg)
	}
	if cfg.PushClient == nil {
		t.Fatal("ConfigFromEnv did not construct the shared push client")
	}
}

func TestConfigFromEnvRejectsHTTPSWithoutConfiguredTrust(t *testing.T) {
	t.Setenv("NETPULSE_SERVER", "https://netpulse.example")
	t.Setenv("NETPULSE_TOKEN", "secret")
	t.Setenv("NETPULSE_SLUG", "router")
	t.Setenv("NETPULSE_SERVER_FP", "")
	t.Setenv("NETPULSE_CA_FILE", "")
	if _, err := ConfigFromEnv("test", "1"); err == nil || !strings.Contains(err.Error(), "HTTPS requires") {
		t.Fatalf("https without pin or CA must fail closed, got %v", err)
	}
	t.Setenv("NETPULSE_SERVER", "http://netpulse.example")
	t.Setenv("NETPULSE_CA_FILE", "unused-on-http.pem")
	if _, err := ConfigFromEnv("test", "1"); err != nil {
		t.Fatalf("plain HTTP should ignore TLS-only trust settings: %v", err)
	}
}

func TestConfigFromEnvRejectsMissingAndInvalidSettings(t *testing.T) {
	t.Setenv("NETPULSE_SERVER", "https://netpulse.example")
	t.Setenv("NETPULSE_TOKEN", "secret")
	t.Setenv("NETPULSE_SLUG", "router")
	for _, key := range []string{"NETPULSE_SERVER", "NETPULSE_TOKEN", "NETPULSE_SLUG"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if _, err := ConfigFromEnv("test", "1"); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected missing %s error, got %v", key, err)
			}
		})
	}
	t.Setenv("NETPULSE_SERVER", "https://netpulse.example")
	t.Setenv("NETPULSE_TOKEN", "secret")
	t.Setenv("NETPULSE_SLUG", "router")
	for _, value := range []string{"soon", "0s", "-1s"} {
		t.Setenv("NETPULSE_INTERVAL", value)
		if _, err := ConfigFromEnv("test", "1"); err == nil {
			t.Fatalf("expected interval %q to fail", value)
		}
	}
}

func TestPushSignsExactBody(t *testing.T) {
	const token = "test-token"
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/ingest/agent" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		gotBody, _ = io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(token))
		_, _ = mac.Write(gotBody)
		want := hex.EncodeToString(mac.Sum(nil))
		if got := r.Header.Get("X-Agent-Signature"); !hmac.Equal([]byte(got), []byte(want)) {
			t.Errorf("invalid signature %q, want %q", got, want)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	payload := &probe.Payload{Router: "router", Kind: "external", Ts: 1, Interval: 30}
	cfg := Config{Token: token, PushClient: testPushClient(t, server.URL)}
	if err := Push(context.Background(), cfg, payload); err != nil {
		t.Fatalf("Push: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("request body is not JSON: %v", err)
	}
}

func TestPushReportsHTTPErrorWithoutToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad payload", http.StatusBadRequest)
	}))
	defer server.Close()
	cfg := Config{Token: "do-not-leak", PushClient: testPushClient(t, server.URL)}
	err := Push(context.Background(), cfg, &probe.Payload{})
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "bad payload") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), cfg.Token) {
		t.Fatalf("error leaked token: %v", err)
	}
}

func TestRunNormalizesExternalEnvelopeAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	received := make(chan probe.Payload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload probe.Payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		received <- payload
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	cfg := Config{
		Name:       "test-pusher",
		Token:      "token",
		Slug:       "asus",
		Version:    "2.0.0",
		Interval:   time.Minute,
		PushClient: testPushClient(t, server.URL),
	}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, func(context.Context) (*probe.Payload, error) {
			return &probe.Payload{Router: "wrong", Kind: "agent"}, nil
		})
	}()
	select {
	case payload := <-received:
		cancel()
		if payload.Router != "asus" || payload.Kind != "external" || payload.Version != "2.0.0" || payload.Interval != 60 {
			t.Fatalf("unexpected envelope: %+v", payload)
		}
		if payload.Ts == 0 {
			t.Fatal("timestamp was not set")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for push")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
}

func testPushClient(t *testing.T, server string) *push.Client {
	t.Helper()
	client, err := push.NewClient(server, time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestFromDataRejectsNil(t *testing.T) {
	collect := FromData(func(context.Context) (*probe.PayloadData, error) { return nil, nil })
	if _, err := collect(context.Background()); err == nil {
		t.Fatal("expected nil data error")
	}
}

type terminalTestError struct{}

func (terminalTestError) Error() string  { return "credentials rejected" }
func (terminalTestError) Terminal() bool { return true }

type plainTestError struct{}

func (plainTestError) Error() string { return "timeout" }

// A terminal poll failure (rejected credentials) must not hammer the device
// every cycle, but it must not stop the pusher for good either: a console that
// is updating can reject a login for a few minutes (#102). The loop keeps the
// ALERT, pauses with a doubling backoff that a non-terminal failure does not
// reset, and starts over after a good poll. Fake time (synctest) pins the
// actual schedule, not only the logged delays.
func TestRunBacksOffOnTerminalPollFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(old)

		cfg := Config{
			Name: "test-pusher", Token: "token", Slug: "ctrl", Interval: time.Minute,
			TerminalBackoff: backoff.Terminal{Initial: 5 * time.Minute, Max: 20 * time.Minute},
		}
		// nil PushClient: the push fails without network, the collect still
		// counts as a good poll.
		script := []error{terminalTestError{}, terminalTestError{}, plainTestError{}, terminalTestError{}, nil, terminalTestError{}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		var at []time.Duration
		err := Run(ctx, cfg, func(context.Context) (*probe.Payload, error) {
			at = append(at, time.Since(start))
			if len(at) > len(script) {
				cancel()
				return nil, terminalTestError{}
			}
			if e := script[len(at)-1]; e != nil {
				return nil, e
			}
			return &probe.Payload{}, nil
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		// 0 terminal -> 5m; 5m terminal -> 10m; 15m timeout -> interval;
		// 16m terminal -> 20m (not reset by the timeout); 36m good poll ->
		// interval; 37m terminal -> 5m (reset); 42m.
		want := []time.Duration{0, 5 * time.Minute, 15 * time.Minute, 16 * time.Minute, 36 * time.Minute, 37 * time.Minute, 42 * time.Minute}
		if fmt.Sprint(at) != fmt.Sprint(want) {
			t.Fatalf("polls at %v, want %v", at, want)
		}
		if got := strings.Count(logs.String(), "ALERT: integration paused after terminal poll failure"); got != 5 {
			t.Fatalf("ALERT lines = %d, want 5\n%s", got, logs.String())
		}
	})
}

// A cancelled context ends the backoff pause and Run returns without error.
func TestRunStopsDuringTerminalBackoffOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := Config{Name: "test-pusher", Token: "token", Slug: "ctrl", Interval: time.Minute}
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, cfg, func(context.Context) (*probe.Payload, error) {
				calls++
				return nil, terminalTestError{}
			})
		}()
		synctest.Wait() // Run is now blocked in the backoff pause.
		if calls != 1 {
			t.Fatalf("collector called %d times before the pause, want 1", calls)
		}
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
		default:
			t.Fatal("Run did not stop during the backoff pause")
		}
	})
}

func TestStandalonePushUsesNETPULSECAFile(t *testing.T) {
	var received bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		if r.Header.Get("Authorization") != "Bearer secret" || r.Header.Get("X-Agent-Signature") == "" {
			t.Errorf("missing signed push headers")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "netpulse-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETPULSE_SERVER", server.URL)
	t.Setenv("NETPULSE_TOKEN", "secret")
	t.Setenv("NETPULSE_SLUG", "router")
	t.Setenv("NETPULSE_SERVER_FP", "")
	t.Setenv("NETPULSE_CA_FILE", caPath)
	cfg, err := ConfigFromEnv("test", "1")
	if err != nil {
		t.Fatal(err)
	}
	if err := Push(context.Background(), cfg, &probe.Payload{Router: "router"}); err != nil {
		t.Fatalf("Push with NETPULSE_CA_FILE: %v", err)
	}
	if !received {
		t.Fatal("HTTPS ingest endpoint was not called")
	}
}
