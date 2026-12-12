package keenetic

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encoding/json"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/keenetic/internal/keeneticapi"
	"github.com/gnacho/netpulse/agent/probe"
)

// fleetFixture builds a controller fake and a member fake whose mesh entry
// points at the member fake's address: the exact topology a fleet poller
// sees (mesh report from the controller, member queried directly).
func fleetFixture(t *testing.T) (*fakeRCI, *fakeRCI) {
	t.Helper()
	dir := fixtureDir(t)
	controller := newFakeRCI(t, dir, false)
	member := newFakeRCI(t, dir, true)

	memberJSON, err := os.ReadFile(filepath.Join(dir, "mws_member_mesh.json"))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	var list []map[string]any
	if err := json.Unmarshal(memberJSON, &list); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	list[0]["ip"] = strings.TrimPrefix(member.server.URL, "http://")
	rewritten, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	controller.paths["show/mws/member"] = string(rewritten)
	return controller, member
}

func TestFleetPollAllSharesMeshReport(t *testing.T) {
	controller, _ := fleetFixture(t)
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	results := fleet.PollAll(context.Background())
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	for _, res := range results {
		if res.Err != nil {
			t.Fatalf("unit %s: %v", res.Unit.Slug, res.Err)
		}
		if res.Data == nil {
			t.Fatalf("unit %s: nil payload", res.Unit.Slug)
		}
	}
	if results[0].Unit.Slug != "keenetic-main" || results[1].Unit.Slug != "keenetic-ap1" {
		t.Fatalf("slugs = %q/%q", results[0].Unit.Slug, results[1].Unit.Slug)
	}
	// The controller payload excludes the member MACs; the member payload
	// carries its own client.
	if got := len(results[0].Data.Wireless.Clients); got != 4 {
		t.Fatalf("controller clients = %d, want 4", got)
	}
	if got := len(results[1].Data.Wireless.Clients); got != 1 {
		t.Fatalf("member clients = %d, want 1", got)
	}
	// Efficiency contract of the fleet shape: the mesh report is fetched
	// ONCE per cycle, not per unit.
	if got := controller.calls["show/mws/member"]; got != 1 {
		t.Fatalf("mws/member fetched %d times per cycle, want 1", got)
	}
}

func TestFleetRunPushesEachUnit(t *testing.T) {
	controller, _ := fleetFixture(t)
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pushed := map[string]bool{}
	err = fleet.Run(ctx, 20*time.Millisecond, func(_ context.Context, u Unit, data *probe.PayloadData) error {
		if data == nil {
			t.Errorf("unit %s pushed a nil payload", u.Slug)
		}
		pushed[u.Slug] = true
		if len(pushed) == 2 {
			cancel()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !pushed["keenetic-main"] || !pushed["keenetic-ap1"] {
		t.Fatalf("pushed = %v, want both units", pushed)
	}
}

// A credential rejection by the controller pauses the whole fleet with the
// shared backoff instead of stopping it for good (#102): the router sees one
// login per backoff step, not one per cycle, and Run returns only on ctx.
func TestFleetRunBacksOffOnTerminalAuth(t *testing.T) {
	dir := fixtureDir(t)
	f := newFakeRCI(t, dir, false)
	f.rejectAuth = true
	fleet, err := NewFleet(Config{Host: f.server.URL, User: "viewer", Password: "wrong"}, []Unit{
		{Slug: "keenetic-main", Token: "t"},
		{Slug: "keenetic-ap1", Token: "t2", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	fleet.TerminalBackoff = backoff.Terminal{Initial: 100 * time.Millisecond, Max: 400 * time.Millisecond}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)

	// Attempts at 0, 100 and 300 ms fall inside the window; one per 10 ms
	// cycle would be about 45.
	ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
	defer cancel()
	err = fleet.Run(ctx, 10*time.Millisecond, func(_ context.Context, _ Unit, _ *probe.PayloadData) error {
		t.Error("no payload can be pushed with rejected credentials")
		return nil
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if f.authPOST < 2 || f.authPOST > 4 {
		t.Fatalf("auth attempts = %d, want 2-4: retried after the backoff, not every cycle", f.authPOST)
	}
	// One ALERT per attempt, not one per unit.
	if got := strings.Count(logs.String(), "ALERT: keenetic credentials rejected by the controller"); got != f.authPOST {
		t.Fatalf("ALERT lines = %d, want %d\n%s", got, f.authPOST, logs.String())
	}
}

func TestFleetRunRecoversAfterControllerRejection(t *testing.T) {
	controller, _ := fleetFixture(t)
	controller.rejectFirstAuth = true
	fleet, err := NewFleet(Config{Host: controller.server.URL, User: "viewer", Password: "x"}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const pause = 50 * time.Millisecond
	fleet.TerminalBackoff = backoff.Terminal{Initial: pause}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	pushed := map[string]bool{}
	err = fleet.Run(ctx, time.Second, func(_ context.Context, u Unit, data *probe.PayloadData) error {
		if data == nil || time.Since(start) < pause {
			t.Errorf("unexpected payload or premature recovery for %s", u.Slug)
		}
		pushed[u.Slug] = true
		if len(pushed) == 2 {
			cancel()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !pushed["keenetic-main"] || !pushed["keenetic-ap1"] || controller.authPOST != 2 {
		t.Fatalf("pushed = %v, auth attempts = %d, want both units after two attempts", pushed, controller.authPOST)
	}
}

// TestFleetMemberAuthRejectionIsUnitScoped pins the round-3 rule: one member
// with its own stale user list fails alone, the rest of the fleet keeps
// reporting, and the rejected member's POST /auth is not retried before the
// cooldown runs out. Once the member accepts the credentials again, the unit
// resumes without a restart.
func TestFleetMemberAuthRejectionIsUnitScoped(t *testing.T) {
	controller, member := fleetFixture(t)
	member.rejectAuth = true
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	clock := &fakeClock{now: time.Unix(0, 0)}
	fleet.poller.now = clock.Now

	// Cycle 1: the member unit fails with the member-scoped error, the
	// controller unit is fine.
	results := fleet.PollAll(context.Background())
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if results[0].Err != nil || results[0].Data == nil {
		t.Fatalf("controller unit failed with a member rejection: %v", results[0].Err)
	}
	var memberAuth *MemberAuthError
	if !errors.As(results[1].Err, &memberAuth) {
		t.Fatalf("member unit err = %v, want MemberAuthError", results[1].Err)
	}
	var auth *keeneticapi.AuthError
	if !errors.As(results[1].Err, &auth) {
		t.Fatalf("MemberAuthError must unwrap to the underlying AuthError, got %v", results[1].Err)
	}
	if terminal, ok := any(results[1].Err).(interface{ Terminal() bool }); !ok || !terminal.Terminal() {
		t.Fatalf("err = %v, want a Terminal() marker the shared loops can see", results[1].Err)
	}
	if got := member.authPOST; got != 1 {
		t.Fatalf("member POST /auth = %d, want 1", got)
	}

	// Cycles inside the cooldown: the member is skipped without a single new
	// POST /auth; the controller keeps reporting.
	for cycle := 2; cycle <= 3; cycle++ {
		results = fleet.PollAll(context.Background())
		if results[0].Err != nil {
			t.Fatalf("cycle %d controller unit: %v", cycle, results[0].Err)
		}
		if !errors.As(results[1].Err, &memberAuth) || !memberAuth.Cooldown {
			t.Fatalf("cycle %d member err = %v, want a cooldown MemberAuthError", cycle, results[1].Err)
		}
	}
	if got := member.authPOST; got != 1 {
		t.Fatalf("member POST /auth = %d across the cooldown, want 1 (no hammering)", got)
	}

	// After the cooldown the member is asked again (still rejected).
	clock.Advance(16 * time.Minute)
	results = fleet.PollAll(context.Background())
	if !errors.As(results[1].Err, &memberAuth) || memberAuth.Cooldown {
		t.Fatalf("after the cooldown the member must be asked again, got %v", results[1].Err)
	}
	if got := member.authPOST; got != 2 {
		t.Fatalf("member POST /auth = %d after the cooldown, want 2", got)
	}

	// Recovery: once the member accepts the credentials again, the unit
	// resumes on its own.
	member.rejectAuth = false
	clock.Advance(16 * time.Minute)
	results = fleet.PollAll(context.Background())
	if results[1].Err != nil {
		t.Fatalf("member unit after the account was fixed: %v", results[1].Err)
	}
	if results[1].Data == nil || len(results[1].Data.Wireless.Clients) != 1 {
		t.Fatalf("member payload incomplete after recovery: %+v", results[1].Data)
	}
}

// TestFleetRunKeepsGoingOnMemberAuthRejection pins the Run-loop consequence:
// a rejected member must not stop the fleet, and the log must not claim the
// fleet stopped (the old "correct the password and restart" alert over one
// member drove a restart loop under restart=always).
func TestFleetRunKeepsGoingOnMemberAuthRejection(t *testing.T) {
	controller, member := fleetFixture(t)
	member.rejectAuth = true
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	fleet.poller.now = (&fakeClock{now: time.Unix(0, 0)}).Now

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	pushed := map[string]int{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := fleet.Run(ctx, 5*time.Millisecond, func(_ context.Context, u Unit, _ *probe.PayloadData) error {
		pushed[u.Slug]++
		if pushed["keenetic-main"] >= 3 {
			cancel()
		}
		return nil
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if pushed["keenetic-main"] < 3 {
		t.Fatalf("the fleet stopped over one rejected member: pushed = %v", pushed)
	}
	if pushed["keenetic-ap1"] != 0 {
		t.Fatalf("a rejected member must not push: %v", pushed)
	}
	log := buf.String()
	if strings.Contains(log, "fleet stopped") {
		t.Fatalf("a member rejection must not log the fleet-stopped alert:\n%s", log)
	}
	if !strings.Contains(log, "only this unit fails") {
		t.Fatalf("missing the unit-scoped alert:\n%s", log)
	}
}

func TestFleetSessionReusedAcrossCycles(t *testing.T) {
	controller, member := fleetFixture(t)
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	ctx := context.Background()
	for cycle := 0; cycle < 2; cycle++ {
		for _, res := range fleet.PollAll(ctx) {
			if res.Err != nil {
				t.Fatalf("cycle %d unit %s: %v", cycle, res.Unit.Slug, res.Err)
			}
		}
	}
	// Session reuse: the sliding window keeps the first-cycle session alive,
	// so each router sees exactly ONE POST /auth across both cycles no
	// matter how many requests the cycle makes.
	if got := controller.authPOST; got != 1 {
		t.Fatalf("controller POST /auth = %d across 2 cycles, want 1 (session must be reused)", got)
	}
	if got := member.authPOST; got != 1 {
		t.Fatalf("member POST /auth = %d across 2 cycles, want 1 (session must be reused)", got)
	}
}

func TestFleetReauthAfterSessionInvalidated(t *testing.T) {
	controller, member := fleetFixture(t)
	fleet, err := NewFleet(Config{
		Host:     controller.server.URL,
		User:     "viewer",
		Password: "x",
		Timeout:  300 * time.Millisecond,
	}, []Unit{
		{Slug: "keenetic-main", Token: "tok-main"},
		{Slug: "keenetic-ap1", Token: "tok-ap1", MAC: "02:AD:EF:C1:80:8A"},
	})
	if err != nil {
		t.Fatalf("NewFleet: %v", err)
	}
	ctx := context.Background()
	for _, res := range fleet.PollAll(ctx) {
		if res.Err != nil {
			t.Fatalf("cycle 1 unit %s: %v", res.Unit.Slug, res.Err)
		}
	}
	// The router closed the session between cycles (idle window closed,
	// reboot): the next cycle must re-authenticate ONCE, transparently, and
	// still deliver complete payloads.
	controller.valid = ""
	results := fleet.PollAll(ctx)
	for _, res := range results {
		if res.Err != nil {
			t.Fatalf("cycle 2 unit %s: %v", res.Unit.Slug, res.Err)
		}
	}
	if got := controller.authPOST; got != 2 {
		t.Fatalf("controller POST /auth = %d after invalidation, want 2 (one re-auth)", got)
	}
	if got := member.authPOST; got != 1 {
		t.Fatalf("member POST /auth = %d, want 1 (its session was not invalidated)", got)
	}
	if got := len(results[0].Data.Wireless.Clients); got != 4 {
		t.Fatalf("controller clients after re-auth = %d, want 4", got)
	}
}

func TestLoadFleetConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	valid := `{
	  "server": "http://192.168.1.2:3000",
	  "interval": "60s",
	  "host": "192.168.1.1",
	  "user": "viewer",
	  "password": "pw",
	  "units": [
	    {"slug": "keenetic-main", "token": "t1"},
	    {"slug": "keenetic-ap1", "token": "t2", "mac": "02:ad:ef:c1:80:8a"}
	  ]
	}`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFleetConfig(path)
	if err != nil {
		t.Fatalf("LoadFleetConfig: %v", err)
	}
	if cfg.Interval != 60*time.Second || len(cfg.Units) != 2 {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.Units[1].MAC != "02:AD:EF:C1:80:8A" {
		t.Fatalf("unit MAC normalized = %q", cfg.Units[1].MAC)
	}

	bad := []string{
		`{"server":"","host":"h","user":"u","password":"p","units":[{"slug":"a","token":"t"}]}`,
		`{"server":"http://x","host":"","user":"u","password":"p","units":[{"slug":"a","token":"t"}]}`,
		`{"server":"http://x","host":"h","user":"","password":"p","units":[{"slug":"a","token":"t"}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","units":[]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","units":[{"slug":"","token":"t"}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","units":[{"slug":"a","token":""}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","units":[{"slug":"a","token":"t","mac":"zz"}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","units":[{"slug":"a","token":"t"},{"slug":"a","token":"t2"}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","interval":"nope","units":[{"slug":"a","token":"t"}]}`,
		`{"server":"http://x","host":"h","user":"u","password":"p","cert_fp":"` + strings.Repeat("ab", 32) + `","insecure_tls":true,"units":[{"slug":"a","token":"t"}]}`,
	}
	for i, body := range bad {
		p := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFleetConfig(p); err == nil {
			t.Errorf("case %d: expected validation error, got nil", i)
		}
	}
}

func TestFleetValidation(t *testing.T) {
	if _, err := NewFleet(Config{Host: "h", User: "u", Password: "p"}, nil); !errors.Is(err, errNoUnits) {
		t.Fatalf("empty units err = %v", err)
	}
	if _, err := NewFleet(Config{Host: "h", User: "u", Password: "p"}, []Unit{{Slug: "a", Token: "t"}, {Slug: "a", Token: "t2"}}); err == nil {
		t.Fatal("duplicate slug must be rejected")
	}
}
