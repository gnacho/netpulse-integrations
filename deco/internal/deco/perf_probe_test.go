package deco

import (
	"context"
	"fmt"
	"os"
	"testing"
)

// TestLivePerfProbe is a live probe (skipped unless DECO_HOST/DECO_PASSWORD
// are set, so it never runs in CI): it logs into the mesh and dumps the raw
// JSON of every candidate system-metrics endpoint so we can see every field
// the firmware actually returns, not just the two the web UI maps.
func TestLivePerfProbe(t *testing.T) {
	host := os.Getenv("DECO_HOST")
	pass := os.Getenv("DECO_PASSWORD")
	if host == "" || pass == "" {
		t.Skip("DECO_HOST/DECO_PASSWORD not set")
	}
	p := New(Config{Host: host, Password: pass, Insecure: true})
	base, err := p.baseURL()
	if err != nil {
		t.Fatal(err)
	}
	c, err := login(context.Background(), newHTTPClient(p.cfg.Timeout, true), base, pass)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	ctx := context.Background()

	// Try the performance endpoint with the request bodies the firmware might
	// expect (the UI's model sends none; other endpoints use operation/device_mac).
	bodies := []string{
		"{}",
		`{"operation":"read"}`,
		`{"device_mac":"default"}`,
		`{"operation":"read","device_mac":"default"}`,
	}
	for _, b := range bodies {
		plain, err := c.apiRaw(ctx, "network", "performance", b)
		if err != nil {
			t.Logf("network.performance body=%s: ERROR: %v", b, err)
			continue
		}
		fmt.Printf("=== network.performance body=%s ===\n%s\n", b, plain)
	}

	// Per-unit performance? The Deco app shows per-node CPU/memory; test
	// whether the web API accepts a specific unit MAC.
	units := []struct{ name, mac string }{
		{"Dans(master)", "B0-19-21-88-4E-D4"},
		{"dads", "B0-19-21-88-4E-78"},
		{"Shauns", "B0-19-21-88-8E-74"},
		{"dads-nodash", "B01921884E78"},
	}
	for _, u := range units {
		body := `{"operation":"read","device_mac":"` + u.mac + `"}`
		plain, err := c.apiRaw(ctx, "network", "performance", body)
		if err != nil {
			t.Logf("performance %s (%s): ERROR: %v", u.name, u.mac, err)
			continue
		}
		fmt.Printf("=== performance %s (%s) ===\n%s\n", u.name, u.mac, plain)
	}
}

// TestLivePollVitals runs the full Poll() against the real mesh and checks
// the vitals survive into the neutral payload (live only; skipped in CI).
func TestLivePollVitals(t *testing.T) {
	host := os.Getenv("DECO_HOST")
	pass := os.Getenv("DECO_PASSWORD")
	if host == "" || pass == "" {
		t.Skip("DECO_HOST/DECO_PASSWORD not set")
	}
	p := New(Config{Host: host, Password: pass, Insecure: true})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.System == nil {
		t.Fatal("no system section")
	}
	t.Logf("CPU = %v", data.System.CPU)
	if data.System.SysInfo == nil {
		t.Error("missing SysInfo: memory unavailable")
		return
	}
	t.Logf("Memory = %+v", data.System.SysInfo.Memory)
	if data.System.CPU == nil {
		t.Error("CPU missing from live payload")
	}
	if data.System.SysInfo.Memory.Total == 0 {
		t.Error("memory total missing from live payload")
	}
}
