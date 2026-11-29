package gfiber

// Smoke test against the real router bus: CENSUS_SMOKE=1 go test -run TestCensusSmoke -v
// (not CI-relevant; run by hand from a LAN box to isolate pusher-vs-environment).

import (
	"context"
	"os"
	"testing"
)

func TestCensusSmoke(t *testing.T) {
	if os.Getenv("CENSUS_SMOKE") == "" {
		t.Skip("set CENSUS_SMOKE=1")
	}
	c := newCensusClient("https://192.168.1.1", nil)
	bs := c.status(context.Background())
	if bs.err != nil {
		t.Fatalf("census: %v", bs.err)
	}
	t.Logf("census rows: %d", len(bs.rows))
	counts := map[string]int{}
	for _, r := range bs.rows {
		counts[r.Upstream]++
	}
	for k, v := range counts {
		t.Logf("upstream %q: %d", k, v)
	}
	if bs.wanErr != nil {
		t.Fatalf("wan: %v", bs.wanErr)
	}
	w := bs.wan
	t.Logf("wan up=%v ipv4=%s/%d ipv6=%s jacks=%+v", w.Up, w.IPv4, w.IPv4Net, w.IPv6, w.Jacks)
	if w.IPv4 == "" || w.Jack == nil {
		t.Errorf("wan truth incomplete: %+v", w)
	}
}
