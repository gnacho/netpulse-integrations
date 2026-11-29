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
	rows, err := c.topology(context.Background())
	if err != nil {
		t.Fatalf("topology: %v", err)
	}
	t.Logf("census rows: %d", len(rows))
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Upstream]++
	}
	for k, v := range counts {
		t.Logf("upstream %q: %d", k, v)
	}
}
