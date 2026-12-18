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
	c := newCensusClient("https://192.168.1.1", "", nil)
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
	if w.IPv4 == "" {
		t.Errorf("wan truth incomplete: %+v", w)
	}
	// The heuristic Jack is computed for EVERY model here: the board model
	// gate lives at emit time (review round 2026-12-13). On the Wi-Fi 7
	// gateway applyWan ignores Jack and labels the row the LAN bridge, so
	// a non-nil Jack from the live box is the expected heuristic result,
	// not a regression; nil means ambiguous or no up interface.
	t.Logf("heuristic jack: %+v", w.Jack)
	t.Logf("mesh units: %d", len(w.Mesh))
	for mac, u := range w.Mesh {
		t.Logf("  %s ip=%s ipv6=%v jacks=%d bssids=%d iface_macs=%d", mac, u.IP, u.IPv6, len(u.Jacks), len(u.Bssids), len(u.IfaceMACs))
	}
	if bs.wifiErr != nil {
		t.Fatalf("wifi: %v", bs.wifiErr)
	}
	for _, r := range bs.wifi {
		t.Logf("radio band=%s ssid=%s network=%s enabled=%v up=%v", r.Band, r.SSID, r.Network, r.Enabled, r.Up)
	}
	if len(bs.wifi) == 0 {
		t.Errorf("radios missing")
	}
	var v6, types, phy int
	for _, r := range bs.rows {
		if r.IPv6 != "" {
			v6++
		}
		if r.Type != "" {
			types++
		}
		if r.PhyUpMbps > 0 || r.PhyDownMbps > 0 {
			phy++
		}
	}
	t.Logf("free decodes: v6=%d type=%d phyrate=%d of %d rows", v6, types, phy, len(bs.rows))
}
