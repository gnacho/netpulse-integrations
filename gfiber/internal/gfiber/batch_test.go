package gfiber

import (
	"context"
	"testing"

	"github.com/gnacho/netpulse/agent/probe"
)

// TestGatewayRadiosAndMeshExtras proves the t_690b555c batch on the
// gateway row: webinfo.wireless fills wireless.radios (enabled+up bands
// only, census client counts per band), and the shared network.topology
// decode adds the gateway's own BSSIDs and interface MACs.
func TestGatewayRadiosAndMeshExtras(t *testing.T) {
	bus := fakeBus(t, nil)
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL, RouterMAC: "00:bc:2f:a3:a0:a0"})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.Wireless == nil || len(data.Wireless.Radios) != 2 {
		t.Fatalf("radios: %+v", data.Wireless)
	}
	want := map[string]int{"2.4 GHz": 1, "5 GHz": 0} // 6 GHz down => omitted; the 5 GHz station rides the kitchen
	for _, r := range data.Wireless.Radios {
		c, ok := want[r.Name]
		if !ok {
			t.Errorf("unexpected radio %q", r.Name)
			continue
		}
		if r.Clients != c {
			t.Errorf("radio %q clients = %d want %d", r.Name, r.Clients, c)
		}
	}
	// OwnBssids: the gateway's three BSS from the mesh row.
	if len(data.Wireless.OwnBssids) != 3 {
		t.Errorf("ownBssids: %+v", data.Wireless.OwnBssids)
	}
	// IfaceMACs: eth2 + three WLAN MACs, deduped and uppercased.
	if len(data.System.IfaceMACs) != 4 {
		t.Errorf("ifaceMACs: %+v", data.System.IfaceMACs)
	}
	// The WAN jack assertion lives in TestWanFromBoxBus; the mesh decode
	// must not have removed the gateway's port list. Since t_5e0aa78a the
	// row carries the LAN-bridge port plus the cloud-derived fiber-jack
	// panel entry (appended after applyWan).
	if len(data.FDB.Ports) != 2 || data.FDB.Ports[0].ID != "eth2" || data.FDB.Ports[1].ID != "fiber-jack" {
		t.Errorf("ports: %+v", data.FDB.Ports)
	}
}

// TestUnitRowMeshDecoration proves the per-unit half of the batch: the
// kitchen row's own ethernet ports and BSSIDs ride its payload from the
// same network.topology call (no extra RPC), joined by the roster MAC.
func TestUnitRowMeshDecoration(t *testing.T) {
	bus := fakeBus(t, nil)
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL, RouterMAC: "00:bc:2f:a3:a0:a0"})
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	var kitchen *Unit
	for i := range p.Units() {
		if p.Units()[i].Slug == "gfiber-kitchen" {
			kitchen = &p.Units()[i]
		}
	}
	if kitchen == nil {
		t.Fatalf("kitchen row missing: %+v", p.Units())
	}
	pl := kitchen.Payload
	if len(pl.System.IfaceMACs) != 3 {
		t.Errorf("kitchen ifaceMACs: %+v", pl.System.IfaceMACs)
	}
	if len(pl.FDB.Ports) != 2 {
		t.Errorf("kitchen ports: %+v", pl.FDB.Ports)
	}
	var up bool
	for _, pt := range pl.FDB.Ports {
		if pt.ID == "4" {
			up = pt.Up && pt.Speed == "100 Mbps"
		}
	}
	if !up {
		t.Errorf("kitchen port 4 must show 100 Mbps up: %+v", pl.FDB.Ports)
	}
	if len(pl.Wireless.OwnBssids) != 1 || pl.Wireless.OwnBssids[0].BSSID != "00:BC:2F:1D:DB:89" {
		t.Errorf("kitchen ownBssids: %+v", pl.Wireless.OwnBssids)
	}
}

// TestCensusV6HeldOutOfArp: the bus census carries an IPv6 for a client
// the cloud ARP map does not know (fixture AA:00:00:00:00:02), but the v6
// stays OUT of the gateway ARP: the server copies that map straight into
// Device.IP (no To4 guard) and IPv6 has no contract slot yet (review
// #98). censusV6Only journals the population instead of writing it.
func TestCensusV6HeldOutOfArp(t *testing.T) {
	bus := fakeBus(t, nil)
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL, RouterMAC: "00:bc:2f:a3:a0:a0"})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if got := data.Arp["AA:00:00:00:00:02"]; got != "" {
		t.Errorf("v6 must stay out of the ARP map, got %q (arp=%v)", got, data.Arp)
	}
}

// TestCensusV6OnlyCountsGaps pins the gap semantics: only a client with a
// v6 and no ARP entry at all counts; v4-known clients, v6-less clients and
// the units themselves do not; the ARP map is never mutated.
func TestCensusV6OnlyCountsGaps(t *testing.T) {
	data := &probe.PayloadData{Arp: map[string]string{"AA:00:00:00:00:01": "192.168.1.10"}}
	rows := []CensusRow{
		{MAC: "AA:00:00:00:00:01", IPv6: "2605:a601::1"},                   // v4 known: not a gap
		{MAC: "AA:00:00:00:00:02", IPv6: "2605:a601::2"},                   // the gap
		{MAC: "AA:00:00:00:00:03"},                                         // no v6: not a gap
		{MAC: "AA:00:00:00:00:09", IPv6: "2605:a601::9", IsUnitSelf: true}, // unit itself
	}
	if got := censusV6Only(data, rows); got != 1 {
		t.Errorf("v6-only count = %d, want 1", got)
	}
	if len(data.Arp) != 1 {
		t.Errorf("censusV6Only must not mutate Arp: %v", data.Arp)
	}
}

// TestWirelessFailureOmitsRadios: a denied webinfo.wireless read leaves
// the radios absent (nil = probe failed), without hurting the rest.
func TestWirelessFailureOmitsRadios(t *testing.T) {
	bus := fakeBus(t, map[string]bool{"data_repo.webinfo.wireless": true})
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL, RouterMAC: "00:bc:2f:a3:a0:a0"})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.Wireless != nil && len(data.Wireless.Radios) != 0 {
		t.Errorf("radios must stay absent on a failed probe: %+v", data.Wireless)
	}
	if data.Wan == nil {
		t.Errorf("WAN must survive a wireless-only failure")
	}
	if len(data.FDB.Ports) == 0 {
		t.Errorf("ports must survive a wireless-only failure")
	}
}

func TestCensusProtocolMap(t *testing.T) {
	for _, tc := range []struct {
		mbps int
		want string
	}{
		{0, ""}, {54, "802.11a/g"}, {72, "802.11a/g"}, {73, "Wi-Fi 4"},
		{300, "Wi-Fi 4"}, {399, "Wi-Fi 4"}, {400, "Wi-Fi 5"}, {866, "Wi-Fi 5"},
		{1201, "Wi-Fi 6"}, {1733, "Wi-Fi 6"}, {2402, "Wi-Fi 7"}, {5764, "Wi-Fi 7"},
	} {
		if got := censusProtocol(tc.mbps); got != tc.want {
			t.Errorf("censusProtocol(%d) = %q want %q", tc.mbps, got, tc.want)
		}
	}
}
