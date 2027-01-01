package routeros

import (
	"context"
	"testing"
	"time"
)

func TestRouterOSWANRouteCompatibilityMenu(t *testing.T) {
	got := routerOSWANRoute([]map[string]string{
		{"dst-address": "0.0.0.0/0", "interface": "ether1", "gateway": "192.0.2.1"},
	})
	if got.iface != "ether1" || got.gateway != "192.0.2.1" {
		t.Fatalf("route = %+v, want ether1 via 192.0.2.1", got)
	}
}

func TestRouterOSWANRouteNativeMenuImmediateGW(t *testing.T) {
	got := routerOSWANRoute([]map[string]string{
		{"dst-address": "0.0.0.0/0", "gateway": "192.0.2.1", "immediate-gw": "192.0.2.1%sfp1-wan"},
	})
	if got.iface != "sfp1-wan" || got.gateway != "192.0.2.1" {
		t.Fatalf("route = %+v, want sfp1-wan via 192.0.2.1", got)
	}
}

func TestRouterOSWANRouteBareGatewayIsInterface(t *testing.T) {
	got := routerOSWANRoute([]map[string]string{
		{"dst-address": "0.0.0.0/0", "gateway": "pppoe-out1"},
	})
	if got.iface != "pppoe-out1" || got.gateway != "" {
		t.Fatalf("route = %+v, want pppoe-out1 with no gateway address", got)
	}
}

func TestRouterOSWANRouteNoDefaultRoute(t *testing.T) {
	got := routerOSWANRoute([]map[string]string{
		{"dst-address": "192.168.1.0/24", "interface": "bridge"},
	})
	if got.iface != "" || got.gateway != "" {
		t.Fatalf("route = %+v, want empty without a default route", got)
	}
}

func TestRouterOSWanAddressPrefersDynamic(t *testing.T) {
	rows := []map[string]string{
		{"address": "192.168.1.1/24", "interface": "bridge", "dynamic": "false"},
		{"address": "203.0.113.5/24", "interface": "ether1", "dynamic": "true"},
	}
	if got := routerOSWanAddress(rows, "ether1"); got != "203.0.113.5" {
		t.Fatalf("address = %q, want the dynamic uplink address", got)
	}
	// Without a dynamic row the declared address is the answer (static WAN).
	if got := routerOSWanAddress([]map[string]string{{"address": "198.51.100.7/24", "interface": "ether1", "dynamic": "false"}}, "ether1"); got != "198.51.100.7" {
		t.Fatalf("address = %q, want the static address", got)
	}
	// Disabled and invalid rows are not the live address.
	rows = []map[string]string{
		{"address": "203.0.113.9/24", "interface": "ether1", "disabled": "true"},
		{"address": "203.0.113.10/24", "interface": "ether1", "invalid": "true"},
		{"address": "203.0.113.11/24", "interface": "ether1"},
	}
	if got := routerOSWanAddress(rows, "ether1"); got != "203.0.113.11" {
		t.Fatalf("address = %q, want the enabled valid address", got)
	}
	// No address on that interface at all.
	if got := routerOSWanAddress(rows, "ether9"); got != "" {
		t.Fatalf("address = %q, want empty for an interface without one", got)
	}
}

func TestRouterOSWanProto(t *testing.T) {
	if got := routerOSWanProto([]map[string]string{{"name": "pppoe-out1", "type": "pppoe-out"}}, nil, "pppoe-out1"); got != "pppoe" {
		t.Fatalf("proto = %q, want pppoe from the interface type", got)
	}
	if got := routerOSWanProto([]map[string]string{{"name": "ether1", "type": "ether"}}, []map[string]string{{"interface": "ether1", "dynamic": "true"}}, "ether1"); got != "dhcp" {
		t.Fatalf("proto = %q, want dhcp from a dynamic address", got)
	}
	if got := routerOSWanProto([]map[string]string{{"name": "ether1", "type": "ether"}}, []map[string]string{{"interface": "ether1", "dynamic": "false"}}, "ether1"); got != "static" {
		t.Fatalf("proto = %q, want static from a declared address", got)
	}
	// The address menu refused: nothing to base a protocol on.
	if got := routerOSWanProto([]map[string]string{{"name": "ether1", "type": "ether"}}, nil, "ether1"); got != "" {
		t.Fatalf("proto = %q, want empty without the address menu", got)
	}
}

func TestRouterOSWanPort(t *testing.T) {
	if got := routerOSWanPort([]map[string]string{{"name": "ether1", "type": "ether"}}, "ether1"); got != "ether1" {
		t.Fatalf("port = %q, want the physical socket itself", got)
	}
	if got := routerOSWanPort([]map[string]string{{"name": "pppoe-out1", "type": "pppoe-out"}}, "pppoe-out1"); got != "" {
		t.Fatalf("port = %q, want empty for a non-physical egress", got)
	}
	if got := routerOSWanPort([]map[string]string{{"name": "ether1", "type": "ether"}}, "ether9"); got != "" {
		t.Fatalf("port = %q, want empty for an unknown interface", got)
	}
}

func TestRouterOSWanDNS(t *testing.T) {
	got := routerOSWanDNS([]map[string]string{{"servers": "192.168.1.1", "dynamic-servers": "203.0.113.1,203.0.113.2"}})
	if len(got) != 2 || got[0] != "203.0.113.1" || got[1] != "203.0.113.2" {
		t.Fatalf("dns = %v, want the ISP dynamic servers", got)
	}
	got = routerOSWanDNS([]map[string]string{{"servers": "1.1.1.1,8.8.8.8"}})
	if len(got) != 2 || got[0] != "1.1.1.1" {
		t.Fatalf("dns = %v, want the manual servers as fallback", got)
	}
	if got := routerOSWanDNS([]map[string]string{{"servers": ""}}); got != nil {
		t.Fatalf("dns = %v, want nil with no resolver", got)
	}
	if got := routerOSWanDNS(nil); got != nil {
		t.Fatalf("dns = %v, want nil with no row", got)
	}
}

func TestRouterOSPing(t *testing.T) {
	rows := []map[string]string{
		{"time": "8ms"},
		{"time": "12ms"},
		{"time": "10ms"},
		{"sent": "3", "received": "3", "packet-loss": "0", "avg-rtt": "10ms"},
	}
	latency, loss := routerOSPing(rows)
	if latency == nil || *latency != 10 {
		t.Fatalf("latency = %v, want 10 from avg-rtt", latency)
	}
	if loss == nil || *loss != 0 {
		t.Fatalf("loss = %v, want 0", loss)
	}

	// No avg-rtt: the per-reply times are averaged and timeouts are skipped.
	rows = []map[string]string{
		{"time": "8ms"},
		{"time": "12ms"},
		{"time": "timeout"},
		{"sent": "3", "received": "2", "packet-loss": "33"},
	}
	latency, loss = routerOSPing(rows)
	if latency == nil || *latency != 10 {
		t.Fatalf("latency = %v, want 10 as the mean of 8 and 12", latency)
	}
	if loss == nil || *loss != 33 {
		t.Fatalf("loss = %v, want 33", loss)
	}

	// A percentage suffix is tolerated.
	if _, loss = routerOSPing([]map[string]string{{"packet-loss": "100%"}}); loss == nil || *loss != 100 {
		t.Fatalf("loss = %v, want 100 from \"100%%\"", loss)
	}

	// A duration spelling is not a latency and there is no summary: nothing.
	latency, loss = routerOSPing([]map[string]string{{"time": "00:00:00"}})
	if latency != nil || loss != nil {
		t.Fatalf("latency/loss = %v/%v, want both nil for unreadable rows", latency, loss)
	}
}

func TestParseRouterOSPercent(t *testing.T) {
	cases := map[string]float64{"0": 0, "0%": 0, "100": 100, "33": 33, "": -1, "abc": -1, "101": -1, "-1": -1}
	for in, want := range cases {
		if got := parseRouterOSPercent(in); got != want {
			t.Errorf("parseRouterOSPercent(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseRouterOSMs(t *testing.T) {
	cases := []struct {
		in   string
		want float64
		ok   bool
	}{
		{"8", 8, true},
		{"8ms", 8, true},
		{"8.5ms", 8.5, true},
		{"9ms228us", 9.228, true},
		{"363us", 0.363, true},
		{"1s20ms", 1020, true},
		{"", 0, false},
		{"timeout", 0, false},
		{"00:00:00", 0, false},
		{"-1", 0, false},
	}
	for _, c := range cases {
		got, ok := parseRouterOSMs(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseRouterOSMs(%q) = %v,%v, want %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// The WAN section and the default-route owner reach the payload, matching
// what the native agent sends from ubus so the connection panel fills in.
func TestPollAPICarriesWANTelemetry(t *testing.T) {
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte { return fixtureAPIReplies()[cmd] }, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wan == nil {
		t.Fatal("wan section missing for a box with a default route")
	}
	wan := data.Wan
	if wan.Proto != "dhcp" || wan.Device != "ether1" || wan.IP != "203.0.113.5" ||
		wan.Gateway != "192.168.1.1" || wan.Port != "ether1" {
		t.Fatalf("wan = %+v", wan)
	}
	if len(wan.DNS) != 2 || wan.DNS[0] != "203.0.113.1" || wan.DNS[1] != "203.0.113.2" {
		t.Fatalf("dns = %v", wan.DNS)
	}
}

// A box with no default route (an AP, a switch) never builds a WAN section
// and leaves the default route empty, so the server keeps whatever it had.
func TestPollAPIWithoutDefaultRouteSkipsWAN(t *testing.T) {
	replies := fixtureAPIReplies()
	replies["/ip/route/print"] = [][]byte{testSentence("!empty"), testSentence("!done")}
	replies["/routing/route/print"] = [][]byte{testSentence("!empty"), testSentence("!done")}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte { return replies[cmd] }, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wan != nil {
		t.Fatalf("wan = %+v, want none without a default route", data.Wan)
	}
}

// A read-only user can be refused the address and dns menus. The gateway and
// device (from the route the user can read) survive, and the refused fields
// stay empty instead of failing the poll.
func TestPollAPISurvivesRefusedWANMenus(t *testing.T) {
	replies := fixtureAPIReplies()
	replies["/ip/address/print"] = [][]byte{testSentence("!trap", "=category=9", "=message=not enough permissions (9)")}
	replies["/ip/dns/print"] = [][]byte{testSentence("!trap", "=category=0", "=message=no such command or directory (dns)")}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte { return replies[cmd] }, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("a refused WAN menu must not fail the poll: %v", err)
	}
	if data.Wan == nil {
		t.Fatal("wan section missing")
	}
	if data.Wan.Gateway != "192.168.1.1" || data.Wan.Device != "ether1" || data.Wan.Port != "ether1" {
		t.Fatalf("wan = %+v, want the route-derived fields to survive", data.Wan)
	}
	if data.Wan.IP != "" || data.Wan.Proto != "" || len(data.Wan.DNS) != 0 {
		t.Fatalf("wan = %+v, want the refused fields empty", data.Wan)
	}
}

// With a ping target configured, the poller measures latency and loss from
// the router and reports them on the system section, exactly where the
// native agent puts its own ping.
func TestPollAPIMeasuresLatencyAndLoss(t *testing.T) {
	f := newFakeRouterOSAPI(t, func(cmd string) [][]byte { return fixtureAPIReplies()[cmd] })
	port := fakePort(t, f.listener)
	poller := New(Config{
		Host:       f.addr(),
		User:       "netpulse",
		Password:   "secret",
		APIPort:    port,
		Timeout:    2 * time.Second,
		PingTarget: "1.1.1.1",
	})

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.System.LatencyMs == nil || *data.System.LatencyMs != 10 {
		t.Fatalf("latency = %v, want 10 from avg-rtt", data.System.LatencyMs)
	}
	if data.System.LossPct == nil || *data.System.LossPct != 0 {
		t.Fatalf("loss = %v, want 0", data.System.LossPct)
	}

	var sawPing bool
	for _, s := range f.recorded() {
		if len(s) > 0 && s[0] == "/ping" {
			sawPing = true
			if !containsAll(s, "=address=1.1.1.1", "=count=3") {
				t.Fatalf("ping sentence = %v, want the address and count as parameters", s)
			}
		}
	}
	if !sawPing {
		t.Fatal("no /ping query was sent")
	}
}

// Without a ping target the poller sends no ping and reports no latency or
// loss, matching the native agent without WanPingTarget.
func TestPollAPIWithoutPingTargetDoesNotMeasure(t *testing.T) {
	poller, f := fakeAPIPoller(t, func(cmd string) [][]byte { return fixtureAPIReplies()[cmd] }, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.System.LatencyMs != nil || data.System.LossPct != nil {
		t.Fatalf("latency/loss = %v/%v, want none without a ping target", data.System.LatencyMs, data.System.LossPct)
	}
	if sawCommand(f.recorded(), "/ping") {
		t.Fatal("a /ping was sent without a configured target")
	}
}
