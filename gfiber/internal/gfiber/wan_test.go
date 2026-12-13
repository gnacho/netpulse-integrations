package gfiber

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gnacho/netpulse/agent/probe"
)

// Live-shaped box-bus fixtures (measured 2026-11-29 against 192.168.1.1):
// data_repo.webinfo.devices carries the public addresses on the wan object,
// and network.topology - keyed by UNIT MAC since firmware 1.1.6 - names the
// jack, every BSSID and per-unit addresses on each mesh row. The wan
// ipv6-address array is hardened per the 2026-12-13 review round: ULA,
// link-local and a deprecated global ride AHEAD of the real global (which
// carries a /64 suffix), so the fixtures pin that selection never trusts
// array order or the first entry blindly.
const wanDevicesJSON = `{"lan":{"up":true,"ipv4-address":[{"address":"192.168.1.1","mask":24}],
	"ipv6-address":[{"address":"fd00::1","mask":60}]},"wan":{"up":true,
	"ipv4-address":[{"address":"136.56.189.228","mask":20}],
	"ipv6-address":[{"address":"fd00:abcd:1::10/60","mask":60},
	  {"address":"fe80::1","mask":64},
	  {"address":"2605:a600:b533::99","mask":64,"preferred":0,"valid":86356},
	  {"address":"2605:a600:1d00:b533::1/64","mask":64,"preferred":64756,"valid":86356}]}}`

const wanTopologyJSON = `{"00:BC:2F:A3:A0:A0":{"mapdevice":"true","ip":"192.168.1.1","hostname":"GRBE331C-A0A0",
	"ipv6":["2605:a601:a6eb:2000::1"],"info":{
	"eth2":{"mac":"00:BC:2F:A3:A0:A0","medium_type":"ETHER","speed":"2500"},
	"ath0":{"mac":"00:BC:2F:A3:A0:A9","medium_type":"WLAN2G"},
	"ath01":{"mac":"00:BC:2F:A3:A0:AA","medium_type":"WLAN2G"},
	"ath1":{"mac":"00:BC:2F:A3:A0:B1","medium_type":"WLAN5G"}}},
	"00:BC:2F:1D:DB:80":{"ip":"192.168.1.128","ipv6":["2605:a601:a6eb:2000:2bc:2fff:fe1d:db80"],
	"info":{
	"3":{"mac":"00:BC:2F:1D:DB:80","medium_type":"ETHER","speed":"0"},
	"4":{"mac":"00:BC:2F:1D:DB:81","medium_type":"ETHER","speed":"100"},
	"5":{"mac":"00:BC:2F:1D:DB:89","medium_type":"WLAN2G"}}}}`

const wifiJSON = `{"wireless":[
	{"enable":1,"up":1,"ssid":"Primary-2","network":"Primary","band":"2.4GHz"},
	{"enable":1,"up":1,"ssid":"Primary-5","network":"Primary","band":"5GHz"},
	{"enable":1,"up":0,"ssid":"Primary-6","network":"Primary","band":"6GHz"},
	{"enable":1,"up":1,"ssid":"Guest","network":"Guest","band":"2.4GHz"}]}`

// fakeBus answers the box-bus methods with the fixtures above; the map of
// denied methods simulates the ACL (or a firmware change) selectively.
func fakeBus(t *testing.T, denied map[string]bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ubus" {
			w.WriteHeader(404)
			return
		}
		var req struct {
			Params []any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		object, _ := req.Params[1].(string)
		method, _ := req.Params[2].(string)
		w.Header().Set("Content-Type", "application/json")
		key := object + "." + method
		switch {
		case key == "session.login":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"abbe0000abbe0000abbe0000abbe0000","timeout":300}]}`))
		case denied[key]:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Access denied"}}`))
		case key == "data_repo.webinfo.get_topology":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,{"results":[
				{"macAddress":"aa:00:00:00:00:01","type":"Device","upstreamId":"00:bc:2f:a3:a0:a0","connections":[{"type":"Ethernet","uptime":1325586}]},
				{"macAddress":"aa:00:00:00:00:02","type":"phone","upstreamId":"00:bc:2f:1d:db:80",
				 "ipAddresses":[{"version":4,"address":"192.168.1.50"},{"version":6,"address":"2605:a601:a6eb:2000::50"}],
				 "connections":[{"type":"Wireless","uptime":100,"wireless":{"radio":"5GHz","ssid":"Primary-5","rssi":-40,"uplinkPhyRate":1201,"downlinkPhyRate":2402}}]},
				{"macAddress":"aa:00:00:00:00:03","type":"tv","upstreamId":"00:bc:2f:a3:a0:a0",
				 "connections":[{"type":"Wireless","uptime":900,"wireless":{"radio":"2.4GHz","ssid":"Xavier2","rssi":-67,"uplinkPhyRate":287,"downlinkPhyRate":287}}]}]}]}`))
		case key == "data_repo.webinfo.devices":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,` + wanDevicesJSON + `]}`))
		case key == "network.topology":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,` + wanTopologyJSON + `]}`))
		case key == "data_repo.webinfo.wireless":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,` + wifiJSON + `]}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Access denied"}}`))
		}
	}))
}

// TestWanFromBoxBus proves the gateway row gains the public addresses from
// the anonymous bus session (wan.ip from data_repo.webinfo.devices), that
// the bus's ETHER row is labelled honestly as the LAN bridge - NOT the WAN
// jack (t_5e0aa78a: the Wi-Fi 7 box hides the WAN interface, wan.Port stays
// empty) - and that the cloud getonttopology fixture adds the fiber-jack
// panel entry with its plan caps.
func TestWanFromBoxBus(t *testing.T) {
	bus := fakeBus(t, nil)
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL, RouterMAC: "00:bc:2f:a3:a0:a0"})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.Wan == nil {
		t.Fatalf("wan section missing")
	}
	if data.Wan.IP != "136.56.189.228" || data.Wan.Device != "wan" || data.Wan.Port != "" {
		t.Errorf("wan section (port must stay an honest unknown): %+v", data.Wan)
	}
	// The #2226 v6 slot: the box's delegated WAN prefix rides data.wan.ipv6.
	// The fixture leads with ULA + link-local + a deprecated global and
	// suffixes the real global with /64, so this assertion pins the
	// selection contract (first global, prefixes stripped), not [0].
	if data.Wan.IPv6 != "2605:a600:1d00:b533::1" {
		t.Errorf("wan IPv6 (the delegated prefix must ride the #2226 slot): %+v", data.Wan)
	}
	var gotBridge, gotJack bool
	for _, pt := range data.FDB.Ports {
		switch pt.ID {
		case "eth2":
			gotBridge = pt.Up && pt.Label == "LAN bridge" && pt.Speed == "2.5 Gbps" && pt.Iface == "eth2"
		case "fiber-jack":
			gotJack = pt.Up && pt.Label == "Fiber Jack · GOXP330C · plan 8 Gbps/8 Gbps · GREEN" && pt.Speed == ""
		}
	}
	if !gotBridge || !gotJack || len(data.FDB.Ports) != 2 {
		t.Errorf("port list (LAN bridge + fiber-jack panel): %+v", data.FDB.Ports)
	}
}

// TestWanFailureOmitsSections: a denied or broken WAN read leaves the wan
// section and the BUS-derived port entries absent (nil = probe failed - the
// server keeps the last good values and never reads it as "down"), and the
// census still rules. The fiber-jack panel entry is cloud-derived
// (getonttopology) and legitimately survives a dead bus (t_5e0aa78a).
func TestWanFailureOmitsSections(t *testing.T) {
	bus := fakeBus(t, map[string]bool{"data_repo.webinfo.devices": true})
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.Wan != nil {
		t.Errorf("wan must stay absent on a failed probe: %+v", data.Wan)
	}
	// Nil-safe on purpose (review round 2026-12-13): the regression this
	// test guards must fail cleanly, not panic, when FDB never builds.
	if data.FDB != nil {
		for _, pt := range data.FDB.Ports {
			if pt.ID != "fiber-jack" {
				t.Errorf("bus-derived port entries must stay absent on a failed probe: %+v", pt)
			}
		}
	}
	if len(p.Units()) == 0 {
		t.Errorf("units must still build while only WAN probing failed")
	}
}

func TestLinkSpeedFormat(t *testing.T) {
	for mbps, want := range map[int]string{
		2500: "2.5 Gbps", 1000: "1 Gbps", 100: "100 Mbps", 0: "0 Mbps",
	} {
		if got := fmtLinkSpeed(mbps); got != want {
			t.Errorf("fmtLinkSpeed(%d) = %q want %q", mbps, got, want)
		}
	}
	if got := netmaskCIDR(20); got != "255.255.240.0" {
		t.Errorf("netmaskCIDR(20) = %q", got)
	}
}

// TestWanIPv6WireFormat pins the #2226 contract slot exactly: the v6
// address marshals as "ipv6" on the wire when the box reports one, and the
// field stays ABSENT when it does not (omitempty - pre-#2226 agents and
// servers remain byte-compatible; an ISP offering no v6 must never emit
// an empty string in its place).
func TestWanIPv6WireFormat(t *testing.T) {
	data := &probe.PayloadData{}
	applyWan(data, &WanStatus{Up: true, IPv4: "136.56.189.228", IPv6: "2605:a600:1d00:b533::1"})
	b, err := json.Marshal(data.Wan)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"ipv6":"2605:a600:1d00:b533::1"`) {
		t.Errorf("wire format must carry the ipv6 slot: %s", b)
	}
	data2 := &probe.PayloadData{}
	applyWan(data2, &WanStatus{Up: true, IPv4: "136.56.189.228"})
	b2, err := json.Marshal(data2.Wan)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b2), "ipv6") {
		t.Errorf("empty v6 must stay absent (omitempty): %s", b2)
	}
}

// TestSelectGlobalIPv6 pins the selection contract from the 2026-12-13
// review round: the published WAN v6 is the first GLOBAL address - ULA
// (fc00::/7), link-local (fe80::/10), loopback and unspecified are
// skipped, any /prefix is stripped, and a deprecated address (preferred
// lifetime 0 or false) is only a fallback, so a box mid prefix-change
// still reports something instead of nothing. Mirrors the native agent's
// globalIPv6() (#2275).
func TestSelectGlobalIPv6(t *testing.T) {
	addr := func(s, preferred string) wanIPv6Addr {
		return wanIPv6Addr{Address: s, Preferred: json.RawMessage(preferred)}
	}
	cases := []struct {
		name string
		in   []wanIPv6Addr
		want string
	}{
		{"ula + link-local + deprecated ahead of the global", []wanIPv6Addr{
			addr("fd00:abcd:1::10/60", ""), addr("fe80::1", ""),
			addr("2605:a600:b533::99", "0"), addr("2605:a600:1d00:b533::1/64", "64756"),
		}, "2605:a600:1d00:b533::1"},
		{"only deprecated global is the fallback", []wanIPv6Addr{
			addr("fd00::1", ""), addr("2605:a600:b533::99", "0"),
		}, "2605:a600:b533::99"},
		{"preferred false is deprecated too", []wanIPv6Addr{
			addr("2605:a600:b533::99", "false"), addr("2605:a600:1d00:b533::1", ""),
		}, "2605:a600:1d00:b533::1"},
		{"no global at all stays empty", []wanIPv6Addr{
			addr("fd00::1", ""), addr("fe80::dead:beef:1", ""), addr("::1", ""), addr("::", ""),
		}, ""},
		{"v4 and garbage are skipped, null preferred is not deprecated", []wanIPv6Addr{
			addr("192.168.1.1", ""), addr("not-an-address", ""), addr("2605:a600:1d00:b533::2/64", "null"),
		}, "2605:a600:1d00:b533::2"},
		{"empty input", nil, ""},
	}
	for _, tc := range cases {
		if got := selectGlobalIPv6(tc.in); got != tc.want {
			t.Errorf("%s: selectGlobalIPv6 = %q want %q", tc.name, got, tc.want)
		}
	}
}

// TestWanJackLabelGatedOnModel pins the review round's first fix: the
// "LAN bridge" relabel and the empty wan.port apply ONLY to the Wi-Fi 7
// gateway (board model GRBE331C from the preload RPC). Every other model
// - including an unknown one, when the preload failed this cycle - keeps
// the pre-0.6.0 heuristic: the single up interface is named WAN and rides
// wan.port, and the down rows keep their ifname labels.
func TestWanJackLabelGatedOnModel(t *testing.T) {
	newData := func(model string) *probe.PayloadData {
		d := &probe.PayloadData{System: &probe.SystemData{}, FDB: &probe.FDBData{}}
		if model != "" {
			d.System.Board = &probe.BoardInfo{Model: model}
		}
		return d
	}
	newWan := func() *WanStatus {
		jack := EthJack{Iface: "eth2", Up: true, Mbps: 2500}
		return &WanStatus{Up: true, IPv4: "136.56.189.228",
			Jacks: []EthJack{jack, {Iface: "eth3"}}, Jack: &jack}
	}
	for _, tc := range []struct {
		model, wantPort, wantLabel, wantDownLabel string
	}{
		{"GRBE331C", "", "LAN bridge", "LAN bridge"},
		{"grbe331c", "", "LAN bridge", "LAN bridge"}, // the model match is case-insensitive
		{"PRE-WIFI7-BOX", "eth2", "WAN", "eth3"},
		{"", "eth2", "WAN", "eth3"}, // preload failed: the old heuristic is the safe default
	} {
		data := newData(tc.model)
		applyWan(data, newWan())
		if data.Wan.Port != tc.wantPort {
			t.Errorf("model %q: wan.port = %q want %q", tc.model, data.Wan.Port, tc.wantPort)
		}
		if data.FDB.Ports[0].ID != "eth2" || data.FDB.Ports[0].Label != tc.wantLabel {
			t.Errorf("model %q: port label = %q want %q", tc.model, data.FDB.Ports[0].Label, tc.wantLabel)
		}
		if data.FDB.Ports[0].Speed != "2.5 Gbps" {
			t.Errorf("model %q: the negotiated speed rides either way: %+v", tc.model, data.FDB.Ports[0])
		}
		if data.FDB.Ports[1].Label != tc.wantDownLabel {
			t.Errorf("model %q: down row label = %q want %q", tc.model, data.FDB.Ports[1].Label, tc.wantDownLabel)
		}
	}
	// The journal string follows the same gate.
	w := newWan()
	if got := wanJackString(w, true); got != "link not exposed on anon bus" {
		t.Errorf("wifi7 journal: %q", got)
	}
	if got := wanJackString(w, false); got != "eth2 2.5 Gbps" {
		t.Errorf("heuristic journal: %q", got)
	}
	ambiguous := &WanStatus{Jacks: []EthJack{{Iface: "eth2", Up: true, Mbps: 2500}, {Iface: "eth3", Up: true, Mbps: 100}}}
	if got := wanJackString(ambiguous, false); got != "ambiguous" {
		t.Errorf("ambiguous journal: %q", got)
	}
	if got := wanJackString(&WanStatus{}, false); got != "-" {
		t.Errorf("no jacks journal: %q", got)
	}
}

// TestOntTopoLabelEdges pins the review-round nits on the fiber-jack
// entry: the plan chunk renders only when BOTH caps are present (a
// single-speed payload must never read "plan /8 Gbps"), and the component
// status rides the LABEL while Up stays true - the entry is a service
// component, not a link, so an ISP outage must not render it as a down
// jack link.
func TestOntTopoLabelEdges(t *testing.T) {
	data := &probe.PayloadData{FDB: &probe.FDBData{}}
	ont := &ontTopoResp{}
	ont.InternetComponentStatus = "RED"
	ont.OntDetailed.Model = "GOXP330C"
	ont.OntDetailed.MaxDownloadSpeed = "8 Gbps" // upload missing: no plan chunk
	applyOntTopo(data, ont)
	if len(data.FDB.Ports) != 1 {
		t.Fatalf("ports: %+v", data.FDB.Ports)
	}
	pt := data.FDB.Ports[0]
	if pt.ID != "fiber-jack" || pt.Label != "Fiber Jack · GOXP330C · RED" || !pt.Up || pt.Speed != "" {
		t.Errorf("single-speed payload: %+v", pt)
	}
}
