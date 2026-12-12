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
// jack, every BSSID and per-unit addresses on each mesh row.
const wanDevicesJSON = `{"lan":{"up":true,"ipv4-address":[{"address":"192.168.1.1","mask":24}],
	"ipv6-address":[{"address":"fd00::1","mask":60}]},"wan":{"up":true,
	"ipv4-address":[{"address":"136.56.189.228","mask":20}],
	"ipv6-address":[{"address":"2605:a600:1d00:b533::1","mask":64,"preferred":64756,"valid":86356}]}}`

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
	if data.Wan.IPv6 != "2605:a600:1d00:b533::1" {
		t.Errorf("wan IPv6 (the delegated prefix must ride the #2226 slot): %+v", data.Wan)
	}
	var gotBridge, gotJack bool
	for _, pt := range data.FDB.Ports {
		switch pt.ID {
		case "eth2":
			gotBridge = pt.Up && pt.Label == "LAN bridge" && pt.Speed == "2.5 Gbps" && pt.Iface == "eth2"
		case "fiber-jack":
			gotJack = pt.Up && pt.Label == "Fiber Jack · GOXP330C · plan 8 Gbps/8 Gbps" && pt.Speed == ""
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
	for _, pt := range data.FDB.Ports {
		if pt.ID != "fiber-jack" {
			t.Errorf("bus-derived port entries must stay absent on a failed probe: %+v", pt)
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
