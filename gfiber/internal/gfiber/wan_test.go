package gfiber

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Live-shaped box-bus fixtures (measured 2026-11-29 against 192.168.1.1):
// data_repo.webinfo.devices carries the public addresses on the wan object,
// and network.topology names the jack and its negotiated speed on the
// router's own row (joined by the router address, not by MAC).
const wanDevicesJSON = `{"lan":{"up":true,"ipv4-address":[{"address":"192.168.1.1","mask":24}],
	"ipv6-address":[{"address":"fd00::1","mask":60}]},"wan":{"up":true,
	"ipv4-address":[{"address":"136.56.189.228","mask":20}],
	"ipv6-address":[{"address":"2605:a600:1d00:b533::1","mask":64,"preferred":64756,"valid":86356}]}}`

const wanTopologyJSON = `{"00:BC:2F:A3:A0:A0":{"mapdevice":"true","ip":"127.0.0.1","name":"Google Fiber Router","info":{
	"eth2":{"mac":"00:BC:2F:A3:A0:A0","medium_type":"ETHER","speed":"2500"},
	"eth3":{"mac":"00:BC:2F:A3:A0:A1","medium_type":"ETHER","speed":"0"},
	"at0":{"mac":"00:BC:2F:A3:A0:A2","medium_type":"IEEE80211","speed":"-1"}}},
	"00:BC:2F:1D:DB:80":{"ip":"192.168.1.128","info":{
	"3":{"mac":"00:BC:2F:1D:DB:81","medium_type":"ETHER","speed":"1000"}}}}`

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
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,{"results":[{"macAddress":"aa:00:00:00:00:01","upstreamId":"00:bc:2f:a3:a0:a0","connections":[{"type":"Ethernet"}]}]}]}`))
		case key == "data_repo.webinfo.devices":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,` + wanDevicesJSON + `]}`))
		case key == "network.topology":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[0,` + wanTopologyJSON + `]}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Access denied"}}`))
		}
	}))
}

// TestWanFromBoxBus proves the gateway row gains the public addresses and
// the jack link speed from the anonymous bus session: wan.ip + wan.port from
// data_repo.webinfo.devices, the labelled port list from network.topology.
func TestWanFromBoxBus(t *testing.T) {
	bus := fakeBus(t, nil)
	defer bus.Close()
	srv := fixtureServer(t)
	defer srv.Close()
	p := New(Config{CensusURL: bus.URL, BaseURL: srv.URL})
	data, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.Wan == nil {
		t.Fatalf("wan section missing")
	}
	if data.Wan.IP != "136.56.189.228" || data.Wan.Device != "wan" || data.Wan.Port != "eth2" {
		t.Errorf("wan section: %+v", data.Wan)
	}
	var got, down bool
	for _, pt := range data.FDB.Ports {
		switch pt.ID {
		case "eth2":
			got = pt.Up && pt.Label == "WAN" && pt.Speed == "2.5 Gbps" && pt.Iface == "eth2"
		case "eth3":
			down = !pt.Up && pt.Speed == ""
		}
	}
	if !got {
		t.Errorf("WAN jack port entry: %+v", data.FDB.Ports)
	}
	if !down {
		t.Errorf("down jack must ride without speed: %+v", data.FDB.Ports)
	}
}

// TestWanFailureOmitsSections: a denied or broken WAN read leaves the wan
// and ports sections absent (nil = probe failed — the server keeps the last
// good values and never reads it as "down"), and the census still rules.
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
	if data.FDB == nil || len(data.FDB.Ports) != 0 {
		t.Errorf("ports must stay absent on a failed probe: %+v", data.FDB)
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
