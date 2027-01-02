package opnsense

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

func serveFixture(t *testing.T, w http.ResponseWriter, name string) {
	t.Helper()
	encoded, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Errorf("read fixture %s: %v", name, err)
		http.Error(w, "fixture unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

// serveStream returns a captured SSE body as the firewall sends it, with the
// event-stream content type so a client that expects JSON fails instead of
// hanging.
func serveStream(t *testing.T, w http.ResponseWriter, name string) {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Errorf("read fixture %s: %v", name, err)
		http.Error(w, "fixture unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = w.Write(body)
}

func TestPollReturnsDocumentedSystemCountersAndARP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		key, secret, ok := r.BasicAuth()
		if !ok || key != "test-key" || secret != "test-secret" {
			t.Errorf("unexpected Basic Auth credentials")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics.json")
		case "/api/diagnostics/interface/search_arp":
			serveFixture(t, w, "arp.json")
		case "/api/diagnostics/system/system_resources":
			serveFixture(t, w, "system_resources.json")
		case "/api/diagnostics/system/system_temperature":
			serveFixture(t, w, "system_temperature.json")
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/cpu_usage/stream":
			serveStream(t, w, "cpu_usage_stream.txt")
		case "/api/diagnostics/traffic/top/lan":
			serveFixture(t, w, "traffic_top.json")
		case gatewaysPath:
			serveFixture(t, w, "gateways.json")
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{
		Host:      server.URL,
		APIKey:    "test-key",
		APISecret: "test-secret",
		Insecure:  true,
	})
	data, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.System == nil || data.System.Board == nil {
		t.Fatal("system board is missing")
	}
	board := data.System.Board
	if board.Hostname != "opnsense.test" || board.System != "opnsense" || board.Model != "OPNsense" {
		t.Errorf("unexpected board identity: %+v", board)
	}
	if board.Release.Version != "25.7" || board.Release.Target != "amd64" {
		t.Errorf("unexpected release: %+v", board.Release)
	}
	if got := data.NetIf["em0"]; got.Rx != 4500000000 || got.Tx != 900000000 || got.RxErr != 0 || got.TxErr != 0 {
		t.Errorf("em0 counters = %+v", got)
	}
	if got := data.NetIf["em1"]; got.Rx != 1000 || got.Tx != 2000 || got.RxErr != 3 || got.TxErr != 4 {
		t.Errorf("em1 counters = %+v", got)
	}
	mac := "AA:BB:CC:DD:EE:01"
	if data.Arp[mac] != "192.168.1.50" || data.ArpDevs[mac] != "em1" {
		t.Errorf("ARP = %v, devices = %v", data.Arp, data.ArpDevs)
	}
	if data.FDB != nil || data.Wan != nil || data.System.RxBps != nil || data.System.TxBps != nil {
		t.Errorf("payload contains inferred data: FDB=%+v WAN=%+v RX=%v TX=%v", data.FDB, data.Wan, data.System.RxBps, data.System.TxBps)
	}
	if l, loss := data.System.LatencyMs, data.System.LossPct; l == nil || *l != 9.4 || loss == nil || *loss != 1.5 {
		t.Errorf("latency = %v, loss = %v, want those of the default IPv4 gateway", l, loss)
	}
}

func TestPollComputesRatesForExplicitWANInterface(t *testing.T) {
	var rx, tx uint64 = 4500000000, 900000000
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"statistics":{"[WAN] (em0) / 192.0.2.2":{"name":"em0","received-bytes":"%d","sent-bytes":"%d","received-errors":"0","sent-errors":"0"}}}`, rx, tx)
		case "/api/diagnostics/interface/search_arp":
			serveFixture(t, w, "arp.json")
		case "/api/diagnostics/system/system_resources":
			serveFixture(t, w, "system_resources.json")
		case "/api/diagnostics/system/system_temperature":
			serveFixture(t, w, "system_temperature.json")
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/cpu_usage/stream":
			serveStream(t, w, "cpu_usage_stream.txt")
		case "/api/diagnostics/traffic/top/lan":
			serveFixture(t, w, "traffic_top.json")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true, WANInterface: "em0"})
	now := time.Unix(1000, 0)
	poller.now = func() time.Time { return now }
	first, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("first Poll: %v", err)
	}
	if first.Wan == nil || first.Wan.Device != "em0" || first.Wan.Port != "em0" {
		t.Fatalf("explicit WAN identity = %+v", first.Wan)
	}
	if first.System.RxBps != nil || first.System.TxBps != nil {
		t.Fatalf("first sample invented rates: RX=%v TX=%v", first.System.RxBps, first.System.TxBps)
	}

	rx += 1000
	tx += 500
	now = now.Add(2 * time.Second)
	second, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if second.System.RxBps == nil || *second.System.RxBps != 4000 || second.System.TxBps == nil || *second.System.TxBps != 2000 {
		t.Fatalf("delta rates: RX=%v TX=%v, want 4000/2000", second.System.RxBps, second.System.TxBps)
	}

	rx = 100
	tx = 50
	now = now.Add(2 * time.Second)
	reset, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("reset Poll: %v", err)
	}
	if reset.System.RxBps != nil || reset.System.TxBps != nil {
		t.Fatalf("counter reset invented rates: RX=%v TX=%v", reset.System.RxBps, reset.System.TxBps)
	}

	rx += 250
	tx += 125
	now = now.Add(time.Second)
	afterReset, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("after-reset Poll: %v", err)
	}
	if afterReset.System.RxBps == nil || *afterReset.System.RxBps != 2000 || afterReset.System.TxBps == nil || *afterReset.System.TxBps != 1000 {
		t.Fatalf("post-reset baseline was not restored: RX=%v TX=%v", afterReset.System.RxBps, afterReset.System.TxBps)
	}
}

func TestPollSupportsCAAndCertificateFingerprintTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics.json")
		case "/api/diagnostics/interface/search_arp":
			serveFixture(t, w, "arp.json")
		case "/api/diagnostics/system/system_resources":
			serveFixture(t, w, "system_resources.json")
		case "/api/diagnostics/system/system_temperature":
			serveFixture(t, w, "system_temperature.json")
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/cpu_usage/stream":
			serveStream(t, w, "cpu_usage_stream.txt")
		case "/api/diagnostics/traffic/top/lan":
			serveFixture(t, w, "traffic_top.json")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	sum := sha256.Sum256(server.Certificate().Raw)
	fingerprint := hex.EncodeToString(sum[:])

	colonFingerprint := func(raw []byte) string {
		parts := make([]string, 0, len(raw))
		for _, b := range raw {
			parts = append(parts, fmt.Sprintf("%02X", b))
		}
		return strings.Join(parts, ":")
	}

	for _, test := range []struct {
		name string
		cfg  Config
	}{
		{name: "CA", cfg: Config{CACert: caFile}},
		{name: "certificate fingerprint", cfg: Config{CertFP: fingerprint}},
		{name: "certificate fingerprint with colons", cfg: Config{CertFP: colonFingerprint(sum[:])}},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.cfg.Host = server.URL
			test.cfg.APIKey = "key"
			test.cfg.APISecret = "secret"
			if _, err := New(test.cfg).Poll(context.Background()); err != nil {
				t.Fatalf("Poll with configured trust: %v", err)
			}
		})
	}

	t.Run("conflicting trust", func(t *testing.T) {
		poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", CACert: caFile, CertFP: fingerprint})
		_, err := poller.Poll(context.Background())
		if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("conflicting TLS trust error = %v", err)
		}
	})
}

func TestPollClassifiesAuthenticationAndServerErrors(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		auth   bool
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, auth: true},
		{name: "forbidden", status: http.StatusForbidden, auth: true},
		{name: "server error", status: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "request rejected", test.status)
			}))
			defer server.Close()
			poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
			_, err := poller.Poll(context.Background())
			if err == nil {
				t.Fatal("Poll succeeded despite HTTP error")
			}
			var authErr *AuthenticationError
			if got := errors.As(err, &authErr); got != test.auth {
				t.Fatalf("AuthenticationError match = %v, want %v: %v", got, test.auth, err)
			}
			if terminal, ok := err.(interface{ Terminal() bool }); ok && terminal.Terminal() != test.auth {
				t.Fatalf("Terminal() = %v, want %v", terminal.Terminal(), test.auth)
			}
		})
	}
}

func TestPollReadsCountersFromARealSystem(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics_real.json")
		case "/api/diagnostics/interface/search_arp":
			serveFixture(t, w, "arp.json")
		case "/api/diagnostics/system/system_resources":
			serveFixture(t, w, "system_resources.json")
		case "/api/diagnostics/system/system_temperature":
			serveFixture(t, w, "system_temperature.json")
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/cpu_usage/stream":
			serveStream(t, w, "cpu_usage_stream.txt")
		case "/api/diagnostics/traffic/top/lan":
			serveFixture(t, w, "traffic_top.json")
		case gatewaysPath:
			serveFixture(t, w, "gateways.json")
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "test-key", APISecret: "test-secret", Insecure: true})
	data, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	// OPNsense 26.7 sends unquoted numbers, and em0 has separate rows for the
	// link, the IPv4 address and the IPv6 address. The link row is the total.
	if got := data.NetIf["em0"]; got.Rx != 107691 || got.Tx != 650110 {
		t.Errorf("em0 counters = %+v, want the link row", got)
	}
	if got := data.NetIf["em1"]; got.Rx != 76832 || got.Tx != 30316 {
		t.Errorf("em1 counters = %+v, want the link row", got)
	}
	if got := data.NetIf["lo0"]; got.Rx != 31205 || got.Tx != 31205 {
		t.Errorf("lo0 counters = %+v", got)
	}
	if got := data.NetIf["pflog0"]; got.Rx != 0 || got.Tx != 24668 {
		t.Errorf("pflog0 counters = %+v", got)
	}
	if len(data.NetIf) != 6 {
		t.Errorf("interfaces = %d, want one entry per interface (6): %v", len(data.NetIf), data.NetIf)
	}
	// The server only attaches per-port counters to ports it already knows, so
	// the pusher has to announce the ethernet interfaces. Loopback, pflog,
	// pfsync and enc are not ports.
	if data.FDB == nil {
		t.Fatal("FDB = nil, want the ethernet interfaces as ports")
	}
	ports := data.FDB.Ports
	if len(ports) != 2 {
		t.Fatalf("ports = %d, want em0 and em1: %+v", len(ports), ports)
	}
	if p := ports[0]; p.ID != "em0" || p.Label != "em0" || p.Iface != "em0" || !p.Up {
		t.Errorf("port 0 = %+v, want the em0 interface up", p)
	}
	if p := ports[0]; p.RxBytes != 107691 || p.TxBytes != 650110 {
		t.Errorf("em0 port counters = %d/%d, want the link row", p.RxBytes, p.TxBytes)
	}
	if p := ports[1]; p.ID != "em1" || p.Iface != "em1" || !p.Up || p.RxBytes != 76832 || p.TxBytes != 30316 {
		t.Errorf("port 1 = %+v, want the em1 interface with the link row counters", p)
	}
	// #55: memoria desde system_resources (total como cadena, used como número)
	// y temperatura desde el array de sensores, informando el más caliente.
	if data.System.SysInfo == nil {
		t.Fatal("SysInfo = nil, want memory from system_resources")
	}
	if got := data.System.SysInfo.Memory.Total; got != 8589934592 {
		t.Errorf("memory total = %v, want 8589934592", got)
	}
	if got := data.System.SysInfo.Memory.Used; got != 2147483648 {
		t.Errorf("memory used = %v, want 2147483648", got)
	}
	if data.System.Temp == nil || *data.System.Temp != 53 {
		t.Errorf("temp = %v, want the hottest sensor rounded (53)", data.System.Temp)
	}
	// #55: uptime y carga desde system_time. El uptime llega ya formateado por
	// OPNsense ("00:02:13" son 133 s), no como segundos.
	if got := data.System.SysInfo.Uptime; got != 133 {
		t.Errorf("uptime = %v, want 133 seconds", got)
	}
	load := data.System.SysInfo.Load
	if len(load) != 3 || load[0] != 0.24 || load[1] != 0.14 || load[2] != 0.06 {
		t.Errorf("load = %v, want [0.24 0.14 0.06]", load)
	}
	// #55: CPU del primer evento del stream SSE (total = 100 - idle). El
	// segundo evento del fixture no se lee: el stream no termina solo.
	if data.System.CPU == nil || *data.System.CPU != 8 {
		t.Errorf("cpu = %v, want the first event (8)", data.System.CPU)
	}
}

// #55: un usuario sin el permiso del dashboard (403 en las vitals) no puede
// costar los contadores ni el ARP.
func TestPollKeepsGoingWithoutDashboardPrivilege(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics_real.json")
		case "/api/diagnostics/interface/search_arp":
			serveFixture(t, w, "arp.json")
		case "/api/diagnostics/system/system_resources",
			"/api/diagnostics/system/system_temperature",
			"/api/diagnostics/system/system_time",
			"/api/diagnostics/traffic/top/lan",
			"/api/diagnostics/cpu_usage/stream":
			http.Error(w, "forbidden", http.StatusForbidden)
		case gatewaysPath:
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "test-key", APISecret: "test-secret", Insecure: true})
	data, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(data.NetIf) != 6 || data.FDB == nil {
		t.Fatalf("un 403 en las vitals no debe costar contadores ni puertos: %d interfaces, fdb=%v", len(data.NetIf), data.FDB)
	}
	if data.System.SysInfo != nil || data.System.Temp != nil || data.System.CPU != nil {
		t.Fatalf("sin permiso no hay dato que inventar: sysinfo=%+v temp=%v cpu=%v", data.System.SysInfo, data.System.Temp, data.System.CPU)
	}
	if data.System.LatencyMs != nil || data.System.LossPct != nil {
		t.Fatalf("latency = %v, loss = %v without the gateways privilege", data.System.LatencyMs, data.System.LossPct)
	}
	// #65: sin el privilegio de Reporting se declara la fuente como no
	// disponible, que es distinto de "sin datos esta ronda".
	if data.ClientBw == nil || data.ClientBw.Available {
		t.Fatalf("clientBw = %+v, want an explicit unavailable source", data.ClientBw)
	}
}

func TestBuildPortsKeepsOnlyEthernetInterfaces(t *testing.T) {
	raw := interfaceStatistics{Statistics: map[string]interfaceStats{
		"[LAN] (em0) / 192.168.1.1":       {Name: "em0", Network: "192.168.1.0/24", Flags: "0x8843", RxBytes: "999"},
		"[LAN] (em0) / 52:54:00:00:01:01": {Name: "em0", Network: "<Link#1>", Flags: "0x8843"},
		"[WAN] (em1) / 52:54:00:00:01:02": {Name: "em1", Network: "<Link#2>", Flags: "0x8842"},
		"[Loopback] (lo0) / lo0":          {Name: "lo0", Network: "<Link#3>", Flags: "0x8049"},
		"[pflog0] / pflog0":               {Name: "pflog0", Network: "<Link#5>", Flags: "0x11"},
		"[enc0] / enc0":                   {Name: "enc0", Network: "<Link#4>", Flags: "0x0"},
	}}
	ports := buildPorts(raw, nil)
	if len(ports) != 2 {
		t.Fatalf("ports = %+v, want em0 and em1 only", ports)
	}
	if p := ports[0]; p.ID != "em0" || !p.Up {
		t.Errorf("port 0 = %+v, want em0 up", p)
	}
	// 0x8842 carries IFF_BROADCAST without IFF_UP.
	if p := ports[1]; p.ID != "em1" || p.Up {
		t.Errorf("port 1 = %+v, want em1 down", p)
	}
}

func TestParseCountersPrefersTheLinkRow(t *testing.T) {
	// The address rows come first in key order, so a parser that keeps the last
	// value it sees would report the IPv4 numbers instead of the totals.
	raw := interfaceStatistics{Statistics: map[string]interfaceStats{
		"[LAN] (em0) / 192.168.1.1":       {Name: "em0", Network: "192.168.1.0/24", RxBytes: "91833", TxBytes: "637306", RxErr: "0", TxErr: "0"},
		"[LAN] (em0) / 52:54:00:00:01:01": {Name: "em0", Network: "<Link#1>", RxBytes: "107691", TxBytes: "650110", RxErr: "0", TxErr: "0"},
	}}
	counters, err := parseCounters(raw)
	if err != nil {
		t.Fatalf("parseCounters: %v", err)
	}
	if got := counters["em0"]; got.Rx != 107691 || got.Tx != 650110 {
		t.Fatalf("em0 counters = %+v, want the link row", got)
	}
}

func TestParseCountersWithoutALinkRowKeepsOneRowPerInterface(t *testing.T) {
	raw := interfaceStatistics{Statistics: map[string]interfaceStats{
		"[WAN] (em0) / 192.0.2.2": {Name: "em0", Network: "192.0.2.0/24", RxBytes: "10", TxBytes: "20", RxErr: "1", TxErr: "2"},
		"[WAN] (em0) / 192.0.2.3": {Name: "em0", Network: "192.0.2.0/24", RxBytes: "30", TxBytes: "40", RxErr: "0", TxErr: "0"},
	}}
	counters, err := parseCounters(raw)
	if err != nil {
		t.Fatalf("parseCounters: %v", err)
	}
	if len(counters) != 1 {
		t.Fatalf("counters = %v, want a single em0 entry", counters)
	}
	// Sorted keys make the choice deterministic: the first key wins.
	if got := counters["em0"]; got.Rx != 10 || got.Tx != 20 || got.RxErr != 1 || got.TxErr != 2 {
		t.Fatalf("em0 counters = %+v", got)
	}
}

func TestParseCertFP(t *testing.T) {
	plain := strings.Repeat("ab", 32)
	for _, test := range []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "plain", raw: plain, want: plain},
		{name: "colons", raw: strings.Repeat("AB:", 31) + "AB", want: plain},
		{name: "spaces", raw: "  " + plain + "  ", want: plain},
		{name: "too short", raw: "ab", wantErr: true},
		{name: "not hex", raw: strings.Repeat("zz", 32), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseCertFP(test.raw)
			if test.wantErr {
				if err == nil {
					t.Fatalf("parseCertFP(%q) = %q, want an error", test.raw, got)
				}
				if !strings.Contains(err.Error(), "colons optional") {
					t.Fatalf("error should mention that colons are optional: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCertFP(%q): %v", test.raw, err)
			}
			if got != test.want {
				t.Fatalf("parseCertFP(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}

// #55: OPNsense formatea el uptime como "HH:MM:SS" y "N days, HH:MM:SS"
// (formatUptime() en el core). Un texto que no encaje deja el uptime sin
// informar en vez de inventar cero.
func TestParseUptime(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want float64
		ok   bool
	}{
		{name: "minutes from the capture", raw: "00:02:13", want: 133, ok: true},
		{name: "hours", raw: "13:45:10", want: 49510, ok: true},
		{name: "one day singular", raw: "1 day, 00:00:00", want: 86400, ok: true},
		{name: "days plural", raw: "2 days, 03:04:05", want: 183845, ok: true},
		{name: "surrounding spaces", raw: "  2 days, 03:04:05  ", want: 183845, ok: true},
		{name: "unknown", raw: "N/A", ok: false},
		{name: "empty", raw: "", ok: false},
		{name: "seconds as text", raw: "3600 seconds", ok: false},
		{name: "missing seconds", raw: "12:30", ok: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := parseUptime(test.raw)
			if ok != test.ok || got != test.want {
				t.Fatalf("parseUptime(%q) = %v, %v, want %v, %v", test.raw, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestParseLoadAvg(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want []float64
	}{
		{name: "three values", raw: "0.24, 0.14, 0.06", want: []float64{0.24, 0.14, 0.06}},
		{name: "no spaces", raw: "1.00,2.50,3.75", want: []float64{1, 2.5, 3.75}},
		{name: "unavailable", raw: "N/A", want: nil},
		{name: "empty", raw: "", want: nil},
		{name: "too many values", raw: "1, 2, 3, 4", want: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := parseLoadAvg(test.raw)
			if len(got) != len(test.want) {
				t.Fatalf("parseLoadAvg(%q) = %v, want %v", test.raw, got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("parseLoadAvg(%q) = %v, want %v", test.raw, got, test.want)
				}
			}
		})
	}
}

// #55: el stream de cpu_usage no termina solo. Un cuerpo sin ningún evento
// tiene que devolver error y dejar el poller sin CPU, no colgarse.
func TestCPUStreamWithoutEvents(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "empty body", body: ""},
		{name: "only comments", body: ": keep-alive\n\n"},
		{name: "malformed event", body: "event: message\ndata: {not json\n\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
			if cpu, err := poller.cpuUsage(context.Background()); err == nil {
				t.Fatalf("cpuUsage() = %v, want an error", cpu)
			}
		})
	}
}

// Un evento con el porcentaje fuera de rango se acota: la tarjeta pinta un
// porcentaje y un valor negativo o mayor de 100 es imposible.
func TestCPUStreamClampsOutOfRangeValues(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "negative", body: "data: {\"total\":-4,\"idle\":104}\n\n", want: 0},
		{name: "over one hundred", body: "data: {\"total\":130,\"idle\":-30}\n\n", want: 100},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
			cpu, err := poller.cpuUsage(context.Background())
			if err != nil {
				t.Fatalf("cpuUsage: %v", err)
			}
			if cpu == nil || *cpu != test.want {
				t.Fatalf("cpuUsage() = %v, want %d", cpu, test.want)
			}
		})
	}
}

// #65: traffic/top da tasas por IP en una ventana de 2 s, no contadores. El
// pusher integra cada muestra en un total por MAC y el servidor lo diferencia
// entre pushes. La primera muestra solo abre la ventana.
func TestClientTrafficIntegratesRatesIntoPerClientCounters(t *testing.T) {
	arp := `{"rows":[{"mac":"AA:BB:CC:DD:EE:01","ip":"10.0.0.60","intf":"lan","expired":false}]}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics.json")
		case "/api/diagnostics/interface/search_arp":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(arp))
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/system/system_resources", "/api/diagnostics/system/system_temperature":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/api/diagnostics/cpu_usage/stream":
			serveStream(t, w, "cpu_usage_stream.txt")
		case "/api/diagnostics/traffic/top/lan":
			serveFixture(t, w, "traffic_top.json")
		case gatewaysPath:
			serveFixture(t, w, "gateways.json")
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
	now := time.Unix(1000, 0)
	poller.now = func() time.Time { return now }

	first, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("first Poll: %v", err)
	}
	if first.ClientBw != nil {
		t.Fatalf("first sample must only open the window, got %+v", first.ClientBw)
	}

	now = now.Add(30 * time.Second)
	second, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if second.ClientBw == nil || !second.ClientBw.Available {
		t.Fatalf("second sample = %+v, want the counters", second.ClientBw)
	}
	mac := "AA:BB:CC:DD:EE:01"
	// 67812 bit/s in and 6844 bit/s out over 30 s, in bytes.
	got := second.ClientBw.Hosts[mac]
	if got.RxBytes != 254295 || got.TxBytes != 25665 {
		t.Fatalf("counters = %+v, want 254295/25665", got)
	}
	// 224.0.0.251 is not in the ARP table, so it is not a client.
	if len(second.ClientBw.Hosts) != 1 {
		t.Fatalf("hosts = %+v, want only the ARP host", second.ClientBw.Hosts)
	}

	now = now.Add(10 * time.Second)
	third, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("third Poll: %v", err)
	}
	got = third.ClientBw.Hosts[mac]
	if got.RxBytes != 339060 || got.TxBytes != 34220 {
		t.Fatalf("counters = %+v, want 254295+84765 and 25665+8555", got)
	}
}

// #65: una muestra fallida no se puede cobrar al intervalo siguiente con la
// tasa que hubiera sonado. La ventana se reabre y el hueco queda sin datos.
func TestClientTrafficDropsTheWindowAfterAFailedSample(t *testing.T) {
	var trafficStatus = []int{http.StatusOK, http.StatusOK, http.StatusInternalServerError, http.StatusOK, http.StatusOK}
	calls := 0
	arp := `{"rows":[{"mac":"AA:BB:CC:DD:EE:01","ip":"10.0.0.60","intf":"lan","expired":false}]}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics.json")
		case "/api/diagnostics/interface/search_arp":
			_, _ = w.Write([]byte(arp))
		case "/api/diagnostics/system/system_time", "/api/diagnostics/traffic/top/lan":
			status := http.StatusOK
			if r.URL.Path == "/api/diagnostics/traffic/top/lan" {
				status = trafficStatus[min(calls, len(trafficStatus)-1)]
				calls++
			}
			if status != http.StatusOK {
				http.Error(w, "boom", status)
				return
			}
			if r.URL.Path == "/api/diagnostics/traffic/top/lan" {
				serveFixture(t, w, "traffic_top.json")
				return
			}
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/system/system_resources", "/api/diagnostics/system/system_temperature":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/api/diagnostics/cpu_usage/stream":
			http.Error(w, "forbidden", http.StatusForbidden)
		case gatewaysPath:
			serveFixture(t, w, "gateways.json")
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
	now := time.Unix(1000, 0)
	poller.now = func() time.Time { return now }

	polls := make([]*probe.PayloadData, 0, 5)
	for i := 0; i < 5; i++ {
		if i > 0 {
			now = now.Add(30 * time.Second)
		}
		data, err := poller.Poll(context.Background())
		if err != nil {
			t.Fatalf("poll %d: %v", i, err)
		}
		polls = append(polls, data)
	}
	if polls[0].ClientBw != nil {
		t.Fatalf("poll 0 = %+v, want no counters on the first sample", polls[0].ClientBw)
	}
	if polls[1].ClientBw == nil {
		t.Fatal("poll 1 should carry the first accumulated window")
	}
	// El fallo (poll 2) y la muestra siguiente (poll 3) no traen contadores: el
	// hueco se descarta y la ventana se reabre.
	if polls[2].ClientBw != nil || polls[3].ClientBw != nil {
		t.Fatalf("polls after the failure = %+v / %+v, want no counters", polls[2].ClientBw, polls[3].ClientBw)
	}
	// Del poll 1 al 4 han pasado 90 s, pero solo se ha integrado UNA ventana de
	// 30 s: el hueco del fallo no se cobra con la tasa de después.
	mac := "AA:BB:CC:DD:EE:01"
	before := polls[1].ClientBw.Hosts[mac].RxBytes
	after := polls[4].ClientBw.Hosts[mac].RxBytes
	if want := before + 254295; after != want {
		t.Fatalf("rx = %d, want %d (one window of 30 s, not three)", after, want)
	}
}

// #78: Network Insight da los totales exactos por host. `out` es tráfico hacia
// el host (descarga) e `in` el que sale (subida), al revés que traffic/top. La
// fila "everything else" y las IPs fuera del ARP no son clientes.
func TestParseInsightTotals(t *testing.T) {
	macByIP := map[string]string{"10.0.0.46": "AA:BB:CC:DD:EE:46"}
	rows := []insightRow{
		{SrcAddr: "10.0.0.46", Direction: "out", Total: 22848902872},
		{SrcAddr: "10.0.0.46", Direction: "in", Total: 123456},
		{SrcAddr: "10.0.0.47", Direction: "out", Total: 999},          // fuera del ARP
		{SrcAddr: "", Direction: "", Total: 37614688883.99},           // "everything else"
		{SrcAddr: "10.0.0.46", Direction: "out", Total: 1114141923.7}, // fraccionario, mismo host
		{SrcAddr: "10.0.0.46", Direction: "sideways", Total: 42},      // dirección desconocida
	}
	got := parseInsightTotals(rows, macByIP)
	if len(got) != 1 {
		t.Fatalf("hosts = %+v, want only the ARP host", got)
	}
	c := got["AA:BB:CC:DD:EE:46"]
	// out acumula: 22848902872 + round(1114141923.7) = 22848902872 + 1114141924.
	if want := uint64(22848902872 + 1114141924); c.RxBytes != want || c.TxBytes != 123456 {
		t.Fatalf("counter = %+v, want rx %d, tx 123456", c, want)
	}
}

func TestInsightPathUsesTheFixedDayWindow(t *testing.T) {
	p := New(Config{Host: "https://firewall.test"})
	// 10 días exactos + 3600 s: from cae en la medianoche UTC del día.
	got := p.insightPath(time.Unix(10*86400+3600, 0))
	want := "/api/diagnostics/networkinsight/top/FlowSourceAddrTotals/864000/867600/src_addr,direction/octets/500"
	if got != want {
		t.Fatalf("insightPath = %q, want %q", got, want)
	}
}

// #78: con Network Insight disponible, el clientBw sale de los totales exactos
// de Insight (ya en el primer poll, sin abrir ventana) y traffic/top no se
// llama.
func TestInsightTrafficUsesExactTotals(t *testing.T) {
	arp := `{"rows":[{"mac":"AA:BB:CC:DD:EE:01","ip":"10.0.0.60","intf":"lan","expired":false}]}`
	var sawTop bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/diagnostics/networkinsight/top/FlowSourceAddrTotals/") {
			_, _ = w.Write([]byte(`[{"src_addr":"10.0.0.60","direction":"out","total":1114141923},{"src_addr":"10.0.0.60","direction":"in","total":123456789},{"src_addr":"","direction":"","total":999.5}]`))
			return
		}
		switch r.URL.Path {
		case "/api/diagnostics/system/system_information":
			serveFixture(t, w, "system_information.json")
		case "/api/diagnostics/interface/get_interface_statistics":
			serveFixture(t, w, "interface_statistics.json")
		case "/api/diagnostics/interface/search_arp":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(arp))
		case "/api/diagnostics/system/system_time":
			serveFixture(t, w, "system_time.json")
		case "/api/diagnostics/system/system_resources", "/api/diagnostics/system/system_temperature":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/api/diagnostics/cpu_usage/stream":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/api/diagnostics/traffic/top/lan":
			sawTop = true
			serveFixture(t, w, "traffic_top.json")
		case gatewaysPath:
			serveFixture(t, w, "gateways.json")
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	poller := New(Config{Host: server.URL, APIKey: "key", APISecret: "secret", Insecure: true})
	poller.now = func() time.Time { return time.Unix(1794800000, 0) }

	data, err := poller.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.ClientBw == nil || !data.ClientBw.Available {
		t.Fatalf("ClientBw = %+v, want the exact Insight totals on the first poll", data.ClientBw)
	}
	got := data.ClientBw.Hosts["AA:BB:CC:DD:EE:01"]
	if got.RxBytes != 1114141923 || got.TxBytes != 123456789 {
		t.Fatalf("counters = %+v, want out->rx 1114141923, in->tx 123456789", got)
	}
	if len(data.ClientBw.Hosts) != 1 {
		t.Fatalf("hosts = %+v, want only the ARP host", data.ClientBw.Hosts)
	}
	if sawTop {
		t.Fatal("traffic/top must not be called when Insight answers")
	}
}

func TestTrafficPathRejectsUnexpectedValues(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{raw: "lan", want: "/api/diagnostics/traffic/top/lan", ok: true},
		{raw: "LAN,opt1", want: "/api/diagnostics/traffic/top/lan,opt1", ok: true},
		{raw: "  lan  ", want: "/api/diagnostics/traffic/top/lan", ok: true},
		{raw: ""},
		{raw: "../status"},
		{raw: "lan/status"},
	} {
		got, ok := trafficPath(test.raw)
		if ok != test.ok || got != test.want {
			t.Fatalf("trafficPath(%q) = %q, %v, want %q, %v", test.raw, got, ok, test.want, test.ok)
		}
	}
}

func TestNewDefaultsTheTrafficInterface(t *testing.T) {
	if got := New(Config{Host: "https://firewall.test"}).cfg.TrafficInterfaces; got != defaultTrafficInterfaces {
		t.Fatalf("default traffic interfaces = %q, want %q", got, defaultTrafficInterfaces)
	}
	if got := New(Config{Host: "https://firewall.test", TrafficInterfaces: "lan,opt1"}).cfg.TrafficInterfaces; got != "lan,opt1" {
		t.Fatalf("configured traffic interfaces = %q", got)
	}
}

func TestWanQuality(t *testing.T) {
	num := func(n float64) *float64 { return &n }
	show := func(n *float64) string {
		if n == nil {
			return "nil"
		}
		return fmt.Sprint(*n)
	}
	other := gatewayRow{IPProtocol: "inet", Delay: "48.3 ms", Loss: "4.0 %"}
	for _, tc := range []struct {
		name          string
		rows          []gatewayRow
		latency, loss *float64
	}{
		{"no gateways", nil, nil, nil},
		{"no default", []gatewayRow{other}, nil, nil},
		{"default without monitor", []gatewayRow{other, {IPProtocol: "inet", DefaultGW: true, Delay: "~", Loss: "~"}}, nil, nil},
		{"only IPv6 default", []gatewayRow{other, {IPProtocol: "inet6", DefaultGW: true, Delay: "12.9 ms", Loss: "0.0 %"}}, num(12.9), num(0)},
		{"IPv4 before IPv6", []gatewayRow{{IPProtocol: "inet", DefaultGW: true, Delay: "9.4 ms", Loss: "0.0 %"}, {IPProtocol: "inet6", DefaultGW: true, Delay: "12.9 ms", Loss: "0.0 %"}}, num(9.4), num(0)},
		{"line down", []gatewayRow{{IPProtocol: "inet", DefaultGW: true, Delay: "0.0 ms", Loss: "100.0 %"}}, nil, num(100)},
		{"garbage", []gatewayRow{{IPProtocol: "inet", DefaultGW: true, Delay: "NaN ms", Loss: "140 %"}}, nil, nil},
	} {
		latency, loss := wanQuality(tc.rows)
		if show(latency) != show(tc.latency) || show(loss) != show(tc.loss) {
			t.Errorf("%s: latency %s, loss %s; want %s, %s", tc.name, show(latency), show(loss), show(tc.latency), show(tc.loss))
		}
	}
}
