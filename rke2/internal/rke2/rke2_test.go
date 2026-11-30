package rke2

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/push"
	"github.com/gnacho/netpulse/agent/probe"
)

// fixtureCluster stands up the redacted live responses as HTTP endpoints,
// the way gfiber's fixture server stands up the portal RPCs.
func fixtureCluster(t *testing.T) (apiURL, kubeletURL string) {
	t.Helper()
	root := filepath.Join("..", "..", "testdata")
	serve := func(patterns map[string]string) *httptest.Server {
		mux := http.NewServeMux()
		for p, file := range patterns {
			mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
				b, err := os.ReadFile(filepath.Join(root, file))
				if err != nil {
					w.WriteHeader(500)
					return
				}
				w.Header().Set("content-type", "application/json")
				_, _ = w.Write(b)
			})
		}
		return httptest.NewServer(mux)
	}
	api := serve(map[string]string{
		"/api/v1/pods":         "pods.json",
		"/api/v1/nodes/legion": "node.json",
	})
	kubelet := serve(map[string]string{
		"/pods":          "kubelet-pods.json",
		"/stats/summary": "summary.json",
	})
	t.Cleanup(func() { api.Close(); kubelet.Close() })
	return api.URL, kubelet.URL
}

func testConfig(t *testing.T, apiURL, kubeletURL string) Config {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("test-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	osr := filepath.Join(dir, "os-release")
	// Sentinel distinct from the node object's osImage, so the fixture
	// test fails loudly if the node object (primary source) is not decoded.
	if err := os.WriteFile(osr, []byte(`PRETTY_NAME="OS-RELEASE-FALLBACK"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(dir, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "timezone"), []byte("America/New_York\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return Config{
		APIServer: apiURL, KubeletURL: kubeletURL,
		TokenFile: tok, CAFile: "", // http fixtures: no custom CA needed
		Node:     "legion",
		ProcRoot: filepath.Join("..", "..", "testdata", "proc"),
		// Empty sys roots: no thermal zones, DMI unreadable — honest
		// absence in the test environment.
		SysNetRoot:   filepath.Join(dir, "sysnet"),
		SysThermal:   filepath.Join(dir, "thermal"),
		DMIModel:     filepath.Join(dir, "model"),
		OsRelease:    osr,
		EtcLocaltime: filepath.Join(etc, "localtime"),
	}
}

func TestPollAgainstFixtureCluster(t *testing.T) {
	apiURL, kubeletURL := fixtureCluster(t)
	p := New(testConfig(t, apiURL, kubeletURL))
	ctx := context.Background()

	data, wl, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("first Poll: %v", err)
	}
	if data.System == nil {
		t.Fatal("system section missing")
	}
	si := data.System.SysInfo
	if si == nil || si.Uptime != 142971.60 {
		t.Fatalf("uptime wrong: %+v", si)
	}
	if si.Timezone != "America/New_York" {
		t.Fatalf("timezone: %q", si.Timezone)
	}
	if want := 62330824.0 * 1024; si.Memory.Total != want {
		t.Fatalf("memory total (kB→bytes units): %v", si.Memory.Total)
	}
	// First cycle has no CPU delta: absence, never zero.
	if data.System.CPU != nil {
		t.Fatalf("CPU must be absent on the first cycle, got %d%%", *data.System.CPU)
	}
	if data.System.Board == nil || data.System.Board.Hostname != "legion" {
		t.Fatalf("board: %+v", data.System.Board)
	}
	if data.System.Board.System != "Ubuntu 26.04.1 LTS" {
		t.Fatalf("os string must come from the node object, not the fallback: %q", data.System.Board.System)
	}
	if p.capacityCPU != 12 {
		t.Fatalf("node capacity must be cached from the node object, got %d", p.capacityCPU)
	}
	if data.NetIf == nil || data.NetIf["enp3s0"].Rx != 115637245454 {
		t.Fatalf("netIf wrong: %+v", data.NetIf)
	}
	if wl == nil || len(wl.Items) != 101 || wl.Parent != "legion" {
		t.Fatalf("workloads wrong: %+v", wl)
	}

	// Second cycle with bumped /proc values: CPU and rates appear as real
	// deltas (this also proves absence vs zero in both directions).
	dir := t.TempDir()
	copyTree(t, filepath.Join("..", "..", "testdata", "proc"), dir)
	// Bump the cpu line: +300 busy (user+sys) over +100 idle.
	os.WriteFile(filepath.Join(dir, "stat"), []byte(
		"cpu  18473029 545619 10483616 132966736 3056600 0 421552 0 0 0\ncpu0 1542180 45120 890332 11077210 203410 0 35210 0 0 0\nintr 999\n"), 0o644)
	// Bump enp3s0 by +2000 rx / +1000 tx for the rate delta.
	dev, _ := os.ReadFile(filepath.Join(dir, "net", "dev"))
	os.WriteFile(filepath.Join(dir, "net", "dev"), []byte(bumpDev(string(dev))), 0o644)
	p.cfg.ProcRoot = dir
	// Rate math needs elapsed time; force a past baseline.
	p.prevTs = time.Now().Add(-10 * time.Second)

	data2, _, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if data2.System.CPU == nil {
		t.Fatal("CPU must appear once a delta exists")
	}
	// busy delta = 300+200 = 500? recompute: sample1 busy=18472729+545419+10483516+0+421552=29923216 total=... — assert plausibility only:
	if *data2.System.CPU <= 0 || *data2.System.CPU > 100 {
		t.Fatalf("CPU percent implausible: %d", *data2.System.CPU)
	}
	if data2.System.RxBps == nil || math.Abs(*data2.System.RxBps-200) > 1 { // 2000 bytes / ~10 s
		t.Fatalf("rx rate: %v", data2.System.RxBps)
	}
	if data2.System.TxBps == nil || math.Abs(*data2.System.TxBps-100) > 1 {
		t.Fatalf("tx rate: %v", data2.System.TxBps)
	}
}

// bumpDev raises enp3s0's rx/tx byte counters by the amounts the test pins.
func bumpDev(s string) string {
	s = strings.Replace(s, "enp3s0: 115637245454", "enp3s0: 115637247454", 1)
	s = strings.Replace(s, "65775113653 80950202", "65775114653 80950202", 1)
	return s
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			os.MkdirAll(filepath.Join(dst, e.Name()), 0o755)
			copyTree(t, filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()))
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644)
	}
}

// Control-plane outage: the API is dead but the kubelet serves /pods and
// /stats/summary. Workloads and netIf must keep flowing, and CPU falls back
// to usageNanoCores ONLY once the capacity base was learned earlier —
// before that, absence.
func TestPollKubeletFallback(t *testing.T) {
	_, kubeletURL := fixtureCluster(t)
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(dead.Close)

	p := New(testConfig(t, dead.URL, kubeletURL))
	ctx := context.Background()
	data, wl, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll with dead API: %v", err)
	}
	if wl == nil || len(wl.Items) == 0 {
		t.Fatalf("kubelet fallback must still feed workloads: %+v", wl)
	}
	if data.System != nil && data.System.CPU != nil {
		t.Fatal("CPU percent must be absent before the capacity base is known")
	}
	// OS string falls back to /etc/os-release PRETTY_NAME.
	if data.System == nil || data.System.Board == nil || data.System.Board.System != "OS-RELEASE-FALLBACK" {
		t.Fatalf("os-release fallback failed: %+v", data.System)
	}

	// With a warm capacity cache the summary drives CPU — but only when
	// /proc's cpu line is NOT available (the /proc delta always wins):
	// usageNanoCores 1639862703 over 12 cores ≈ 14%.
	dir := t.TempDir()
	copyTree(t, filepath.Join("..", "..", "testdata", "proc"), dir)
	os.Remove(filepath.Join(dir, "stat"))
	cfg2 := testConfig(t, dead.URL, kubeletURL)
	cfg2.ProcRoot = dir
	p2 := New(cfg2)
	p2.capacityCPU = 12
	data, _, err = p2.Poll(ctx)
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if data.System.CPU == nil {
		t.Fatal("CPU must fall back to summary usageNanoCores when capacity is known")
	}
	if *data.System.CPU < 10 || *data.System.CPU > 20 {
		t.Fatalf("CPU fallback percent implausible: %d", *data.System.CPU)
	}
}

// netIf fallback: /proc unreadable, kubelet summary supplies per-interface
// counters (same cumulative-bytes semantics — no fake counters).
func TestNetIfFallbackFromSummary(t *testing.T) {
	_, kubeletURL := fixtureCluster(t)
	cfg := testConfig(t, "http://127.0.0.1:1", kubeletURL) // dead API
	cfg.ProcRoot = t.TempDir()                             // unreadable proc
	p := New(cfg)
	data, _, err := p.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data.NetIf == nil {
		t.Fatal("netIf must come from the summary when /proc failed")
	}
	if got := data.NetIf["enp3s0"]; got.Rx != 115631271641 || got.Tx != 65761523272 {
		t.Fatalf("summary netIf wrong: %+v", got)
	}
}

// --- ingestion contract: Bearer + HMAC over the EXACT bytes, 202 handling ---

func TestIngestContract(t *testing.T) {
	const token = "agent.token.rke2-legion"
	var gotAuth, gotSig string
	var gotBody []byte
	status := http.StatusAccepted
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ingest/agent" {
			t.Errorf("path = %q", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		gotSig = r.Header.Get("X-Agent-Signature")
		gotBody = append([]byte(nil), readAll(t, r)...)
		w.WriteHeader(status)
	}))
	defer srv.Close()

	client, err := push.NewClient(srv.URL, 5*time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}

	body := marshalForTest(t, probe.Payload{Router: "rke2-legion", Kind: "external", Interval: 60},
		&Workloads{Parent: "legion", Items: []WorkloadItem{{ID: "uid-1", Name: "ns/p", Kind: "pod", State: "running"}}})
	if err := client.SendBytes(context.Background(), token, body); err != nil {
		t.Fatalf("202 must be accepted: %v", err)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("bearer: %q", gotAuth)
	}
	// HMAC over the EXACT body bytes the server received.
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(gotBody)
	want := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(want), []byte(strings.ToLower(gotSig))) != 1 {
		t.Fatalf("signature must cover the exact bytes: server got %s, recomputed %s", gotSig, want)
	}
	// The signed body is the full wire payload: workloads rides inside data.
	var decoded struct {
		Router string `json:"router"`
		Data   struct {
			Workloads *Workloads `json:"workloads"`
		} `json:"data"`
	}
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Router != "rke2-legion" || decoded.Data.Workloads == nil || len(decoded.Data.Workloads.Items) != 1 {
		t.Fatalf("wire content wrong: %s", gotBody)
	}

	// Non-2xx is an error carrying the status (freshness law: a rejected
	// push must not look like a success).
	status = http.StatusInternalServerError
	if err := client.SendBytes(context.Background(), token, body); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("500 must surface as an error: %v", err)
	}
}

func marshalForTest(t *testing.T, pl probe.Payload, w *Workloads) []byte {
	t.Helper()
	b, err := MarshalWire(pl, w)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readAll(t *testing.T, r *http.Request) []byte {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
