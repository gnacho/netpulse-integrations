package rke2

import (
	"os"
	"path/filepath"
	"testing"
)

func fixtureProc(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "..", "testdata", "proc", name)
}

func TestParseProcStatDelta(t *testing.T) {
	// Real first line from legion; the second sample bumps user+system time.
	a, ok := parseProcStat("cpu  18472729 545419 10483516 132966636 3056600 0 421552 0 0 0\nintr 999\n")
	if !ok {
		t.Fatal("parse of the real /proc/stat cpu line failed")
	}
	b, ok := parseProcStat("cpu  18472929 545519 10483616 132966636 3056600 0 421552 0 0 0\nintr 999\n")
	if !ok {
		t.Fatal("second sample failed")
	}
	pct, ok := cpuPercent(a, b)
	if !ok {
		t.Fatal("expected a delta between distinct samples")
	}
	if pct < 0 || pct > 100 {
		t.Fatalf("percent out of range: %d", pct)
	}
	// Absence vs zero: an identical sample (no elapsed jiffies) is ABSENCE,
	// never a confident 0%.
	if _, ok := cpuPercent(a, a); ok {
		t.Fatal("identical samples must report absence, not zero")
	}
	if _, ok := parseProcStat("intr 999\n"); ok {
		t.Fatal("missing cpu line must be absence")
	}
}

func TestParseNetDevFixture(t *testing.T) {
	b, err := os.ReadFile(fixtureProc(t, filepath.Join("net", "dev")))
	if err != nil {
		t.Fatal(err)
	}
	net, ok := parseNetDev(string(b))
	if !ok {
		t.Fatal("parse of the real /proc/net/dev fixture failed")
	}
	if _, ok := net["Inter-|   Receive"]; ok {
		t.Fatal("header lines must be skipped")
	}
	enp := net["enp3s0"]
	if enp.Rx != 115637245454 || enp.Tx != 65775113653 {
		t.Fatalf("enp3s0 counters wrong: %+v", enp)
	}
	if enp.RxErr != 0 || enp.TxErr != 0 {
		t.Fatalf("errs wrong: %+v", enp)
	}
	// Absence vs zero: wlp4s0 is an idle-but-present interface (key with
	// zero counters); an interface the kernel does not know is absent.
	idle, present := net["wlp4s0"]
	if !present {
		t.Fatal("wlp4s0 must be present")
	}
	if idle.Rx != 0 || idle.Tx != 0 {
		t.Fatalf("wlp4s0 must be zero: %+v", idle)
	}
	if _, present := net["no-such-iface"]; present {
		t.Fatal("unknown iface must be absent")
	}
}

func TestParseMeminfoBytes(t *testing.T) {
	b, err := os.ReadFile(fixtureProc(t, "meminfo"))
	if err != nil {
		t.Fatal(err)
	}
	si, ok := parseMeminfoBytes(string(b))
	if !ok {
		t.Fatal("parse failed")
	}
	// Units: the file is kB, the contract is bytes (agent rule: ×1024).
	if want := 62330824.0 * 1024; si.Memory.Total != want {
		t.Fatalf("total: got %v want %v", si.Memory.Total, want)
	}
	if want := 21287020.0 * 1024; si.Memory.Available != want {
		t.Fatalf("available: got %v want %v", si.Memory.Available, want)
	}
	// The portable probe rule: raw fields only — Used stays 0 so the server
	// applies its formula (total-free-buffered-cached); filling Used with
	// total-available would count file cache as usage.
	if si.Memory.Used != 0 {
		t.Fatalf("Used must stay unset (0), got %v", si.Memory.Used)
	}
}

func TestParseUptimeLoadAvg(t *testing.T) {
	b, err := os.ReadFile(fixtureProc(t, "uptime"))
	if err != nil {
		t.Fatal(err)
	}
	up, ok := parseUptime(string(b))
	if !ok || up != 142971.60 {
		t.Fatalf("uptime: got %v ok=%v", up, ok)
	}
	b, err = os.ReadFile(fixtureProc(t, "loadavg"))
	if err != nil {
		t.Fatal(err)
	}
	loads, ok := parseLoadAvg(string(b))
	if !ok || len(loads) != 3 || loads[0] != 1.52 {
		t.Fatalf("loadavg: got %v ok=%v", loads, ok)
	}
}

func TestLoadProcFixture(t *testing.T) {
	s, err := loadProc(filepath.Join("..", "..", "testdata", "proc"))
	if err != nil {
		t.Fatal(err)
	}
	if s.uptime == 0 || s.loads == nil || s.mem.Memory.Total == 0 || s.net == nil || !s.haveCPU {
		t.Fatalf("incomplete snapshot: %+v", s)
	}
	if _, err := loadProc(filepath.Join("..", "..", "testdata", "nope")); err == nil {
		t.Fatal("unreadable proc root must be an error")
	}
}

func TestPhysicalIfaces(t *testing.T) {
	dir := t.TempDir()
	// enp3s0 backed by a device, tailscale0 and veth123 overlays.
	if err := os.MkdirAll(filepath.Join(dir, "enp3s0", "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tailscale0"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := physicalIfaces(dir)
	if want == nil || !want["enp3s0"] || want["tailscale0"] {
		t.Fatalf("physical set wrong: %v", want)
	}
	if physicalIfaces(filepath.Join(dir, "missing")) != nil {
		t.Fatal("unreadable sysfs must be nil (fall back to summing all)")
	}
}
