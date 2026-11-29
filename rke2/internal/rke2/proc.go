package rke2

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gnacho/netpulse/agent/probe"
)

// The pusher runs ON the host it reports (systemd unit on the node), so the
// node-level counters come from the same /proc files the native agent reads.
// The parser functions here are pure (string in, value out) and the loaders
// take a proc root, which keeps them testable without a Linux box.

// cpuSample is one /proc/stat aggregate reading. CPU percent is a delta
// between two samples, exactly like the native agent: the first push of a
// process has no delta and reports nil (absence), never zero.
type cpuSample struct {
	busy, total uint64
}

// parseProcStat aggregates the cpu line of /proc/stat. idle includes iowait
// (both are non-busy time), matching the agent semantics.
func parseProcStat(data string) (cpuSample, bool) {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var vals []uint64
		for _, v := range f[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				break
			}
			vals = append(vals, n)
		}
		if len(vals) < 4 {
			return cpuSample{}, false
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		if total <= idle {
			return cpuSample{}, false
		}
		return cpuSample{busy: total - idle, total: total}, true
	}
	return cpuSample{}, false
}

// cpuPercent between two samples, rounded to an int percent. A zero elapsed
// total (counter reset or identical sample) is absence, not 0%.
func cpuPercent(prev, cur cpuSample) (int, bool) {
	if cur.total <= prev.total || cur.busy < prev.busy {
		return 0, false
	}
	return int((100*(cur.busy-prev.busy) + (cur.total-prev.total)/2) / (cur.total - prev.total)), true
}

// parseUptime reads the first field of /proc/uptime: seconds since boot.
func parseUptime(data string) (float64, bool) {
	f := strings.Fields(data)
	if len(f) == 0 {
		return 0, false
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil || sec <= 0 {
		return 0, false
	}
	return sec, true
}

// parseLoadAvg reads the three load averages of /proc/loadavg.
func parseLoadAvg(data string) ([]float64, bool) {
	f := strings.Fields(data)
	if len(f) < 3 {
		return nil, false
	}
	out := make([]float64, 0, 3)
	for _, v := range f[:3] {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// parseMeminfoBytes converts the /proc/meminfo fields the contract carries
// (total, free, buffered, cached, available) to BYTES (the file is in kB;
// the native agent multiplies by 1024, the server computes Used from the
// raw fields — so Used stays unset here, same rule as the portable probe).
func parseMeminfoBytes(data string) (probe.SysInfo, bool) {
	var total, free, buffers, cached, avail float64
	haveAvail := false
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseFloat(f[1], 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemFree:":
			free = n
		case "Buffers:":
			buffers = n
		case "Cached:":
			cached = n
		case "MemAvailable:":
			avail, haveAvail = n, true
		}
	}
	if total <= 0 {
		return probe.SysInfo{}, false
	}
	if !haveAvail { // old kernels: available is at least free
		avail = free
	}
	si := probe.SysInfo{}
	si.Memory.Total = total * 1024
	si.Memory.Free = free * 1024
	si.Memory.Buffered = buffers * 1024
	si.Memory.Cached = cached * 1024
	si.Memory.Available = avail * 1024
	return si, true
}

// parseNetDev renders /proc/net/dev into the contract's per-interface
// counters. Key present with zero = the interface is up and idle; key
// ABSENT = the kernel does not have the interface. Malformed lines (the
// two headers, or a renamed iface with no counters) are skipped.
func parseNetDev(data string) (map[string]probe.IfCounters, bool) {
	out := map[string]probe.IfCounters{}
	for i, line := range strings.Split(data, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || i == 0 && name == "Inter" {
			continue
		}
		f := strings.Fields(rest)
		// receive: bytes pkts errs drop fifo frame compressed multicast (0-7)
		// transmit: bytes pkts errs ... (8-15)
		if len(f) < 11 {
			continue
		}
		num := func(idx int) uint64 {
			n, _ := strconv.ParseUint(f[idx], 10, 64)
			return n
		}
		out[name] = probe.IfCounters{Rx: num(0), RxErr: num(2), Tx: num(8), TxErr: num(10)}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// procSnapshot is one local reading of the node's system section inputs.
type procSnapshot struct {
	uptime  float64
	loads   []float64
	mem     probe.SysInfo
	net     map[string]probe.IfCounters
	cpu     cpuSample
	haveCPU bool
}

// loadProc reads the node's /proc files under procRoot. A missing file is
// not fatal per field (absence propagates as a nil section/field), but if
// none of it is readable the caller treats the system probe as failed.
func loadProc(procRoot string) (*procSnapshot, error) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(procRoot, name))
		if err != nil {
			return ""
		}
		return string(b)
	}
	s := &procSnapshot{}
	any := false
	if v, ok := parseUptime(read("uptime")); ok {
		s.uptime, any = v, true
	}
	if v, ok := parseLoadAvg(read("loadavg")); ok {
		s.loads, any = v, true
	}
	if v, ok := parseMeminfoBytes(read("meminfo")); ok {
		s.mem, any = v, true
	}
	if v, ok := parseNetDev(read("net/dev")); ok {
		s.net, any = v, true
	}
	if v, ok := parseProcStat(read("stat")); ok {
		s.cpu, s.haveCPU, any = v, true, true
	}
	if !any {
		return nil, fmt.Errorf("no readable files under %s", procRoot)
	}
	return s, nil
}

// physicalIfaces lists interfaces backed by a real device: /sys/class/net/
// <name>/device exists (PCI/virtio NIC). Virtual overlays (veth*, lxc*,
// cilium_*, tailscale*, bridges) ride on top of a physical NIC and would
// double-count the headline host rates. Returns nil if sysfs is not
// readable; the caller then falls back to counting every interface.
func physicalIfaces(sysNetRoot string) map[string]bool {
	entries, err := os.ReadDir(sysNetRoot)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, e := range entries {
		if st, err := os.Stat(filepath.Join(sysNetRoot, e.Name(), "device")); err == nil && st.IsDir() {
			out[e.Name()] = true
		}
	}
	return out
}

// sumCounters adds per-interface counters over the wanted set (all ifaces
// when wanted is nil) for the headline rx/tx rate delta.
func sumCounters(net map[string]probe.IfCounters, wanted map[string]bool) (rx, tx uint64) {
	for name, c := range net {
		if wanted != nil && !wanted[name] {
			continue
		}
		rx += c.Rx
		tx += c.Tx
	}
	return rx, tx
}

// firstThermalMilli reads the first thermal zone sysfs exposes. Absence
// (no zones or none readable) is reported as absence, never 0°C.
func firstThermalMilli(sysThermalRoot string) (int, bool) {
	zones, err := os.ReadDir(sysThermalRoot)
	if err != nil {
		return 0, false
	}
	for _, z := range zones {
		b, err := os.ReadFile(filepath.Join(sysThermalRoot, z.Name(), "temp"))
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			continue
		}
		return n / 1000, true
	}
	return 0, false
}
