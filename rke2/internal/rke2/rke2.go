// Package rke2 polls a RKE2 node for NetPulse: the host's system section
// and netIf counters plus the cluster's workload summary. Data sources:
// the kube-apiserver via a read-only ServiceAccount (pods, node info), the
// local /proc for counters (the pusher runs ON the node), and the node's
// own kubelet (/pods, /stats/summary) as the fallback source when the
// control plane is unreachable.
package rke2

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

type Config struct {
	APIServer  string // default https://127.0.0.1:6443
	TokenFile  string // ServiceAccount token, re-read per request
	CAFile     string // CA that signed the API/kubelet serving certs
	Node       string // node name; empty = os.Hostname()
	Display    string // fleet-row display name (Board.Hostname); empty = Node

	KubeletURL string // fallback source; "off" disables it
	TLSNode    string // TLS ServerName when dialing by loopback IP
	Timeout    time.Duration

	// Roots and files, overridable so the parsers run on any OS.
	ProcRoot     string // /proc
	SysNetRoot   string // /sys/class/net
	SysThermal   string // /sys/class/thermal
	DMIModel     string // /sys/devices/virtual/dmi/id/product_name
	OsRelease    string // /etc/os-release
	EtcLocaltime string // /etc/localtime (symlink -> IANA zone name)
}

func (c Config) withDefaults() Config {
	if c.APIServer == "" {
		c.APIServer = "https://127.0.0.1:6443"
	}
	if c.TokenFile == "" {
		c.TokenFile = "/etc/netpulse-rke2/token"
	}
	// CAFile has no default here on purpose: tests (and plain-HTTP
	// fixtures) legitimately run with no CA at all. The cmd entry point
	// supplies the production default via the environment.
	if c.KubeletURL == "" {
		c.KubeletURL = "https://127.0.0.1:10250"
	}
	if c.Timeout <= 0 {
		c.Timeout = 8 * time.Second
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.SysNetRoot == "" {
		c.SysNetRoot = "/sys/class/net"
	}
	if c.SysThermal == "" {
		c.SysThermal = "/sys/class/thermal"
	}
	if c.DMIModel == "" {
		c.DMIModel = "/sys/devices/virtual/dmi/id/product_name"
	}
	if c.OsRelease == "" {
		c.OsRelease = "/etc/os-release"
	}
	if c.EtcLocaltime == "" {
		c.EtcLocaltime = "/etc/localtime"
	}
	return c
}

// Poller holds the between-cycle state the contract's rates need (CPU and
// bps are deltas; the first cycle reports them absent, never zero) plus the
// capacity cache the kubelet fallback uses as a percent base.
type Poller struct {
	cfg Config
	log *slog.Logger

	api     *apiClient
	kubelet *apiClient // nil when KubeletURL == "off"

	node string

	// delta baselines (zero-time = absent)
	haveCPU bool
	prevCPU cpuSample
	haveNet bool
	prevRx  uint64
	prevTx  uint64
	prevTs  time.Time

	capacityCPU   int
	capacityMemKB float64
	cachedOSImage string

	display string // Board.Hostname value (defaults to node)
}

func New(cfg Config, loggers ...*slog.Logger) *Poller {
	cfg = cfg.withDefaults()
	p := &Poller{cfg: cfg, log: slog.Default()}
	if len(loggers) > 0 && loggers[0] != nil {
		p.log = loggers[0]
	}
	p.node = cfg.Node
	if p.node == "" {
		if h, err := os.Hostname(); err == nil {
			p.node = strings.SplitN(h, ".", 2)[0]
		}
	}
	p.display = cfg.Display
	if p.display == "" {
		p.display = p.node
	}
	var err error
	p.api, err = newAPIClient(apiConfig{
		BaseURL: cfg.APIServer, TokenFile: cfg.TokenFile, CAFile: cfg.CAFile,
		ServerName: cfg.TLSNode, Timeout: cfg.Timeout,
	})
	if err != nil {
		p.log.Warn("rke2: api client init failed, pushing local sections only", "err", err)
	}
	if !strings.EqualFold(cfg.KubeletURL, "off") {
		p.kubelet, err = newAPIClient(apiConfig{
			BaseURL: cfg.KubeletURL, TokenFile: cfg.TokenFile, CAFile: cfg.CAFile,
			ServerName: cfg.TLSNode, Timeout: cfg.Timeout,
		})
		if err != nil {
			p.log.Warn("rke2: kubelet client init failed, fallback disabled", "err", err)
		}
	}
	return p
}

// Poll collects one snapshot. It only returns an error when nothing at all
// could be read (no /proc AND no kubelet fallback): a partial failure sends
// the payload with the failed section nil, so the server retains the last
// good data per the external-agent contract.
func (p *Poller) Poll(ctx context.Context) (*probe.PayloadData, *Workloads, error) {
	data := &probe.PayloadData{}
	proc, procErr := loadProc(p.cfg.ProcRoot)
	if procErr != nil {
		p.log.Warn("rke2: /proc read failed", "err", procErr)
	}
	// The node object feeds the OS string and the capacity cache; its
	// failure marks the control plane degraded for this cycle.
	apiOK := p.refreshNode(ctx) == nil
	wl, wlErr := p.workloads(ctx)
	var summary *kubeletSummary
	if !apiOK || proc == nil {
		// Kubelet is the named fallback for BOTH halves: workloads when the
		// API is unreachable, and node-level netIf/system when /proc is not
		// readable (it is the same host process, so normally never).
		p.log.Warn("rke2: primary source degraded, consulting kubelet", "api_ok", apiOK, "proc_err", procErr)
		summary = p.trySummary(ctx)
	}

	// --- system ---
	sys := &probe.SystemData{}
	any := false
	if proc != nil {
		si := proc.mem
		si.Uptime = proc.uptime
		si.Load = proc.loads
		if tz := readTimezone(p.cfg.EtcLocaltime); tz != "" {
			si.Timezone = tz
		}
		if proc.uptime > 0 || len(proc.loads) > 0 || proc.mem.Memory.Total > 0 {
			sys.SysInfo = &si
			any = true
		}
	}
	// kubelet summary fills memory's Available/Used when /proc failed.
	if sys.SysInfo == nil && summary != nil {
		si := probe.SysInfo{}
		if v, ok := summary.availableBytes(); ok {
			si.Memory.Available = v
		}
		if v, ok := summary.usedBytes(); ok {
			si.Memory.Used = v // RSS semantics (#513): skips the server formula
		}
		if p.capacityMemKB > 0 {
			si.Memory.Total = p.capacityMemKB * 1024
		}
		if si.Memory.Available > 0 || si.Memory.Used > 0 {
			sys.SysInfo = &si
			any = true
		}
	}
	// CPU: /proc delta first, kubelet usageNanoCores as fallback.
	now := time.Now()
	if proc != nil && proc.haveCPU {
		if p.haveCPU {
			if pct, ok := cpuPercent(p.prevCPU, proc.cpu); ok {
				sys.CPU = &pct
			}
		}
		p.prevCPU, p.haveCPU = proc.cpu, true
	} else if summary != nil && p.capacityCPU > 0 {
		if pct, ok := cpuPercentFromNanoCores(summary.Node.CPU.UsageNanoCores, p.capacityCPU); ok {
			sys.CPU = &pct
		}
	}
	if t, ok := firstThermalMilli(p.cfg.SysThermal); ok {
		sys.Temp = &t
		any = true
	}
	// netIf: /proc/net/dev first (kernel truth), kubelet summary second.
	if proc != nil && proc.net != nil {
		data.NetIf = proc.net
	} else if summary != nil {
		data.NetIf = summary.toNetIf()
	}
	if data.NetIf != nil {
		any = true
		// Headline rates over the physical NICs only (a veth/lxc/tailscale
		// overlay would double-count the NIC bytes).
		want := physicalIfaces(p.cfg.SysNetRoot)
		rx, tx := sumCounters(data.NetIf, want)
		if p.haveNet && !p.prevTs.IsZero() {
			dt := now.Sub(p.prevTs).Seconds()
			if dt > 0 && rx >= p.prevRx && tx >= p.prevTx {
				rxb := float64(rx-p.prevRx) / dt
				txb := float64(tx-p.prevTx) / dt
				sys.RxBps, sys.TxBps = &rxb, &txb
			}
		}
		p.prevRx, p.prevTx, p.prevTs, p.haveNet = rx, tx, now, true
	}
	// board: hostname + OS string (node info from the API, cached across
	// cycles and backed by /etc/os-release during a control-plane outage).
	if p.cachedOSImage == "" {
		p.cachedOSImage = osReleasePretty(p.cfg.OsRelease)
	}
	if model := readModel(p.cfg.DMIModel); model != "" || p.display != "" || p.cachedOSImage != "" {
		sys.Board = &probe.BoardInfo{Hostname: p.display, Model: model, System: p.cachedOSImage}
		any = true
	}
	if any || sys.CPU != nil {
		data.System = sys
	}
	if wl == nil && wlErr != nil {
		p.log.Warn("rke2: workloads probe failed", "err", wlErr)
	}
	if data.System == nil && data.NetIf == nil && wl == nil {
		return data, wl, fmt.Errorf("rke2: nothing collected (proc: %v, workloads: %v)", procErr, wlErr)
	}
	return data, wl, nil
}

// workloads fetches the pod list from the API; on failure it falls back to
// the kubelet's /pods (same wire shape). nil = both sources failed.
func (p *Poller) workloads(ctx context.Context) (*Workloads, error) {
	if p.api != nil {
		var pl podList
		if err := p.api.get(ctx, "/api/v1/pods", &pl); err == nil {
			return pl.toWorkloads(p.node), nil
		} else {
			p.log.Debug("rke2: api pods list failed", "err", err)
		}
	}
	if p.kubelet != nil {
		var pl podList
		if err := p.kubelet.get(ctx, "/pods", &pl); err == nil {
			return pl.toWorkloads(p.node), nil
		} else {
			p.log.Debug("rke2: kubelet pods list failed", "err", err)
		}
	}
	return nil, errors.New("pods list unavailable from api and kubelet")
}

func (p *Poller) trySummary(ctx context.Context) *kubeletSummary {
	if p.kubelet == nil {
		return nil
	}
	var s kubeletSummary
	if err := p.kubelet.get(ctx, "/stats/summary", &s); err != nil {
		p.log.Debug("rke2: kubelet summary failed", "err", err)
		return nil
	}
	return &s
}

// refreshNode caches the node object's OS string and capacities. Cached
// values keep the kubelet-fallback payload honest during a control-plane
// outage (percent base and memory total). The error marks the API degraded
// for this cycle.
func (p *Poller) refreshNode(ctx context.Context) error {
	if p.api == nil {
		return errors.New("no api client")
	}
	var n nodeObject
	if err := p.api.get(ctx, "/api/v1/nodes/"+p.node, &n); err != nil {
		p.log.Warn("rke2: node object failed", "err", err)
		return err
	}
	if n.Metadata.Name == "" {
		return errors.New("node object decode empty")
	}
	if v := n.Status.NodeInfo.OSImage; v != "" {
		p.cachedOSImage = v
	}
	if v := n.Status.Capacity["cpu"]; v != "" {
		if c, err := strconv.Atoi(v); err == nil && c > 0 {
			p.capacityCPU = c
		}
	}
	if v := n.Status.Capacity["memory"]; strings.HasSuffix(v, "Ki") {
		if k, err := strconv.ParseFloat(strings.TrimSuffix(v, "Ki"), 64); err == nil {
			p.capacityMemKB = k
		}
	}
	return nil
}

// readModel reads the DMI product name when readable (many distros keep it
// root-only; absence is honest, not an error).
func readModel(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	m := strings.TrimSpace(string(b))
	// Generic SMBIOS placeholder shipped by boards that never set the
	// product name — junk beats nothing only if it isn't junk.
	switch m {
	case "System Product Name", "To be filled by O.E.M.", "System Version":
		return ""
	}
	return m
}

// osReleasePretty extracts PRETTY_NAME from /etc/os-release.
func osReleasePretty(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && k == "PRETTY_NAME" {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// readTimezone converts the /etc/localtime symlink target into the IANA
// zone name (the same rule as the native agent's portable probe).
func readTimezone(linkPath string) string {
	link, err := os.Readlink(linkPath)
	if err == nil {
		if i := strings.LastIndex(link, "zoneinfo/"); i >= 0 {
			return strings.TrimSpace(link[i+len("zoneinfo/"):])
		}
	}
	for _, f := range []string{filepath.Join(filepath.Dir(linkPath), "timezone")} {
		if b, err := os.ReadFile(f); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}
