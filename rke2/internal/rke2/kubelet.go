package rke2

import "github.com/gnacho/netpulse/agent/probe"

// Kubelet fallback: when kube-apiserver is unreachable (control-plane
// outage) but this node is alive, the kubelet on the same host still serves
// /pods (full pod objects, same decoder as the API list) and
// /stats/summary (node-level network/cpu/memory). The pusher therefore
// keeps feeding the fleet row through a control-plane outage instead of
// going stale at 3×interval.

type kubeletSummary struct {
	Node kubeletNode `json:"node"`
}

type kubeletNode struct {
	NodeName string `json:"nodeName"`
	CPU      struct {
		UsageNanoCores float64 `json:"usageNanoCores"`
	} `json:"cpu"`
	Memory struct {
		AvailableBytes  float64 `json:"availableBytes"`
		UsageBytes      float64 `json:"usageBytes"`
		WorkingSetBytes float64 `json:"workingSetBytes"`
	} `json:"memory"`
	Network struct {
		Interfaces []struct {
			Name     string `json:"name"`
			RxBytes  uint64 `json:"rxBytes"`
			RxErrors uint64 `json:"rxErrors"`
			TxBytes  uint64 `json:"txBytes"`
			TxErrors uint64 `json:"txErrors"`
		} `json:"interfaces"`
	} `json:"network"`
}

// toNetIf converts the summary's per-interface counters (cumulative bytes
// and errors — the same semantics as /proc/net/dev, so no fake counters
// are introduced).
func (s *kubeletSummary) toNetIf() map[string]probe.IfCounters {
	out := map[string]probe.IfCounters{}
	for _, i := range s.Node.Network.Interfaces {
		if i.Name == "" {
			continue
		}
		out[i.Name] = probe.IfCounters{Rx: i.RxBytes, RxErr: i.RxErrors, Tx: i.TxBytes, TxErr: i.TxErrors}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// cpuPercentFromNanoCores: usageNanoCores is an instantaneous rate in
// nanocores; a full core is 1e9. capacityCPU comes from the node object
// (cached from the last successful API poll) — without it the percent base
// is unknown and the honest answer is absence, not a guess.
func cpuPercentFromNanoCores(usageNanoCores float64, capacityCPU int) (int, bool) {
	if usageNanoCores <= 0 || capacityCPU <= 0 {
		return 0, false
	}
	pct := usageNanoCores / (float64(capacityCPU) * 1e9) * 100
	if pct > 100 {
		pct = 100
	}
	return int(pct + 0.5), true
}

// memoryFromSummary maps the kubelet memory fields onto the contract's
// raw meminfo semantics. Available is the one directly comparable field;
// WorkingSet is the kubelet's RSS-like measure and lands in Used (whose
// RSS semantics the contract defines — #513), so the server's classic
// formula is skipped exactly like it is on ubus units. Total is left to
// the caller (it is a capacity, not a stat).
func (s *kubeletSummary) usedBytes() (float64, bool) {
	if s.Node.Memory.WorkingSetBytes <= 0 {
		return 0, false
	}
	return s.Node.Memory.WorkingSetBytes, true
}

func (s *kubeletSummary) availableBytes() (float64, bool) {
	if s.Node.Memory.AvailableBytes <= 0 {
		return 0, false
	}
	return s.Node.Memory.AvailableBytes, true
}
