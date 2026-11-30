package rke2

import (
	"encoding/json"

	"github.com/gnacho/netpulse/agent/probe"
)

// WorkloadItem is one nested guest as the neutral `workloads` section of
// gnacho/netpulse#2227 defines it. ID is a stable workload UID — never a
// list index — so the server can track an item across pushes even when the
// API reorders the list. Unknown Kind/State strings must be normalized to
// "unknown" by the producer, never sent raw.
type WorkloadItem struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`  // "pod" | "vm" | "container"
	State string `json:"state"` // "running" | "pending" | "stopped" | "unknown"
}

// Workloads is the proposed additive section: hypervisor-class hosts carry
// their nested guests here. A nil section means the probe failed (the
// server retains the last good data — the existing contract rule); empty
// Items means the host genuinely has no workloads.
type Workloads struct {
	Parent string         `json:"parent,omitempty"` // stable host/node id
	Items  []WorkloadItem `json:"items,omitempty"`
}

// wireData embeds the blessed PayloadData (flattened by encoding/json) and
// adds the pending `workloads` section. An older server decodes PayloadData
// with plain json.Unmarshal and no DisallowUnknownFields, so the extra key
// is ignored there and consumed when gnacho/netpulse#2227 lands.
type wireData struct {
	probe.PayloadData
	Workloads *Workloads `json:"workloads,omitempty"`
}

// wirePayload shadows Payload.Data with the superset data object. Fields
// declared on the outer struct beat the promoted embedded ones in
// encoding/json, so "data" serializes exactly once, with workloads inside.
type wirePayload struct {
	probe.Payload
	Data wireData `json:"data"`
}

// MarshalWire renders the full push body: the blessed payload envelope plus
// the additive workloads section inside data. The bytes returned here are
// what must be signed — never re-marshal afterwards.
func MarshalWire(pl probe.Payload, w *Workloads) ([]byte, error) {
	return json.Marshal(wirePayload{Payload: pl, Data: wireData{PayloadData: pl.Data, Workloads: w}})
}
