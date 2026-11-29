package rke2

import (
	"encoding/json"
	"testing"

	"github.com/gnacho/netpulse/agent/probe"
)

// The wire test pins the contract: "data" must serialize exactly once (the
// outer shadow wins over the promoted field), and `workloads` must land
// INSIDE data — the location gnacho/netpulse#2227 proposes. A server
// without the section decodes the payload with plain json.Unmarshal, so
// everything else must be byte-identical to probe.Payload.
func TestMarshalWireShape(t *testing.T) {
	pl := probe.Payload{Router: "rke2-legion", Ts: 1700000000, Kind: "external", Interval: 60}
	pl.Data.NetIf = map[string]probe.IfCounters{"enp3s0": {Rx: 1, Tx: 2}}
	wl := &Workloads{Parent: "legion", Items: []WorkloadItem{{ID: "u1", Name: "ns/pod", Kind: "pod", State: "running"}}}

	body, err := MarshalWire(pl, wl)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"router", "ts", "kind", "interval", "data"} {
		if _, ok := top[k]; !ok {
			t.Fatalf("envelope key %q missing: %s", k, body)
		}
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(top["data"], &data); err != nil {
		t.Fatal(err)
	}
	if _, ok := data["netIf"]; !ok {
		t.Fatal("netIf must stay inside data")
	}
	w, ok := data["workloads"]
	if !ok {
		t.Fatalf("workloads must be inside data: %s", top["data"])
	}
	var got Workloads
	if err := json.Unmarshal(w, &got); err != nil {
		t.Fatal(err)
	}
	if got.Parent != "legion" || len(got.Items) != 1 || got.Items[0].ID != "u1" {
		t.Fatalf("workloads content wrong: %+v", got)
	}
}

func TestMarshalWireAbsence(t *testing.T) {
	// nil workloads = probe failed: the key must be absent entirely, so the
	// server retains the last good section.
	body, err := MarshalWire(probe.Payload{Router: "x"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatal(err)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(top["data"], &data); err != nil {
		t.Fatal(err)
	}
	if _, ok := data["workloads"]; ok {
		t.Fatal("nil workloads must omit the key")
	}

	// Empty items = genuinely no workloads: the key must PRESENT with an
	// empty list (absence would mean probe failure).
	body, err = MarshalWire(probe.Payload{Router: "x"}, &Workloads{Parent: "legion", Items: []WorkloadItem{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(top["data"], &data); err != nil {
		t.Fatal(err)
	}
	w, ok := data["workloads"]
	if !ok {
		t.Fatal("empty workloads must keep the key")
	}
	if !json.Valid(w) || string(w) == "null" {
		t.Fatalf("workloads must render as an object: %s", w)
	}
}
