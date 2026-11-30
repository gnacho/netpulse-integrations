# Changelog — rke2

## 0.1.0 - unreleased

- `RKE2_DISPLAY_NAME`: optional fleet-row label decoupled from the k8s node
  name (which stays pinned for TLS SAN and node lookups). Fixes the row
  naming itself "legion" next to the physical host of the same name.
- First slice: RKE2 node as a NetPulse external agent. System section
  (uptime, load, memory in bytes, CPU delta, thermal zone, NIC-only bps
  rates, board/os from the node object) and `/proc/net/dev` per-interface
  counters, pushed as `kind=external` with an honest interval.
- Workload summary in the proposed additive `data.workloads` section
  (gnacho/netpulse#2227): stable pod UIDs, blessed state vocabulary
  (Succeeded/Failed → stopped), absence vs empty vs zero semantics pinned
  by tests.
- Data sources: kube-apiserver via a read-only ServiceAccount (pods,
  nodes), local /proc for counters, kubelet /pods + /stats/summary as the
  control-plane-outage fallback — the node keeps reporting through an
  apiserver outage instead of aging out at 3×interval.
- Shared `internal/push` gained `SendBytes` so a pusher with a superset
  wire shape signs the exact marshaled bytes; no behavior change for
  existing pushers.
