# rke2 — RKE2/K3s node pusher

Read-only external pusher for RKE2 (and shape-compatible K3s) nodes. The
pusher runs **on the node** as a plain static binary: node-level counters
come from the host's own `/proc`, the workload census comes from the
kube-apiserver through a read-only ServiceAccount, and the node's own
kubelet is the named fallback source during a control-plane outage. No
crictl shell-outs, no vendor agent.

## What it pushes (first slice)

| NetPulse field | source |
|---|---|
| `data.system.sysinfo.{uptime,load,timezone}` | `/proc/uptime`, `/proc/loadavg`, `/etc/localtime` |
| `data.system.sysinfo.memory` | `/proc/meminfo` (kB → bytes; raw fields, server computes Used) |
| `data.system.cpu` | `/proc/stat` delta between cycles (first cycle: absent, never 0) |
| `data.system.temp` | first readable `/sys/class/thermal/thermal_zone*/temp` |
| `data.system.{rxBps,txBps}` | delta of the physical NIC counters only (sysfs `device/` present) |
| `data.system.board.{hostname,model,system}` | node name, DMI `product_name`, node `status.nodeInfo.osImage` |
| `data.netIf` | `/proc/net/dev` per-interface cumulative counters |
| `data.workloads` | pod list → neutral items (see contract note) |

`workloads` is the **proposed additive section** (gnacho/netpulse#2227):
`{"parent": "<node>", "items": [{"id": "<pod uid>", "name": "ns/name",
"kind": "pod", "state": "running|pending|stopped|unknown"}]}`. It rides
inside `data` and is ignored by older servers (ingestion decodes with plain
`json.Unmarshal`), so shipping it now is wire-safe. `id` is the workload
**uid**, never a list index: identities survive API reordering.

Absence rules, per the external-agent contract: a nil section means the
probe failed (server retains last good); empty `items` means the node
genuinely has no workloads; CPU and rates are absent on the first cycle
because a delta does not exist yet — they are not faked as zero.

## Data sources and fallback

1. **kube-apiserver** (`/api/v1/pods`, `/api/v1/nodes/<node>`) via
   HTTPS + bearer token: the workload census and the node's OS string and
   capacities.
2. **Local `/proc` + `/sys`** (the pusher is a host process): all counters.
3. **Kubelet** (`https://127.0.0.1:10250/pods`, `/stats/summary`) is used
   when the apiserver is unreachable: workloads keep flowing from `/pods`
   (same wire shape) and `/stats/summary` can drive netIf, CPU-percent
   (against the cached capacity) and memory while the control plane is down.
   The fleet row stays fresh instead of aging out at 3×interval.

## Authentication

A read-only ServiceAccount — no cluster-admin:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: netpulse-pusher, namespace: default}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: netpulse-pusher}
rules:
  - apiGroups: [""]
    resources: [pods, nodes]
    verbs: [get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: netpulse-pusher}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: netpulse-pusher}
subjects: [{kind: ServiceAccount, name: netpulse-pusher, namespace: default}]
```

`RKE2_TOKEN_FILE` is re-read on every request, so a token rotation needs no
restart. `RKE2_CA_FILE` holds the cluster CA that signed the serving certs
(re-checked on mtime for renewals). When dialing by loopback IP, the TLS
ServerName is pinned to the node name (RKE2 issues serving certs with the
node name in the SANs).

## Configuration (environment)

| Var | Meaning |
|---|---|
| `NETPULSE_SERVER` `NETPULSE_TOKEN` `NETPULSE_SLUG` `NETPULSE_INTERVAL` | shared delivery client (interval e.g. `60s`) |
| `NETPULSE_SERVER_FP` / `NETPULSE_CA_FILE` | server trust for the ingest endpoint |
| `RKE2_API_SERVER` | default `https://127.0.0.1:6443` |
| `RKE2_TOKEN_FILE` | ServiceAccount token, default `/etc/netpulse-rke2/token` |
| `RKE2_CA_FILE` | cluster CA, default `/etc/netpulse-rke2/ca.crt` |
| `RKE2_NODE` | node name; default `os.Hostname()` minus domain |
| `RKE2_KUBELET_URL` | fallback source, default `https://127.0.0.1:10250`; `none` disables |

Secret hygiene: the token never enters logs; API error bodies are truncated
before logging and the k8s Status object does not echo credentials.

## Build & test

```console
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o rke2-pusher ./rke2/cmd/rke2-pusher
go test ./rke2/...
```

Tests run against **redacted real fixtures** from a live single-node RKE2
cluster (101 pods): `testdata/pods.json`, `node.json`, `summary.json`,
`kubelet-pods.json`, plus real `/proc` file samples under `testdata/proc/`.
Redactions: boot/machine/system UUIDs replaced, the public IPv6 address
mapped to documentation space, bulk noise the decoders never read dropped.
No test needs a cluster, a Linux box, or credentials.
