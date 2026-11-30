# rke2 — Kubernetes node pusher (RKE2, K3s, any conformant cluster)

Read-only external pusher for Kubernetes nodes — built against RKE2, tested
shape-compatible with K3s/kubeadm-style clusters: it speaks only the standard
kube-apiserver and kubelet APIs plus host `/proc`, no vendor-specific
plumbing anywhere. The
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

`K8S_TOKEN_FILE` is re-read on every request, so a token rotation needs no
restart. `K8S_CA_FILE` holds the cluster CA that signed the serving certs
(re-checked on mtime for renewals). When dialing by loopback IP, the TLS
ServerName is pinned to the node name (RKE2 and several distributions
issue serving certs with the node name, not loopback aliases, in the SANs).

## Configuration (environment)

| Var | Meaning |
|---|---|
| `NETPULSE_SERVER` `NETPULSE_TOKEN` `NETPULSE_SLUG` `NETPULSE_INTERVAL` | shared delivery client (interval e.g. `60s`) |
| `NETPULSE_SERVER_FP` / `NETPULSE_CA_FILE` | server trust for the ingest endpoint |
| `K8S_API_SERVER` | default `https://127.0.0.1:6443` |
| `K8S_TOKEN_FILE` | ServiceAccount token, default `/etc/netpulse-rke2/token` |
| `K8S_CA_FILE` | cluster CA, default `/etc/netpulse-rke2/ca.crt` |
| `K8S_NODE` | node name; default `os.Hostname()` minus domain |
| `K8S_DISPLAY_NAME` | fleet-row display name (`board.hostname`); default = node name. Set when the node name collides with an existing host row (e.g. a facet row beside its physical host) |
| `K8S_KUBELET_URL` | fallback source, default `https://127.0.0.1:10250`; `none` disables |

Every `K8S_*` name above also honors its legacy `RKE2_*` spelling (new name
wins when both are set), so units deployed before the rename need no edit.

Managed clusters (EKS/GKE): run per node for the host `/proc` counters; as an
in-cluster pod the workload census and node object still work — only the
host-level system section describes the pod view instead.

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

## Install

Create the router in NetPulse as type `external` (see `deploy/` in the
repository README for why the API cannot do it), mint its agent token, then
on the node:

```console
sudo mkdir -m 0700 /etc/netpulse-rke2
sudo cp ca.crt token /etc/netpulse-rke2/          # 0600 files, root-owned
```

Download the `rke2_<version>_linux_<arch>.tar.gz` asset (plus its
`.sha256`) from the repository's releases, extract and install:

```console
tar xzf rke2_0.1.0_linux_amd64.tar.gz             # -> rke2-pusher
sudo install -m 0755 rke2-pusher /usr/local/bin/
```

`token` is a bound ServiceAccount token, minted with
`kubectl create token netpulse-pusher --duration 8760h`; calendar the
re-mint before it expires. The agent token lives in the `EnvironmentFile`
below, not in the unit.

## systemd

```ini
[Unit]
Description=NetPulse RKE2 node pusher
After=network-online.target rke2-server.service
Wants=network-online.target

[Service]
Environment=NETPULSE_SLUG=rke2-legion
Environment=NETPULSE_INTERVAL=60s
Environment=NETPULSE_CA_FILE=/etc/ssl/certs/ca-certificates.crt
Environment=RKE2_TOKEN_FILE=/etc/netpulse-rke2/token
Environment=RKE2_CA_FILE=/etc/netpulse-rke2/ca.crt
EnvironmentFile=/etc/netpulse-rke2/env      # NETPULSE_SERVER=... NETPULSE_TOKEN=... (0600)
ExecStart=/usr/local/bin/rke2-pusher
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
```

Declare the real interval: the server's freshness TTL is 3×interval.

## Upgrade

Replace the binary and restart; the payload shape is additive. The
ServiceAccount token is re-read from its file on every request and the
cluster CA is re-checked on mtime, so credential rotation is a file drop
with no restart.

## Compatibility

Validated on a single-node RKE2 `v1.36.6+rke2r1` (Ubuntu 26.04.1, containerd
2.3.7-k3s1, containerd socket at `/run/k3s/containerd/containerd.sock`).
K3s shares the apiserver, kubelet and `/proc` wire shapes this pusher reads
but is untested on K3s hardware so far. The pusher needs only the current
external-agent ingest contract (verified against NetPulse server 2.54.0).
`data.workloads` display waits for the core release that lands
[gnacho/netpulse#2227](https://github.com/gnacho/netpulse/issues/2227);
older servers ignore the section, so the row is fully functional without it.

## Validation history

- 2026-11-29, first deployment: single-node RKE2 `v1.36.6+rke2r1`,
  Ubuntu 26.04.1, containerd 2.3.7-k3s1, pushed to NetPulse 2.54.0 as the
  external agent-only row `rke2-legion` at a 60 s interval. 101 pods.
- Working: the row shows `status=online` with live uptime, CPU and memory;
  every cycle reports the same 101 workloads by stable pod UID; absence is
  honest — `temp` is absent because the board exposes no readable thermal
  zone, and CPU/rates are absent on the first cycle because no delta
  exists yet.
- Fallback proven live: during bring-up, before the ServiceAccount RBAC
  settled, the apiserver path degraded and the pusher logged
  `primary source degraded, consulting kubelet` while workloads kept
  flowing from kubelet `/pods` — 101 of them — and the row never aged out.
  Adding `nodes/stats` to the ClusterRole (the kubelet authorizes
  `/stats/summary` as a subresource) cleared the primary path; the journal
  has been warning-free since.
- Coexistence: the gFiber pusher runs on the same host; both rows stay
  fresh independently.
- Not yet verified on hardware: a full control-plane outage (the kubelet
  fallback was exercised live by an RBAC gap, not by an apiserver actually
  down; that outage shape is pinned by fixture tests only), K3s hosts, and
  multi-node clusters.
- Not implemented: client sections (no ARP/DHCP/FDB — pods and host
  neighbors are invisible), per-pod CPU/memory usage (the census carries
  count and state only), watch/informer streaming (the pusher polls per
  interval).
