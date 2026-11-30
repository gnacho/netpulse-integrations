# TP-Link Deco integration

Pushes the state of a TP-Link Deco mesh (any model that exposes the built-in
web-portal API) to NetPulse. The poller talks to the router's local HTTPS
management interface — the same one the web UI uses — and is **read-only**:
it only performs the login handshake and a handful of read calls, and never
issues a configuration change.

## How it works

Each poll logs in fresh (the device drops idle sessions, so holding a cookie
across cycles is more fragile than a six-request handshake) and then reads
five sections:

| Deco endpoint         | Area / form          | Feeds the payload                          | Required |
|-----------------------|----------------------|--------------------------------------------|----------|
| Mesh inventory        | `device/device_list` | system identity, backhaul, own-BSSID set   | yes      |
| Connected LAN clients | `client/client_list` (per unit) | ARP, DHCP leases, per-client signal/band | no       |
| Wi-Fi SSID profiles   | `wireless/wlan`      | radio names, channels, client counts       | no       |
| Uplink                | `network/wan_ipv4`   | WAN proto / IP / gateway / DNS             | no       |
| CPU / memory          | `network/performance`| system vitals (see below)                  | no       |

Only the mesh inventory is required: without it there is nothing to identify
the router. The other four degrade gracefully — if the firmware rejects one
(that build refuses the call, or returns an error code) that section simply is
not populated and the rest of the poll still succeeds.

### Connected LAN clients (per-unit, not the mesh-wide table)

The mesh-wide `client/client_list` (the `device_mac: "default"` call) is the
Deco's DHCP table: it retains every device that has ever taken a lease, with
its cached IP intact, including ones that are long gone from the network.
Using it as "who is connected right now" resurrects stale devices as live
hosts (an old laptop that roamed in months ago shows up as a client with an IP
in ARP and the DHCP lease list).

So the poller does not use that table as the source of truth. It asks each
unit in the mesh — discovered from `device/device_list` — for its own current
client list (the `device_mac` scoped to that unit's MAC) and combines the
answers, de-duplicating by MAC (an online entry wins over an offline one). That
yields only the clients each radio actually has attached right now. If a
firmware rejects the scoped query for every unit, the poller falls back to the
mesh-wide list so it still reports clients. As a final guard, only clients the
Deco reports as `online` are emitted into ARP, the DHCP lease list or the
wireless client set — an offline entry never reaches the payload.

### Vitals (CPU and memory)

`network/performance` is the only vitals source the web portal exposes, and
it answers for the whole mesh: the CPU and memory utilisation are reported
as 0–1 fractions (`"cpu_usage": "0.31"`) and per-unit queries return the
same mesh-wide values. The poller maps the CPU fraction straight to the
payload's percentage. For memory the contract carries byte counts, so the
fraction is encoded as `total = 100`, `used = fraction`,
`available = 100 − fraction`: NetPulse's `memUsagePct()` then recovers
exactly the percentage the Deco UI shows (the displayed byte magnitudes are
nominal, the percentage is the real measurement).

### Login handshake

Deco does not use cookies or a bearer token. It is a small custom protocol
built on top of three crypto primitives the web UI ships in its JavaScript:

1. `POST /?code=7&asyn=1` returns HTTP 401 with a CRLF body whose line 4 is a
   per-session key and line 5 a 344-character substitution alphabet.
2. `POST /?code=16&asyn=0` with body `enable` turns on the "GDPR" encryption
   layer.
3. `POST /?code=16&asyn=0` with body `get` returns the router's RSA-1024
   public key (exponent, modulus) and an anti-replay counter.
4. The login id is computed as a substitution cipher
   `su_encrypt(key, MD5(password), alphabet)` — the same `$.su.encrypt` the
   browser runs.
5. `POST /?code=7&asyn=0&id=<id>` with the RSA-encrypted password performs the
   credential check. A wrong password is rejected here and reported as a
   terminal `AuthenticationError` so the supervisor stops instead of feeding
   the device's failed-login counter.
6. `POST /?code=16&asyn=0&id=<id>` with `set <RSA("k=<16>&i=<16>")>` installs
   a session AES-128 key/iv the poller generated.

From then on every `/admin/<area>?form=<form>` call is
`sign=<RSA chunks of k/i/seq> & data=<AES-CBC(JSON)>`, and the reply body is
`base64(AES(JSON))` under the same key. The `sign` field is the RSA
encryption of `k=<key>&i=<iv>&s=<seq+len(data)>` split into 53-character
chunks, which is the anti-replay mechanism the firmware enforces.

### Signal levels

Deco only exposes a four-bar signal level (`0`–`3`) per band, not a true RSSI.
The integration maps those bars to representative dBm midpoints
(3 → -50, 2 → -60, 1 → -70, 0 → -80) so NetPulse can order and display them.
Treat the numbers as "strong / fair / weak", not as a measurement.

### What is deliberately not sent

- The Wi-Fi passphrase. The `wlan` sections return the base64-encoded
  password, but no Go struct declares that field, so it can never reach the
  payload, the logs or the server.
- WAN throughput. An exhaustive scan of the portal's endpoints found no byte
  counters anywhere (the `network/internet` call reports dial status only),
  so the payload's per-second RX/TX fields stay null: NetPulse shows no
  traffic graph for a Deco.
- Per-unit vitals and the firmware-upgrade state. The firmware answers
  CPU/memory for the mesh as a whole and refuses `firmware_status` outright,
  so the poller does not request them.

## Building

The standalone pusher — the binary the `deco/v*` release tags publish for
amd64 and arm64 — is built from `deco/cmd/deco-pusher`:

```sh
go build -trimpath -o deco-pusher ./deco/cmd/deco-pusher
```

It runs anywhere that can reach the Deco: a container, a systemd unit, a
Raspberry Pi, or the NetPulse host. Deco is additionally wired into the
shared supervisor as `type: "deco"`, which is built separately from
`./cmd/integrations-supervisor` if you run pollers under it.

## Configuration (standalone pusher)

All settings come from the environment; see `config.example.json` for the
full set. The Deco-specific variables are:

| Variable        | Meaning                                            | Default  |
|-----------------|----------------------------------------------------|----------|
| `DECO_HOST`     | Hostname or IP of the Deco (e.g. `deco.lan`)       | required |
| `DECO_PASSWORD` | Password of the Deco web UI (the admin password)   | required |
| `DECO_INSECURE` | `0` to keep TLS verification on behind a trusted CA | `true`   |

The shared pusher variables (`NETPULSE_SERVER`, `NETPULSE_TOKEN`,
`NETPULSE_SLUG`, `NETPULSE_INTERVAL`, `NETPULSE_SERVER_FP` or
`NETPULSE_CA_FILE`) are read by the common `pusher` package.

## Running in Docker

A multi-arch image is built from [`Dockerfile`](Dockerfile) and published to
GitHub Container Registry as
`ghcr.io/connorkirkpatrick/deco-pusher`. The `dev` tag tracks the latest
build from `main`, `<version>` tags track releases, and `sha-<sha>` pins an
exact commit. It runs the same standalone pusher as above, so the container
needs no ports and no volumes — only network reachability to the Deco and to
the NetPulse server.

Run one container per Deco mesh, from a host on the Deco's LAN:

```sh
docker run --rm --name netpulse-deco \
  -e DECO_HOST=deco.lan \
  -e DECO_PASSWORD='change-me' \
  -e NETPULSE_SERVER=https://netpulse.example.com \
  -e NETPULSE_TOKEN='change-me' \
  -e NETPULSE_SLUG=living-room-deco \
  ghcr.io/connorkirkpatrick/deco-pusher:dev
```

The Deco serves a self-signed certificate, so TLS verification is skipped by
default; set `DECO_INSECURE=0` only if you have trusted that certificate.
To build the image locally instead of pulling it, run from the repository
root (the module root must be the build context):

```sh
docker build -t netpulse-deco-agent:latest -f deco/Dockerfile .
```

## Running under the supervisor

```json
{
  "type": "deco",
  "host": "deco.lan",
  "password": "change-me",
  "insecure": true
}
```

The supervisor reads the router's state on the configured interval and pushes
it to NetPulse. `host` and `password` are required. Set `insecure: true`
unless you have installed the Deco's self-signed certificate into your trust
store: the Deco connection itself does not accept a custom CA file, so
skipping verification is the usual way to use a stock Deco.
