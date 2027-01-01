# RouterOS pusher

External read-only agent for MikroTik RouterOS. It polls the router and sends the result to NetPulse through the signed external ingest endpoint.

RouterOS is a closed appliance OS, so the native NetPulse agent cannot run on it. This pusher runs on any machine that can reach the router API: the NetPulse host, a NAS, a small server or a container. Docker is not required.

## Coverage

- System identity and resource: CPU, memory, uptime, board, version.
- Ethernet ports: link state, traffic counters, error counters, negotiated speed and, when the module reports one, the SFP digital diagnosis (temperature, supply voltage, TX/RX power, vendor and part number).
- LLDP neighbors: local port, chassis id and name, management address, remote port and enabled capabilities.
- Own interface identities: the MAC of every interface the print lists (bridge, VLANs and one per port), so a neighbour that learns a port's address in its FDB reports it as the unit instead of as an unknown client that never goes offline (#1765). `lo`'s null MAC is dropped and nothing is added when the router answers no address.
- DHCP leases.
- ARP entries and stale state.
- Bridge forwarding database.
- Wireless stations: the registration table of both RouterOS 7 drivers (`/interface/wifi` and the legacy `/interface/wireless`), because with every port and radio in one bridge the FDB alone cannot tell a client joined to a radio from a wired one. Signal in dBm and band derived from the radio frequency. A device with no radios gets no wireless section at all.
- Temperature.
- Flash size.
- Firmware update state.
- WAN traffic rates, calculated from counter deltas between polls.
- WAN telemetry: the public address, gateway, protocol (pppoe/dhcp/static) and DNS servers of the uplink, detected from the active default route. This fills the connection panel and the topology Internet node.
- WAN latency and packet loss, measured from the router with `ping` against a target you configure (`ping_target`). Off unless set, like the native agent without a ping target.
- Internet health, when the router is the main one in NetPulse: the router pings the addresses set in NetPulse once a minute, repeats a round nobody answered after 10 seconds, and takes a traceroute every 6 hours and when an outage is confirmed. There is nothing to configure here. It needs the binary API and an API user whose group has the `test` policy.

The binary API is preferred. With `api_tls` enabled it connects over TLS to the api-ssl service (port 8729) and sends the login credentials only after the handshake has authenticated the router certificate. Without it the API speaks plaintext on port 8728, which keeps configurations written before TLS support existed working but sends the credentials in the clear: enable api-ssl on the router and set `api_tls` wherever those credentials would cross an untrusted link.

REST is a fallback for installations that only expose the web API; in that mode only system identity and resource are available, matching the old server fallback. REST is https only: an https failure is final, an `http://` REST host is a configuration error, and the pusher never retries over plaintext http with Basic authentication. Enable www-ssl on the router to use it.

The agent does not change router configuration, install firmware or perform upgrades.

## Configure

Add an object to the shared supervisor config's `integrations` array:

```json
{
  "type": "routeros",
  "slug": "mikrotik-core",
  "token": "REPLACE_WITH_AGENT_TOKEN",
  "interval": "30s",
  "host": "192.168.88.1",
  "user": "netpulse-readonly",
  "password": "REPLACE_WITH_ROUTEROS_PASSWORD",
  "api_tls": true,
  "cert_fp": "REPLACE_WITH_ROUTER_CERT_SHA256",
  "insecure": false,
  "ping_target": "1.1.1.1"
}
```

TLS trust settings for the router connection (api-ssl and https REST):

| Field | Meaning |
|---|---|
| `api_tls` | `true` dials the binary API over TLS. The port is 8729; a port written in `host` is only used for REST. Without it the API is plaintext on 8728 |
| `cert_fp` | Comma-separated SHA-256 fingerprints (64 hex chars) of acceptable router certificates. A TLS connection is accepted only when the router's leaf certificate hashes to one of them, so self-signed certificates work without hostname verification |
| `ca_cert` | PEM file with the CA that signed the router certificate, verified through standard x509 verification |
| `insecure` | `true` skips TLS verification: the connection is encrypted but unauthenticated. Only used when no pin or CA is configured |

`cert_fp` and `ca_cert` are mutually exclusive. With none of them, TLS connections use the system trust roots, which fails closed for the self-signed certificates RouterOS usually presents: express trust with a pin, a CA, or explicitly with `insecure`. Credentials are only sent after the TLS handshake succeeded, so a pin or verification failure never transmits them.

Derive the router certificate fingerprint with:

```sh
openssl s_client -connect <host>:8729 </dev/null 2>/dev/null \
  | openssl x509 -outform DER | sha256sum
```

Or run the pusher on its own with these environment variables:

| Variable | Required | Meaning |
|---|---|---|
| `ROUTEROS_HOST` | yes | Router host or REST base URL, for example `192.168.88.1` or `https://192.168.88.1:8443`. A plaintext `http://` REST URL is rejected |
| `ROUTEROS_USER` | yes | RouterOS API user whose group has the `read`, `api` and `test` policies; without `test` the router refuses to ping |
| `ROUTEROS_PASS` | yes | Password for that user |
| `ROUTEROS_API_TLS` | no | `1` dials the binary API over TLS (api-ssl, port 8729 by default) |
| `ROUTEROS_CERT_FP` | no | SHA-256 fingerprint(s) of the router certificate, comma separated; alternative to `ROUTEROS_CA_CERT` |
| `ROUTEROS_CA_CERT` | no | PEM file with the CA that signed the router certificate |
| `ROUTEROS_INSECURE` | no | `1` skips TLS verification when no pin or CA is configured; the connection stays encrypted but unauthenticated |
| `ROUTEROS_PING_TARGET` | no | Address to ping from the router to measure WAN latency and packet loss; empty disables the ping |
| `NETPULSE_SERVER` | yes | NetPulse base URL, for example `https://netpulse.example:3000` |
| `NETPULSE_TOKEN` | yes | Agent token for the external router |
| `NETPULSE_SLUG` | yes | Router slug in NetPulse |
| `NETPULSE_SERVER_FP` | if https | SHA-256 SPKI pin for NetPulse's self-signed certificate or a certificate name mismatch; comma-separated during key rotation |
| `NETPULSE_CA_FILE` | no | PEM CA bundle for a private CA with a certificate name matching the URL; alternative to `NETPULSE_SERVER_FP` |
| `NETPULSE_INTERVAL` | no | Poll interval as a Go duration, default `30s` |

An https NetPulse is validated by pinning the server's public key, the same way the native agent does it, because the certificate NetPulse generates is self-signed and issued for `127.0.0.1`: verifying it against a LAN address can never pass. Alternatively, use `NETPULSE_CA_FILE` for a private CA when its certificate name matches the URL. These settings are mutually exclusive. `ROUTEROS_INSECURE` only covers the connection to the router, never the connection to NetPulse. Derive the pin with:

```sh
openssl s_client -connect <host>:<port> </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
```

Create the router in NetPulse with type `external`, then create or rotate its token with an authenticated `POST /api/agents` and body `{"slug":"<slug>"}`. The response contains the token. Rotating the token invalidates the previous one.

The token is a secret. Keep it out of the repository, tickets, logs and shell history.

The same supervisor can run RouterOS and Bbox entries. Keep the JSON config
readable only by its service account; it contains router passwords and agent
tokens. Install the one shared unit from
[`../deploy/netpulse-integrations.service`](../deploy/netpulse-integrations.service).

```sh
go build -trimpath -o netpulse-integrations ./cmd/integrations-supervisor
```

## Run with systemd

```ini
[Unit]
Description=NetPulse RouterOS pusher
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=netpulse
EnvironmentFile=/etc/netpulse-routeros.env
ExecStart=/usr/local/bin/routeros-pusher
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

The environment file contains the router password and the agent token. Restrict it to the service user:

```sh
chmod 600 /etc/netpulse-routeros.env
```

## Verify

```sh
go test ./...
go vet ./...
gofmt -l .
```

Logs go to stderr through `slog`. Successful cycles log `integration pushed` with vendor and slug. A failed poll or push logs the error and retries on the next cycle. When the binary API fails but REST succeeds, a warning records the API error, including the failed query when one caused it, before the reduced payload is pushed.

## Notes

- The first poll has no previous counters, so WAN rates are zero until the second cycle.
- The negotiated rate is only in `/interface/ethernet/monitor`, never in a `print`: `/interface/print` gives the counters and `/interface/ethernet/print` gives the configuration and the error counters, and neither carries a rate. Monitor takes the port by row identity (`=.id=*4`) and must be asked with `=once=` **as a parameter**: sent as the bare CLI word the router treats the call as continuous and streams one row per second without ever closing the sentence, which wedges the session. One call per port; a five-port CRS305 completes the whole poll in about 300 ms.
- A module without a digital diagnosis reports presence, vendor and part number but no temperature or power words at all (measured on a Cisco 10G copper DAC). `probe.SfpInfo` cannot tell a zero from "no reading" and the port panel prints temperature and both power levels unconditionally, so such a boca carries no `sfp` section instead of a fabricated 0 °C / -0.0 dBm.
- RouterOS has no `/interface/lldp` menu: v7 keeps LLDP under `/ip/neighbor`, and the read-only `/ip/neighbor/lldp` table with the full TLVs arrived in 7.23. Older or smaller builds trap for it, which the payload reports as `available: false` (this device cannot tell me) rather than as an honest empty neighbor list. Capability names are mapped onto the vocabulary the agent path already uses (`Bridge`, `Router`, `Wlan`, `Station`).
- RouterOS frames a word longer than 63 bytes with a `0x80`-prefixed two-byte length (then `0xC0`, `0xE0`, `0xF0`+4). A client that decodes a `0x40` tier instead consumes one content byte as a length, then waits for the absurd number of bytes that follows: the router looks completely silent, and menus whose rows carry long words - `/interface/ethernet/print`, `/ip/neighbor/print` - appear to never answer. Interface rows do contain words above 63 bytes (the `advertise=` and `supported=` lists), so check the framing of any diagnostic client before concluding the device is stuck.
- If the binary API is disabled and REST is available over https, coverage drops to system data. Enable the api-ssl service for full coverage over TLS.
- The plaintext API on 8728 keeps working for configurations without `api_tls`, but the login credentials travel in the clear on that link.
- WAN telemetry is detected from the active default route (`/ip/route`, falling back to `/routing/route`), not configured: a router without a default route (an AP, a switch) reports no WAN section. The gateway doubles as the "default route" the topology Internet node shows.
- Latency and packet loss come from one `/ping` with `count=3` per poll, run only when `ping_target` is set. Packet loss is read from the `packet-loss` summary; latency prefers `avg-rtt` and falls back to the mean of the per-reply `time` values. RouterOS 7 writes times as `9ms228us`, older versions as `9ms`; an unreadable value is reported as unavailable rather than a fabricated zero.
- Internet health rounds wait in memory until a push delivers them. A round that could not be measured, because the router API was unreachable or refused the ping, is dropped and logged: it is not an Internet outage.
- The DNS resolver checks of Internet health are not available. RouterOS answers `/resolve` from its own cache, even when a server is named, so the result would not describe that resolver.
- The pusher does not use the OpenWrt agent self-upgrade path. Update it with your package manager or by replacing the binary.
