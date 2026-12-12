# UniFi controller pusher

The UniFi poller runs under the shared integrations supervisor. It polls a
self-hosted UniFi Network controller read-only and sends snapshots through
NetPulse's existing signed external-agent endpoint. It does not run in the
NetPulse server and never changes controller settings.

Supported: UniFi OS consoles (UDM, UDM Pro, UNVR, and similar) and classic
standalone controllers. Cloud (ui.com) accounts are not supported: the poller
only speaks to a controller reachable on the local network.

## What it reads

Only two endpoints of one site, plus the login:

- `POST /api/auth/login` (UniFi OS, with the `/proxy/network` prefix) or
  `POST /api/login` (standalone) for the session.
- `GET /api/s/<site>/stat/device`: gateways, switches and access points, with
  their ports and uplinks.
- `GET /api/s/<site>/stat/sta`: wired and wireless clients.

## Payload mapping

| Controller data | NetPulse push field | Notes |
| --- | --- | --- |
| Switch `port_table` | `fdb.ports` | One port per mouth with id `<switchMAC>-p<idx>`, label, up state and negotiated speed. |
| Wired client `sw_mac` + `sw_port` | `fdb.macs` | The client is attached to the port it is seen on. |
| Device `uplink` | `fdb.macs` | Each switch and AP is attached to a port of its parent, so the topology hangs together without LLDP. |
| Wireless client radio + signal | `wireless.clients` | Signal in dBm (falls back to `rssi` when absent), band mapped from the radio name (`na` to 5 GHz, `6e` to 6 GHz, otherwise 2.4 GHz). |
| Client and device IP addresses | `arp` | MAC to latest known IP. |
| Client `name`, then `hostname` | `dhcp.reservations` | The alias set in the controller wins over the hostname the client announced. Blank values and a name that is only the MAC are skipped, so an unnamed client still shows as its MAC. An internationalised hostname is forwarded exactly as the controller reports it, A label included. |
| Switch and AP `name` | `dhcp.reservations` | Names the device wherever it appears in the device list. An unnamed device stays unnamed. |
| Gateway `wan1`/`wan2` rates | `system.rxBps`, `system.txBps`, `system.latencyMs` | The active WAN (WAN1, or WAN2 when WAN1 is down). Rates are converted from bytes per second to bits per second, and a missing reading stays absent. |
| Port `rx_bytes`/`tx_bytes` and rates | `fdb.ports` | Gateway ports are emitted too, because switch uplinks point at them and the WAN port carries the internet traffic. The WAN port of a gateway is labelled `WAN` when the controller only gives it a generic `Port N`. |
| Client traffic counters | `clientBw` | Cumulative bytes per client. Download is what the controller sends to the client, the same convention every other traffic source in NetPulse uses, so the server does the deltas between pushes. Clients with no counters are not emitted. |
| Gateway device | `system.board`, `system.sysinfo.uptime`, `system.bridgeMac` | Uptime and identity of the gateway. |
| Device `system-stats`, `sys_stats` | `system.cpu`, `system.sysinfo.memory` | CPU percentage and memory bytes of the unit that the system section describes. Read on a gateway and, on a site with no UniFi gateway, on the single access point. Temperature is never sent: the block only says whether the unit has a sensor. |

Names are sent as static reservations (a name pinned to a MAC, no address)
because the server uses those for hosts without a lease. Reading them from a
dhcp lease would claim this poller is the DHCP server, so no leases are sent.
The server still prefers a hostname from a real lease elsewhere on the network,
and a name set by hand in NetPulse overrides both.

Everything else in the shared payload (DHCP leases, per-interface `netIf`
counters, VLANs, LLDP, roaming) has no verified match in this read-only
surface and is not emitted. Traffic counters travel on the ports and on
`clientBw` instead, so `netIf` stays empty and the server does not list the
same interfaces a second time.

## Configuration

Supervisor JSON entry (same fields as RouterOS plus the optional site):

```json
{
  "type": "unifi",
  "slug": "rack-controller",
  "token": "REPLACE_WITH_NETPULSE_AGENT_TOKEN",
  "interval": "60s",
  "host": "192.168.1.2:8443",
  "user": "netpulse-reader",
  "password": "REPLACE_WITH_CONTROLLER_PASSWORD",
  "insecure": true,
  "site": "default"
}
```

Standalone binary environment:

| Variable | Meaning |
| --- | --- |
| `UNIFI_HOST` | Controller base URL, or host[:port]. A URL or an explicit port is used as given. A bare host tries the console port 443 first and falls back to the standalone controller port 8443. Required. |
| `UNIFI_USER` | Local controller user with read access. Required. |
| `UNIFI_PASS` | Password for that user. Required. |
| `UNIFI_SITE` | Site name. Defaults to `default`. |
| `UNIFI_INSECURE` | `1` to accept the controller self-signed certificate. Controllers usually ship one, so this is normally `1`. |

Create a dedicated read-only account on the controller for the poller instead
of reusing the admin account. The account must have two-factor authentication
disabled: local accounts with 2FA/TOTP enabled cannot log in through the
controller API the poller uses. This is a known limitation of the API, and the
poller has no workaround for it.

## Limits

- UniFi OS consoles answer on 443, standalone controllers on 8443. A bare host
  in the configuration tries both, in that order, so one address works for
  either install. Setting the URL with its port skips the guess.
- Some UniFi OS builds accept the login on `/api/auth/login` but only serve the
  site API under `/proxy/network`. The site queries retry the other prefix once
  before failing, so that pair works too (#63).
- Authentication failures are terminal: rejected credentials (401/403 on the
  login or on the site queries) log an alert and pause the poller instead of
  retrying the login every cycle, which keeps a wrong password from
  hammering the controller's brute-force protection. The pause starts at 5
  minutes and doubles up to 1 hour; a good poll resets it, so a console that
  is updating or rebooting is picked up again without a restart. One attempt
  posts to up to three login paths, so this lowers the number of failed
  logins rather than guaranteeing a lockout cannot trip. The credentials are
  read once at start: after changing them, restart the service.
- A login counts as rejected only when every endpoint answered: a 401 next to
  a timeout, a 5xx or a 429 on another endpoint is retried every cycle like a
  network error, without the alert. The trade-off: a wrong password while the
  real login path keeps timing out is retried at the poll interval until that
  path answers again and the rejection becomes terminal. Transient network
  errors keep being retried every cycle.
- HTTPS to the NetPulse server needs the supervisor config to carry
  `server_fp` (SPKI SHA-256 pin) or `ca_file`, either one alone, never both.
  Plain HTTP works without either.
- Read-only by design: no adoption, no configuration, no firmware actions, and
  no cloud access.
- The system section describes one unit: the gateway when the site has one,
  otherwise the only access point. A site with several APs and no UniFi
  gateway reports no system metrics, because picking one AP would present an
  arbitrary unit as the site (#91).

Forwarded names also feed NetPulse’s existing device-type inference, so previously unnamed clients may receive a different inferred type. Manual type overrides retain their existing precedence.
