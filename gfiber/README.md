# gfiber - Google Fiber portal pusher

Read-only external pusher for Google Fiber (gfiber.com) accounts whose
management plane is the vendor portal. There is no local router API to reach:
the poller replays the dashboard's own JSON RPCs with a browser session and
maps the result to `probe.PayloadData`.

## What it pushes (first slice)

| NetPulse field | portal source |
|---|---|
| `data.system.sysinfo.uptime` | `now − basicRouterInfo.routerBasic.lastRebootTimeMs` (getnetworkoverview) |
| `data.system.firmwareAvailable` | `"update-in-progress"` while `routerBasic.firmwareUpdateInProgress` is true |
| `data.system.board.model` | `networkBoxInfo.model` (getaccountpreloaddata) |

Alerts (`getallalerts`) are polled every cycle and logged when non-empty;
portal health states (GREEN/YELLOW/RED) and the device census have no neutral
contract field yet and are deliberately **not** pushed - see the contract
proposal notes in this repo's issue tracker.

## Authentication

The portal RPCs are guarded by a pair of HttpOnly `__session__N` cookies
scoped to `/account`, issued by the Auth0 login. Google-identity accounts
have no portal password: login is a one-time code by e-mail, so the session
is refreshed by a human ritual, not a token grant. `GFIBER_COOKIE_FILE` is a
0600 file holding the raw `Cookie` header (`__session__0=...; __session__1=...`),
re-read on every poll; a refresh by any helper (browser extension, script) is
picked up without restarting the pusher. A `401` means the session expired;
with autoheal configured (next section) the pusher fixes it itself, and the
manual ritual is only the fallback.

Secret hygiene: the portal ships the account PIN and both Wi-Fi passwords in
these responses; they stay inside the client and are never pushed.

## Session autoheal (proven operating model, drill GREEN 2026-11-28)

A `401`/`403` no longer requires the human ritual: on a dead session the
pusher re-mints its own one entirely headlessly -

1. walks the Auth0 login for `GFIBER_ACCOUNT_EMAIL` and requests the e-mailed
   one-time code (Auth0 has never gated this POST with a JS challenge);
2. fetches the code straight from Gmail via the OAuth refresh token in
   `GFIBER_GOOGLE_FILE` (`{client_id, client_secret, refresh_token}`, 0600),
   querying `from:account.gfiber.com "one-time"` **including spam+trash** -
   gFiber sends the mail (not Auth0) and mailbox filters may trash it;
3. completes the walk, rewrites `GFIBER_COOKIE_FILE`, and appends an
   `autoheal` row to `GFIBER_AUTOHEAL_LEDGER` (watchdog-CRLF CSV).

Measured in production: dead → fresh session in 4 m 42 s (jar-kill drill);
healthy steady-state heals land in ~10 s. A `GFIBER_REMINT_MIN_INTERVAL`
(default 30 m) guard stops re-mint loops; two consecutive failures stand the
healer down with a logged reason and leave the alarm path to the watchdog.
Optional overrides: `GFIBER_GMAIL_QUERY`, `GFIBER_LOGIN_URL`.

### The Gmail grant (`GFIBER_GOOGLE_FILE`)

Two properties of that refresh token are worth knowing before trusting
autoheal across a long unattended stretch:

- Scope: it is a `gmail.readonly` grant, which reads the WHOLE mailbox as
  the user. The `from:account.gfiber.com` query narrows the read, the
  grant does not.
- Expiry: Google expires refresh tokens of external OAuth clients whose
  consent screen is in *Testing* after 7 days ("Refresh token
  expiration", Google's OAuth2 doc). In that state the mail leg needs a
  fresh consent weekly: the healer fails twice, stands down, and the
  manual ritual resumes. A client whose consent screen is *In production*
  has no such 7-day expiry.

## Configuration (environment)

| Var | Meaning |
|---|---|
| `NETPULSE_SERVER` `NETPULSE_TOKEN` `NETPULSE_SLUG` `NETPULSE_INTERVAL` | shared delivery client (interval e.g. `5m`) |
| `NETPULSE_SERVER_FP` / `NETPULSE_CA_FILE` | self-signed / private-CA servers |
| `GFIBER_COOKIE_FILE` | **required**: session cookie header file, 0600 |
| `GFIBER_BASE_URL` | optional override (default `https://gfiber.com/account/api`) |
| `GFIBER_ROUTER_MAC` | gateway bridge MAC (gateway row identity); census rows whose upstream is this MAC are router-direct |
| `GFIBER_EXTENDER_CLIENTS` | static wiring map `slug=MAC,MAC;slug=MAC`; fallback/override only - the router-local census rules while it answers |
| `GFIBER_CENSUS_URL` | router LAN management root for the client census (default `https://192.168.1.1`; `none` disables - pure-cloud model, static map rules) |

## Client→unit attribution (router-local census)

The cloud census never says WHICH mesh unit carries a client. The
gateway's own bus does: `data_repo.webinfo.get_topology` over `/ubus`
answers one row per associated client with an `upstreamId` (wired rows
included - behind a transparent dumb switch the upstream names the
unit's LAN segment). The pusher logs into the bus anonymously (LAN
policy, no router password), pulls the census every cycle, and rules
extender attribution from it: unit rows push their full census client
set (FDB + band hints + per-station RSSI/SSID map); the gateway FDB
moves only WIRED behind-unit MACs to `ext-<unit>` ports (named dist
nodes). A dead or disabled bus silently reverts to the static map -
the cloud push never depends on it. A mapped client MISSING from the
census (device off) is visible absence: free liveness signal.

## WAN truth & jack link speed (same anonymous session)

The portal Internet section's numbers - public WAN IPv4/IPv6 and the fiber
jack's identity and PLAN caps - ride the box bus and the cloud portal,
WITHOUT a router password: `data_repo.webinfo.devices` names the `wan`
interface and its addresses, and `network.topology` carries each unit's
per-interface media and speed (the router's own ETHER row, joined by the
router address). The privileged `network.interface dump` the SPA itself
uses stays denied to the anonymous session (-32002) - the two webinfo
objects are the granted lane, and all three reads share ONE session mint
per cycle (the bus 500s under probe bursts).

The published v6 is the first GLOBAL address of the wan object - ULA,
link-local, loopback and unspecified are skipped, any `/prefix` is
stripped, and a deprecated address is only a fallback (the native agent's
`globalIPv6()` semantics, #2275). It rides `data.wan.ipv6` (omitempty:
absent when the ISP offers none, never an invented ""); v4 rides
`data.wan.{ip,device}` (the server's overview publicIp).

The gateway's ETHER rows ride `data.fdb.ports` (`up` + `speed` in agent
format), labelled per the BOARD MODEL decoded from the preload RPC:

- **GRBE331C (Wi-Fi 7 gateway):** the box hides its WAN interface on the
  anonymous bus (t_5e0aa78a), so every row is labelled "LAN bridge" with
  its negotiated speed, and `wan.port` stays an empty unknown. The jack's
  truth comes from the cloud `getonttopology` RPC instead: a `fiber-jack`
  port-list entry ("Fiber Jack · GOXP330C · plan 8 Gbps/8 Gbps · GREEN")
  describing the SERVICE COMPONENT - `up` is always true and the
  component status rides the label, so an ISP outage never renders the
  jack as a down link. Plan caps are never presented as a negotiated link.
- **Every other model (and an unknown one, when the preload failed):**
  the pre-0.6.0 heuristic stands - exactly one up interface IS the WAN
  jack, labelled "WAN" with `wan.port` set, down rows keep their ifname
  labels. The old behavior is the safe default, never a new claim.

Any WAN probe failure omits both sections (nil = no new data), never a
false "down".

## Mesh row-up: per-unit ports/BSSIDs, gateway radios, free decodes

The same `network.topology` answer covers the WHOLE mesh (keys are unit
MACs on fw 1.1.6): the gateway and both extender rows decorate with
per-unit `fdb.ports`, `wireless.ownBssids` (radio vaps report
`WLAN2G/5G/6G`) and `system.ifaceMacs` - zero extra RPCs. A second call,
`data_repo.webinfo.wireless`, fills the gateway row's `wireless.radios`
(enabled+up bands, client counts from the census); band SSIDs (primary vs
guest) and per-radio up state have no contract slot, so the full table is
journalled (`gfiber: box radios …`). Free decodes on the census already
made: per-client global IPv6 (the v6-only population is journalled as
`clients_v6only`; v6 stays out of the gateway ARP map until `Device.IP`
gets a contract slot), and device
`type`, PHY-rate→Wi-Fi-generation and association epoch are summarised
each cycle (`gfiber: census free decodes types=… wifi_generations=…
clients_v6=… clients_v6only=…`) pending contract slots. See `ATLAS.md` §4 for the named
upstream proposals.

## Build & test

```console
go build -trimpath -o gfiber-pusher ./gfiber/cmd/gfiber-pusher
go test ./gfiber/...
```

Tests run against recorded portal fixtures in `testdata/` (personal data
scrubbed: SSIDs, keys, account id replaced with sentinels).
