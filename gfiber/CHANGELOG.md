# Changelog - gfiber

## 0.6.0

- **Jack misattribution retired (t_5e0aa78a).** The Wi-Fi 7 gateway
  (GRBE331C fw 1.1.6 + GOXP330C jack) does not expose its WAN interface on
  the anonymous bus - the single ETHER row is the LAN bridge. The old
  "exactly one up interface = the fiber jack" heuristic (true on the
  pre-Wi-Fi-7 router) labelled that LAN port "WAN @ 2.5 Gbps", a claim the
  chairman's 8276/8501 Mbps router speedtest disproves. On the Wi-Fi 7
  gateway the row is now labelled honestly ("LAN bridge", negotiated speed
  kept) and `wan.port` stays an empty unknown. The relabel is GATED on the
  board model decoded from the preload RPC (`GRBE331C`): pre-Wi-Fi-7
  gateways keep the old heuristic (their WAN really was a 2.5G port), and
  an unknown model (preload failure this cycle) defaults to the heuristic
  too - the old behavior is the safe default, never a new claim
  (review round 2026-12-13).
- **Fiber Jack panel truth added.** New cloud RPC `getonttopology` (batched
  with the other portal calls, best-effort) supplies the jack's identity and
  PLAN caps; the gateway row's port list gains a `fiber-jack` entry
  ("Fiber Jack · GOXP330C · plan 8 Gbps/8 Gbps · GREEN"). The entry
  describes a service component, not a link: `up` is always true and the
  component status rides the label, so an ISP outage never renders the jack
  as a down link. The plan chunk renders only when BOTH caps are present
  (never "plan /8 Gbps"). Plan caps are never presented as a negotiated
  link - the jack-router 10GbE attachment is spec, not a readable
  measurement (Speed stays empty; the server-computed summary-card plan
  field is not forced).
- **WAN IPv6 emitted (netpulse#2226).** The contract's `wan.ipv6` slot
  landed 2026-12-02 (#2274 contract, #2276 agent); the pusher already
  decoded the box's addresses each cycle and `applyWan` now maps the
  selected global onto `Wan.IPv6` (omitempty keeps the field absent when
  the ISP offers none). Selection mirrors the native agent's
  `globalIPv6()` (#2275, review round 2026-12-13): first GLOBAL address,
  skipping ULA/fe80/loopback/unspecified, `/prefix` stripped, deprecated
  (`preferred` 0 or false) only as a fallback - the array order the box
  returns is never trusted blindly. `github.com/gnacho/netpulse/agent`
  bumped to the #2276 commit (v1.5.8-0.20261202152122-37999277fe63).
- Journal: `gfiber: fiber jack panel` line per cycle (no serial - hardware
  identity noise); the `jack` field is model-gated like the labels:
  "link not exposed on anon bus" on GRBE331C, the heuristic jack name on
  every other model.

## 0.5.0

- The mesh row-up (atlas batch 2): `network.topology` is now decoded for
  ALL units (keys are unit MACs on fw 1.1.6), so the gateway and both
  extender rows carry per-unit `fdb.ports` (ETHER jacks, negotiated
  speeds), `wireless.ownBssids` (radio vaps) and `system.ifaceMacs` -
  still one bus call, no extra fleet rows.
- `data_repo.webinfo.wireless` over the same session fills the gateway
  row's `wireless.radios`: enabled+up bands with census-derived client
  counts. SSID/up/guest state has no contract slot (see ATLAS §4), so
  every radio is journalled (`gfiber: box radios`).
- Free decodes on the census we already read: per-client global IPv6 is
  decoded and the v6-only population journalled; device `type` taxonomy,
  PHY-rate→Wi-Fi-generation and association epoch are decoded and
  summarised each cycle (`gfiber: census free decodes …`) pending contract
  slots (category, protocol, uptime - named in ATLAS §4, not faked).
- Review round (gnacho/netpulse-integrations#98): the census v6-only gap
  is journalled (`clients_v6only`) instead of pushed into the gateway ARP -
  the server assigns `Device.IP` straight from that map with no To4 guard
  and IPv6 has no contract slot yet; the Gmail grant's mailbox-wide read
  scope and the Testing-mode 7-day refresh-token expiry are documented in
  the README.

## 0.4.0

- WAN truth on the gateway row: public IPv4 (`data.wan.ip`, the server's
  overview publicIp) plus the fiber jack's negotiated link speed
  (labelled `data.fdb.ports` entry, agent speed format - `eth2 "WAN"
  "2.5 Gbps"`), read from `data_repo.webinfo.devices` + `network.topology`
  over the ANONYMOUS bus session - no router password (the privileged
  `network.interface dump` the SPA uses stays denied). All three bus
  reads share one session mint per cycle; any WAN probe failure omits
  the sections rather than faking a down.
- WAN IPv6 is journalled each cycle (`gfiber: box WAN …`); the contract
  has no WAN IPv6 field yet - proposed upstream.

## 0.3.0

- Router-local client census: `data_repo.webinfo.get_topology` over
  `/ubus` with an anonymous session names each client's `upstreamId`, so
  client→unit attribution comes from the router itself; the static
  `GFIBER_EXTENDER_CLIENTS` map is the fallback (see README).

## 0.2.0

- Mesh extenders are modeled as fleet rows (slug `gfiber-<nickname>`), with
  the operator's physical-wiring map `GFIBER_EXTENDER_CLIENTS` attributing
  wired clients to the unit they ride behind.
- Cookie write-back: `Set-Cookie` on 2xx responses is persisted to the
  session file (temp+rename, 0600); a 401 never overwrites the jar.
- Session ping: the portal's JSON RPCs carry no `Set-Cookie` at all (live
  measurement) - only the SPA document re-mints the `__session__` pair with
  a fresh 24 h Max-Age on every load. The poller now HEADs that document
  once per cycle (`GFIBER_SESSION_PING_URL`, default
  `https://gfiber.com/account`, `none` disables) and persists the rotation,
  so a pure-RPC client slides its session instead of dying at the original
  24 h mint.
- The session file is read tolerantly: raw Cookie header value or a curl
  `-c` Netscape rewrite both parse; write-back always emits the raw form.

## 0.1.0

- First release: read-only gFiber portal pusher.
- Polls `getnetworkoverview`, `getaccountpreloaddata` and `getallalerts`
  from the dashboard RPC gateway with a browser session cookie pair.
- Pushes `data.system`: uptime from `lastRebootTimeMs`, board model, and
  `firmwareAvailable="update-in-progress"` while a portal firmware update is
  running. Alerts are polled and logged, not pushed (no contract home yet).
- Session refresh model: one-time-code login performed out of band; the
  0600 cookie file is re-read every poll, 401 reports "session expired".
