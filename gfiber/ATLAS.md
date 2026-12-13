# GFIBER-ATLAS - every field the cloud and the box expose, mapped to NetPulse

Chairman doctrine 2026-11-28: *the combination of the cloud API and the local
router gets you the most information.* This is the exhaustive inventory behind
that claim: what each surface actually returns (witnessed, not guessed), and
for each field whether NetPulse already models it, whether it is worth
pushing, and what it costs per 5-min cycle.

Witness run: 2026-11-29 (early AM), router firmware `1.1.6` (serial
R01C1M254800C9T), box SPA bundle `index-Btkcsb9l.js`, cloud SPA build label
`880a1382…`. Methods: (1) authenticated route-walk of the portal's Next.js
chunks - every `/portal/api/v*/…` literal in the shipped JS; (2) live RPC
probes with the pusher's own session jar (paced ~1.2 s; the portal did not
complain); (3) full bundle enumeration of the box's ubus surface + an ACL
probe with a freshly minted anonymous session, paced 1.4 s (no 500s).
Secrets (Wi-Fi PSKs, userPin) are masked at the source and never leave the
client.

## 30-second answers

- The cloud portal is a **status + config** source. Its network-mgt service
  carries six topology/health RPCs we already use or could use in one line
  each, an `adv*` settings family (Wi-Fi, ports, DNS, LAN/DHCP, port-forward),
  and a speed-test pair. Billing/profile/support families are out of scope.
- The router-local `/ubus` bus answers an **anonymous** login (empty creds on
  the zeros-sid) with **far more than `get_topology`** - see the ACL below.
  WAN IP + up, firmware, uptime, per-interface ethernet **negotiated speed**
  (extender LAN ports; the gateway info-block is radio-only - jack link NOT
  readable there, corrected 2026-12-02), all BSSIDs, radios, and the whole mesh map are free. `network.interface.dump`
  (gateway/DNS/routes) still needs a privileged session, and that hunt is
  GFIBER-WANIP's (t_a086f3bc), not blocked by this atlas.
- The census RPC we already call for attribution additionally carries
  **per-client** `uptime`, `uplinkPhyRate`/`downlinkPhyRate`, IPv6, and a
  device `type` taxonomy - decoding them is free (no extra RPC).
- There is **no speed-test history RPC**. The portal runs a test on demand
  (`runspeedtest`, POST) and caches results client-side. Trend requires the
  pusher to run + store it itself.
- `gethealthscore` exists but answers `{}` on a healthy line. Monitor-only.

## 1. Cloud RPC catalog (`https://gfiber.com/account/api/<service>/v2/portal/api/v1/…`)

Session: `__session__0/1` cookies (Auth0). RPCs never rotate the pair; the
SPA document does (the pusher HEADs it per cycle). Envelope for the box lane
is different - see §2.

### network-mgt - everything NetPulse cares about

| RPC (GET unless noted) | Fields (witnessed 2026-11-29) | Pushed today? |
|---|---|---|
| `getnetworkoverview` | `networkStatusText`; `accountState.accountState`; `basicOntInfo.internetComponentStatus` (GREEN/YELLOW/RED); `basicRouterInfo.routerComponentStatus` + `routerBasic{routerType, firmwareUpdateInProgress, lastRebootTimeMs, bridgeModeEnabled, isWifiOn, isSsidSplit, is6ghzSupported, ssid, wirelessPassword*, guestWifi{Supported,Enabled,Ssid,Password}*}`; `basicExtendersInfo{extenderComponentStatus, totalExtendersNum, extenderTopology[]…}`; `basicUserdevicesInfo{totalDevicesNum, totalDevicesConnected, userDeviceComponentStatus}`; UI-visibility flags `guestNetworkCardStatus`, `isPrimaryNetworkCardVisible`, `isSpeedCardVisible` | **yes** (status trio, uptime, firmware bool, model via preload) |
| `getuserdevicestopology` | per device: `macAddr`, `ipAddr4`, **`ipAddr6`** (connected rows), `nickname`, `connectionType` + `connectionTypeStr`, `connectedToSsid`, `isDeviceConnected`; disconnected rows add `lastKnownConnectionDesc`, `lastUpdateTimeMs`; totals + `userDeviceComponentStatus` | **yes** (MACs/IPs v4/band→FDB+DHCP+ARP; `ipAddr6` decoded? **no**) |
| `getextenderstopology` | per unit: `extenderComponentStatus`, `totalExtendersNum`, `extenderBasic{extenderSignalStrength, firmwareUpdateInProgress, lastUpdateTimeMs}`, `extenderDetailed{connectionType, model, serialNumber, ipAddr4, macAddr, softwareVersion, nickname, makeName, extenderConnectionStatus}` | **yes** (drives the two extender rows) |
| `getroutertopology` | `routerComponentStatus`; `routerBasic{ssid, wirelessPassword*, isSsidSplit, isWifiOn, guestWifi*, bridgeModeEnabled, routerType, firmwareUpdateInProgress, is6ghzSupported, lastRebootTimeMs}`; `routerDetailed{model, serialNumber, lanIpAddr4, **wanIpAddr4**, **ipAddr6**, macAddr, softwareVersion, nickname, makeName}` | **no** (WAN IP + sw version live here - GFIBER-WANIP's first slice) |
| `getonttopology` | `internetComponentStatus`; `ontDetailed{model GOXP330C, nickname "Fiber Jack", serialNumber, deviceIcon, **maxDownloadSpeed** "8 Gbps", **maxUploadSpeed** "8 Gbps"}` | **no** (this *is* the Fiber Jack panel; speeds are plan caps, not negotiated link) |
| `gethealthscore` | `{}` when healthy | **no** (empty on a green line; re-check during an incident) |
| `getadvwifiinfo` | `ssid`, `ssid5ghz` (split-SSID), `broadcastSsid`, `wifiEncryption` (+dropdown), `isWpa3Supported`, `isWifi7Supported`, `isWifi6eSupported`, `channelSelectionSupported` (=false on this build), `bridgeModeEnable`, `isSsidSplit`, `isWifiOn` | no (config, rarely changes) |
| `getadvrouterinfo` | `bridgeModeSupported`, `bridgeModeEnable`, `serialNumber` | no (config) |
| `getadvportsinfo` | `upnpOn`, `routerPortForward.portForward[]{destIpAddr, rangeStart/End, destRangeStart, protocol, serviceName, portForwardMode}`, `bridgeModeEnable` | no (config; port-map view possible) |
| `getadvdnsinfo` | `customDnsServer.dnsServer[]` (here: 192.168.1.11), `dyndnsProviderOptions[]` | no (config; DNS-change alert candidate) |
| `getadvaddressinfo` | `lanIpAddr4`, `subnetMask` (+dropdown), `dhcpStartAddr4`, `dhcpEndAddr4`, `usedIpAddresses[]` (incl. the WAN address - odd shape, treat loosely) | no (config) |
| `getadvdevicesinfo` (POST, `{}` works) | `macDhcpDevice[]{macAddr, nickname}`, `bridgeModeEnable` - this is the **DHCP reservation list** | no (→ maps 1:1 to `DHCPData.Reservations`, modeled but unserved) |
| `getspeedtestoptions` | `viewDescription`, `speedTestCards[]{icon, title, description, speedTestType TEST_TYPE_CPE…}` | no (static choices) |
| `runspeedtest` (POST) | triggers a live test; result rides the response - **no history RPC exists** | no |
| `getportforwardruleeditorinfo` | editor choices (static) | no |
| mutations: `restartdevice`, `resetdevice`, `removeuserdevice`, `updatedevice` (rename), `updateadvnetworksettings`, `set/get_dns_servers` | portal's write side | n/a |

### account / alert / billing families (cataloged, low NetPulse value)

`account/getaccountpreloaddata` (accountId, marketCode, isSmbAccount,
userPermissions[], `networkBoxInfo.model` ← **pushed today for the board
model**, userPin\*), `getaccountuserprofile`, `getprofilepage`,
`getcontentaccountinfo`, `getaccountusersupport`, survey/pin/phone/name
update pages; `alert/getallalerts` (`urgentAlerts/warningAlerts/alerts[]` ←
**pushed today** as outage detector), `getbillingalerts`; the billing family
(`getstatements`, `downloadstatements`, `yourbalance/…nextstep` routes, tax
exemption, cancellation flow). Social/notification services are chat/support
chaff.

## 2. Router-local bus (`POST https://192.168.1.1/ubus`, envelope `{jsonrpc, id, method:"call", params:[sid, module, action, payload]}`)

Anonymous session recipe (proven, shipped):
`call("0"×32, "session","login",{username:"",password:""})` → real 300 s sid.

**`session.access` on that sid (witnessed - this supersedes the old
"get_topology only" note):**

```
data_repo.data_element : get
data_repo.webinfo      : system, devices, wireless,
                         remoteGuiInfo, remoteGuiStatus, get_topology, remoteGuiEnable
network                : topology
network.wireless       : get_DataElements
op-mode                : get
oui.ui                 : lang
session                : access, destroy, get, login
```

Bundle surface (`grep -oE 'module:"…",action:"…"' index-Btkcsb9l.js`, 38
pairs) with live anonymous verdicts (paced probes, zero 500s):

| module.action | verdict on anon sid | payload (witnessed) |
|---|---|---|
| `data_repo.webinfo.get_topology` | **0 OK** (44 rows) | per client: `macAddress`, `hostname`, `id`, `type` (taxonomy: phone/TV/camera/game console/washer/…), `upstreamId` (unit MAC), `ipAddresses[]{address,version,lifetime}`, `connections[].type` (Ethernet\|Wireless), `connections[].`**`uptime`**, `connections[].wireless{radio,ssid,ssidKey,rssi,`**`uplinkPhyRate, downlinkPhyRate`**`}` |
| `data_repo.webinfo.devices` | **0 OK** | `{lan, wan} × {up, ipv4-address[{address,mask}], ipv6-address[…]}` - **WAN IP + link-up on the free lane** |
| `data_repo.webinfo.system` | **0 OK** | `{version 1.1.6, sn, uptime 1322128, lastACSInform}` |
| `data_repo.webinfo.wireless` | **0 OK** | `wireless[]{band, enable, network, ssid, up}` |
| `network.topology` | **0 OK** (13.7 KB) | mesh map keyed by **unit MAC** (all 3 units): `ip`, `hostname`, `ipv6[]`, `info{iface: {mac, medium_type WLAN2G/WLAN5G/WLAN6G/ETHER, **speed**}}` - extender LAN ports `2500`/`100`/`0`, every BSSID MAC incl. guest/mesh vaps. **GATEWAY PORT TABLE (chairman physical test 2026-12-03):** box = isolated WAN port on top + cluster of 4 below, top→bottom: 10G LAN / 2.5G / 2.5G / 2.5G. Logical names from live sightings: cerebro in the two top 2.5G ports appeared on the gateway info-block as **eth1** (2nd port of cluster) and **eth2** (3rd) at speed 2500 ⇒ by arithmetic **eth0 = the 10G LAN port** (top of cluster; "almost certainly" - eth0 has never carried a witnessed link, the one alternative is WAN=eth0 shifting the cluster). **eth0 link trial (2026-12-03):** cerebro's cable (a known-good 2.5G trainer) in eth0 = NO LINK even after router power cycle. If eth0 is 10G-only (plausible beside fixed 2.5G ports) this is consistent with a 10G-incapable cable; a multi-rate PHY would have slumped to 2.5G instead. Next discriminators: known-good Cat6 patch into eth0 (cable confirmed if 10G), same suspect cable into the jack's spare 10G port (tests cable against a second PHY), or force `media 10000baseT` on cerebro (tests autoneg). WAN/jack link NEVER appears in the info-block (LAN ports-with-link only - the jack-link invisibility law survives, now with names). This EXPLAINS the original 12-01 `eth2.speed=2500` sighting: a 2.5G LAN client sat in the 2nd 2.5G port all along - not the jack, not a bridge mystery |
| `data_repo.data_element.get` | **0 OK** (75 KB) | full WFA data-element repo (`RadioList[].BSSList[].STAList[]{LastDataUplinkRate, EstMACDataRateDownlink, …}`); heavy - deep-dive later |
| `data_repo.webinfo.remoteGuiInfo` | **0 OK** | `{enable 0, username "assist", password "", port 55431, timeout 15}` |
| `op-mode.get` | **0 OK** | `{}`-small |
| `network.interface.dump` | **no data on anon lane**: first pass logged −32002; re-probe 2026-12-02 answered −32601 Method not found - objects likely absent from this firmware (like `oui.*`), so even a privileged sid may not buy them | would be the WAN gateway/DNS/routes/stats truth if the objects existed |
| `system.info` / `system.board` | **−32002 denied** | OpenWrt identity/loads |
| `data_repo.weboui.{lan_get,portfwd_get,upnpd_get,dmz_get,dhcp_reservation_get,system_get,loginpwd_set,lan_set,…}` | **−32002 denied** | the box-local settings read/write family |
| `oui.network.{dhcp_leases,arp_table,get_dns_servers}`, `oui.system.cpu_time`, `oui.ui.crypt/menu` | **−32000 object not found** | advertised by the bundle, not present in this firmware build - the stale-bundle trap strikes again |

Privileged session recipe (what unlocks the −32002 set): still open on
GFIBER-WANIP's lane. This bus build has **no `challenge` method** - the
bundle's only pre-login crypto helper is `oui.ui.crypt` - and
`remoteGuiInfo` hints the real GUI login is the `assist` user (currently
`enable 0`). Everything above the −32002 line already rides the free lane.

## 3. Mapping table → NetPulse contract (`agent/probe/payload.go`)

Legend - **Model?** does NetPulse already have a home for it; **Push?** is
the recommendation; **Cost** is per 5-min cycle (cloud = public RPC, box =
LAN ubus call). ★ = already in production today.

| Field | Source | Model? | Push? | Cost | Notes |
|---|---|---|---|---|---|
| WAN IPv4 | cloud `getroutertopology.routerDetailed.wanIpAddr4` **or** box `webinfo.devices.wan` | `Wan.IP` | yes - GFIBER-WANIP slice | +1 cloud or +1 box RPC | both agree (136.56.189.228/20); box lane has no gateway/DNS |
| WAN IPv6 | cloud `getroutertopology…ipAddr6` **or** box `devices.wan.ipv6-address` | **slot landed 2026-12-02**: `Wan.IPv6` = `data.wan.ipv6` (gnacho/netpulse#2226 CLOSED COMPLETED; #2274 contract + #2276 agent) | **yes - this PR emits it**: `applyWan` maps `WanStatus.IPv6` -> `Wan.IPv6` (omitempty keeps it absent when the ISP offers none); agent-dep bumped to v1.5.8-0.20261202152122-37999277fe63 | same call | don't fake it into `Wan.IP`; verdict surfaced 2026-12-12 (t_edd406b6 close-out) |
| WAN up/down | box `devices.wan.up` | `Wan` has no bool (MultiWan uplinks do) | yes (contract slot or derive from presence) | same call | portal's "down" = missing address today |
| Jack↔router link | **negotiated speed NOT readable**: box `network.topology[gw].info` has no ETHER row for the WAN (radio-only; the old eth2=2500 read was LAN, retired 2026-12-02), `network.interface.dump` denied (−32002, privileged sid needed), and cloud has zero speed/link fields on any RPC (router/ont/device/extender topology sweeps). **Capacity evidence instead:** box `devices.wan.ipv6-address` = /64 delegation ⇒ WAN class ≥2.5G (PD is never granted on 100M/1G-reserved links); cloud `getonttopology` 8/8 plan ⇒ link carries ≥8G; specs (config fact): jack GOXP330C 10GbE WAN port → router GRBE331C 1×10G WAN, chairman-verified physically | `FDB.Ports[].Speed` (`EthPort`) if pushed as labeled spec, or wait for privileged ethtool | **yes** - label plan caps + spec, never a fake negotiation | 0 extra (evidence already in calls we make) | NetPulse row sentence: "10GbE (spec) · 8/8 Gbps plan · PD/64 ⇒ ≥2.5G proven" |
| Jack panel speeds (plan) | cloud `getonttopology.ontDetailed.maxDownloadSpeed/maxUploadSpeed` | no home (Flash-style free string?) | optional | +1 cloud RPC | near-static; good for a config snapshot, not vitals. **REVISED 2026-12-02: chairman ruling - this IS the headline jack fact ("8 Gbps/8 Gbps", live-verified byte-identical to the portal via `network-mgt/.../getonttopology` + raw-jar cookie header); ship it as a labeled plan-cap fact on the gateway row (t_5e0aa78a). The 10GbE jack↔router attachment is spec/config, not readable as measurement from cloud or anon bus.** |
| ONT identity (model/serial) | cloud `getonttopology` | `BoardInfo` (per row) | optional - ONT has no row | n/a | cataloged; no fleet row exists for the jack |
| Firmware version (gateway) | box `webinfo.system.version` **or** cloud `getroutertopology…softwareVersion` | `Board.Release.Version` (pusher sends Model only) | yes | free decode once routertopology is called (cloud) or +1 box RPC | extender versions already ride `extenderDetailed.softwareVersion` (decoded, contract-gap noted) |
| Gateway uptime | cloud `lastRebootTimeMs` ★ / box `system.uptime` | `SysInfo.Uptime` | ★ done | 0 | row shows 15d 7h; box value identical |
| Extender uptime | - (only `lastUpdateTimeMs`) | `SysInfo.Uptime` | n/a | - | extenders serve no bus; gap is honest |
| Alerts / outage | cloud `getallalerts` ★ | journal WARN today | ★ done | 0 | component GREEN/YELLOW/RED trio = contract proposal (no neutral home) |
| Client census (MAC/name/IP/band) | cloud `getuserdevicestopology` ★ → box census ★ wins attribution | `FDB`+`DHCP`+`ARP` ★ | ★ done | 0 | |
| Client IPv6 | cloud `ipAddr6` (connected) / box `ipAddresses[]` | no slot: ARP feeds `Device.IP` upstream with no To4 guard (review #98) | **journal only - `clients_v6only` gap count** | 0 | v6 stays out of ARP until a slot; v6-only clients show without an IP |
| Per-client RSSI | box census `wireless.rssi` ★ (extender rows ★; gateway row has no wireless section) | `Wireless.Clients[].SignalDbm` | ★ done for units; **add gateway radio view** | +1 box RPC for radios | see next batch |
| Per-client protocol/PHY rate | box census `uplinkPhyRate`/`downlinkPhyRate` | no slot (client "protocol" is inferred from band) | **yes → contract proposal** (`WirelessClient`, or map rate→generation heuristically) | 0 (same RPC) | coverage-view upgrade |
| Per-client association uptime | box census `connections[].uptime` | no slot | optional | 0 | nice for flap detection |
| Client type taxonomy | box census `type` (phone/TV/camera/…) | device ledger `type` exists (`desconocido` for all gFiber rows) | **yes** | 0 | vendor-neutral category list - contract proposal |
| Radios (band/ssid/up) | box `webinfo.wireless` | `Wireless.Radios` (Name/Channel/Clients) | **yes** (SSID+up+band; channel NOT available) | +1 box RPC | also gives per-unit guest-AP state |
| All unit BSSIDs / iface MACs | box `network.topology` `info{}` | `Wireless.OwnBssids` + `System.IfaceMACs` | **yes** | 0 extra (same `network.topology` call as link speed) | kills future phantom-client edge cases; one call covers all 3 units |
| DHCP reservations | cloud `getadvdevicesinfo` POST | `DHCPData.Reservations` (modeled, unserved) | **yes** | +1 cloud RPC | names reserved IPs before the lease exists |
| Port-forwards / UPnP / DNS / LAN+DHCP range | cloud `getadvportsinfo`/`getadvdnsinfo`/`getadvaddressinfo` (+ box `weboui.*_get` when privileged) | `FDB.Ports` labels (port-map later) | later - config snapshot cadence | +1 each | changes are rare; no 5-min freshness value |
| Wi-Fi settings (SSID/encryption/WPA3/WiFi7) | cloud `getadvwifiinfo` | `Wireless.SurveyRaw`-style raw or config snapshot | later | +1 cloud | `channelSelectionSupported=false` here → no channel field |
| Speed test | cloud `runspeedtest` POST (on demand), **no history RPC** | `System.LatencyMs/LossPct` exist; throughput trend = pusher-side store | **yes but not per-cycle** - hourly self-scheduled test + last result pushed | 1 POST/hr (burns the link) | portal caches history only in its own localStorage |
| Health score | cloud `gethealthscore` | n/a | watch | 0 | `{}` healthy; revisit during incident |
| Account/billing/profile family | cloud account+alert | n/a | no | - | out of network scope; `networkBoxInfo.model` ★ |
| Component status semantics (GREEN/YELLOW/RED ×4) + `firmwareUpdateInProgress` | cloud overview ★ | no neutral home (doctrine: contract proposal, not repurpose) | contract change needed | 0 | already fetched ★ |

> **REVIEW ROUND 2026-12-13 (gnacho, PR #105 head 853f9b5; all fixed on this branch):**
> (1) The "LAN bridge" relabel was model-blind - it regressed the correct
> "WAN" label on pre-Wi-Fi-7 gateways. The honest reading is now GATED on
> the board model already decoded from the preload RPC (`networkBoxInfo.model`
> = `GRBE331C` on the Wi-Fi 7 gateway): that model keeps the t_5e0aa78a
> behavior (LAN bridge label, empty `wan.port`, jack journal "link not
> exposed on anon bus"); every other model - including an unknown one when
> the preload fails - keeps the pre-0.6.0 exactly-one-up heuristic, so the
> old behavior is the safe default, never a new claim.
> (2) `data.wan.ipv6` was taken blind from `ipv6-address[0]`. Selection now
> mirrors the native agent's `globalIPv6()` (#2275): first GLOBAL address,
> skipping ULA (fc00::/7), link-local (fe80::/10), loopback and
> unspecified, `/prefix` stripped, deprecated (`preferred` 0 or false) only
> as a fallback. Fixtures lead with ULA + link-local + a deprecated global
> and suffix the real global with /64, pinning the selection.
> (3) Nits: CHANGELOG plan label corrected to the real `plan 8 Gbps/8 Gbps`;
> the plan chunk renders only when BOTH caps are present (no "plan /8
> Gbps"); the fiber-jack entry is a service component - `up` stays true and
> the component status rides the LABEL (an ISP outage must not render a
> down jack link); `TestWanFailureOmitsSections` is nil-safe on `data.FDB`;
> the serial dropped from the `fiber jack panel` journal line.

## 4. Recommended next batch (after GFIBER-WANIP's WAN slice)

> **SHIPPED 2026-11-29 (t_690b555c, this batch's commit below):** items 1–3
> are live in the pusher. `network.topology` now decodes the WHOLE mesh
> (keys are unit MACs on fw 1.1.6; radio vaps report `WLAN2G/5G/6G`):
> gateway + both extender rows carry `fdb.ports`, `wireless.ownBssids` and
> `system.ifaceMacs` from the ONE call the WAN slice already made.
> `webinfo.wireless` fills the gateway `wireless.radios` (enabled+up bands,
> census-derived client counts). Free decodes: census IPv6 gap journalled
> as `clients_v6only` (v6 held OUT of the ARP map: it feeds `Device.IP`
> with no To4 guard upstream, review #98), `type` taxonomy +
> PHY-rate→generation + association uptime are
> decoded and journalled each cycle (`gfiber: census free decodes`).
> Contract slots still missing (proposals, NOT faked): per-unit/client IPv6
> (unit v6 journalled only; the gateway WAN v6 slot LANDED 2026-12-02 -
> gnacho/netpulse#2226 CLOSED COMPLETED, #2274/#2276 merged - and this PR
> emits it via applyWan), `Radio.SSID/Up/Network` (guest + down radios
> omitted), `WirelessClient.Protocol`, client category ledger slot,
> association-uptime slot.

1. **One extra box RPC - `network.topology`** - feeds FOUR fields per cycle:
   negotiated jack link speed (gateway row), per-unit ethernet port states,
   `OwnBssids` + `IfaceMACs` for all three rows, and per-unit v6. Cheapest
   payload-per-RPC in the whole atlas.
2. **One extra box RPC - `webinfo.wireless`** → `Wireless.Radios`
   (band/ssid/up) so the gateway row finally shows radios.
3. **Free decodes on calls we already make**: census per-client IPv6,
   `uplink/downlinkPhyRate` (coverage view), census `type` taxonomy,
   per-client `uptime`; cloud `ipAddr6`.
4. **Cloud +1: `getadvdevicesinfo` POST** → `DHCPData.Reservations`.
5. **Speed-test trend**: hourly pusher-run `runspeedtest`, store+push last
   result (no 5-min cycle tax, no server contract change until someone wants
   the history curve in the DB).
6. Later, low priority: `getonttopology` for the jack record; the adv* config
   family as a nightly config snapshot; `gethealthscore` re-probe during the
   next real incident.

**Do-nots**: don't add cloud per-device fan-out (the cloud census is one
call; per-device drill-down fires zero RPCs); don't chase `oui.*` objects
(absent this build); don't run speedtests per-cycle; nothing here adds fleet
rows - the **3-row push contract stands**.

Contract proposals needed before 5 is fully useful: WAN v6 + link up/down
slots on `WanInfo`, per-client PHY rate on `WirelessClient`, and a client
category slot fed by the census taxonomy. Decisions belong to `gnacho/netpulse`.

## 5. Worked example, end-to-end (witnessed 2026-11-29)

Field: **per-client RSSI** (unit-row signal).

1. **Source** - box bus, anonymous sid: `data_repo.webinfo.get_topology` row
   `CC:6D:A0:16:56:D1` (Roku streaming player): `upstreamId=00:bc:2f:1d:db:80`
   (kitchen), `connections[0].wireless = {radio:"2.4GHz", ssid:"Xavier2",
   rssi:-54, uplinkPhyRate:65}`.
2. **Pusher** - `census.go` decodes it to
   `CensusRow{MAC:CC:6D:A0:16:56:D1, Upstream:00:BC:2F:1D:DB:80, Band:"2.4 GHz",
   SignalDbm:-54, SSID:"Xavier2"}`; `buildUnits` attaches it to the
   `gfiber-kitchen` row as `FDB + WirelessSide + Wireless.Clients[mac]`.
3. **NetPulse state** - `GET /api/devices` row:
   `{"mac":"CC:6D:A0:16:56:D1","name":"Roku Roku OS streaming player",
   "routerId":"gfiber-kitchen","band":"2.4 GHz","ssid":"Xavier2",
   "signalDbm":-54,"online":true}` - exact match, attribution included.

## 6. Corrections to prior doctrine (this run)

- **"Anonymous ACL is effectively get_topology only" - superseded.** The
  session's `access` list carries seven `data_repo.webinfo` methods +
  `network.topology` + `data_element.get`; devices/system/wireless answer 0 OK
  live. What stays denied: `network.interface.dump`, `system.*`,
  `data_repo.weboui.*`.
- **"Full settings exist only in the box SPA" - outdated for the READ side.**
  The cloud now ships the `adv*` family (Wi-Fi, ports/UPnP/port-forward, DNS,
  LAN/DHCP, router bridge-mode, reservations). Box `weboui.*_get` still
  needs a privileged sid.
- The portal bundle advertises `oui.network`/`oui.system` objects this
  firmware does not serve (−32000). Re-grep the live bundle on every firmware
  bump; stale captures lie.
- Probe discipline held: ~1.2 s cloud pacing, 1.4 s box pacing, zero 500s
  across ~25 calls.
