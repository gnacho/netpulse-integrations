// Router-local WAN truth: public addressing and the jack that carries it.
//
// The cloud portal never reports the WAN IP; the box SPA reads it from the
// privileged network.interface dump, which the anonymous bus session cannot
// call (-32002 Access denied, measured 2026-11-29). The same facts ride two
// objects the anonymous session IS granted: data_repo.webinfo.devices names
// the wan interface and its addresses, and network.topology carries each
// unit's per-interface link state - the router's own ETHER row is the fiber
// jack, and its speed is what the portal's Internet section shows.
//
// network.topology is keyed by UNIT MAC and covers the whole mesh: one call
// yields the gateway's jacks plus every extender's ports, BSSIDs and per-unit
// IPv6 (t_690b555c) - no extra RPC. data_repo.webinfo.wireless adds the
// gateway's radios (band/ssid/up) on the same session.
//
// All reads ride the census session: one login per cycle, four calls total -
// the bus answers slowly and 500s under probe bursts, so no extra mint and a
// small gap between calls.
package gfiber

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

// EthJack is one Ethernet interface the router reports for itself, with the
// negotiated link state. Mbps 0 means no link.
type EthJack struct {
	Iface string
	Up    bool
	Mbps  int
}

// WanStatus is the WAN truth collected from the box bus in one cycle.
type WanStatus struct {
	Up      bool
	IPv4    string // public WAN IPv4 ("" while down)
	IPv4Net int    // prefix length (devices "mask" field; 0 = unknown)
	IPv6    string // public WAN IPv6 ("" when the ISP offers none)

	// Jacks are every Ethernet interface the router reports, in ifname
	// order. Jack is the "exactly one interface up with speed > 0"
	// heuristic result (the ONT-drop reading that was true on the
	// pre-Wi-Fi-7 router, whose WAN really was a 2.5G port). Ambiguity
	// leaves it nil rather than guessing. Whether the heuristic NAMES
	// the WAN jack is decided at emit time from the board model: the
	// Wi-Fi 7 gateway (GRBE331C) hides its WAN interface on the
	// anonymous bus, so applyWan ignores Jack there (t_5e0aa78a) and
	// labels the single up row the LAN bridge instead.
	Jacks []EthJack
	Jack  *EthJack

	// Mesh is the whole network.topology payload decoded by unit MAC
	// (uppercase keys): all fleet units, not just the gateway. It is the
	// source the unit rows are decorated from (ports, BSSIDs, iface MACs,
	// per-unit v6) - decoded once per cycle from the same call that
	// yields the jacks.
	Mesh map[string]*MeshUnit
}

// MeshUnit is one unit's row in network.topology, decoded for the row
// payloads: Ethernet port states, every BSSID with its band, the full
// interface-MAC set, and the unit's own addresses.
type MeshUnit struct {
	MAC      string // the topology key (unit MAC, uppercase)
	IP       string // LAN IPv4 (join key for the gateway row)
	IPv6     []string
	Hostname string
	Jacks    []EthJack        // ETHER interfaces, ifname order
	Bssids   []probe.OwnBSSID // WLAN interfaces (Iface label + band)
	// BandMACs maps band -> the unit's BSSID MACs on that band (primary,
	// guest and mesh vaps - the atlas's phantom-client killer).
	BandMACs  map[string][]string
	IfaceMACs []string // every info[].mac, sorted, deduped
}

// boxStatus is one bus cycle of router-local truth. A failed section comes
// back nil/errored on its own: the census falls back to the static map,
// the WAN section stays absent (nil = probe failed; never invented).
type boxStatus struct {
	rows    []CensusRow
	err     error // census rows: attribution fallback signal
	wan     *WanStatus
	wanErr  error // WAN truth: section omitted
	wifi    []WifiRadio
	wifiErr error // radios: section omitted
}

// status mints one anonymous session and reads the census rows, the WAN
// truth and the radios over it (see header comment for why these calls
// share a ride). The bus 500s under probe BURSTS, so the reads are
// strictly serialized on one session with a small gap (the calls never
// overlap, which is the discipline the atlas probe ledger proved).
func (c *censusClient) status(ctx context.Context) boxStatus {
	var bs boxStatus
	sid, err := c.login(ctx)
	if err != nil {
		bs.err, bs.wanErr, bs.wifiErr = err, err, err
		return bs
	}
	pace := func() {
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	rows, err := c.topologyWith(ctx, sid)
	if err != nil {
		bs.err = fmt.Errorf("get_topology: %w", err)
	} else {
		bs.rows = rows
	}
	pace()
	wan, werr := c.wanWith(ctx, sid)
	if werr != nil {
		bs.wanErr = werr
	} else {
		bs.wan = wan
	}
	pace()
	wifi, ferr := c.wirelessWith(ctx, sid)
	if ferr != nil {
		bs.wifiErr = ferr
	} else {
		bs.wifi = wifi
	}
	return bs
}

// wanWith reads the WAN addresses and the whole-mesh topology for an
// authenticated session: one devices call plus one network.topology call
// that serves the gateway jacks AND every unit row's decoration.
func (c *censusClient) wanWith(ctx context.Context, sid string) (*WanStatus, error) {
	raw, err := c.ubusCall(ctx, sid, "data_repo.webinfo", "devices", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("webinfo.devices: %w", err)
	}
	wan, err := decodeWanDevices(raw)
	if err != nil {
		return nil, err
	}
	if raw, err = c.ubusCall(ctx, sid, "network", "topology", map[string]any{}); err != nil {
		return nil, fmt.Errorf("network.topology: %w", err)
	}
	mesh, err := decodeMesh(raw)
	if err != nil {
		return nil, err
	}
	wan.Mesh = mesh

	// The router's own row is the jack source: joined by unit MAC when
	// configured (the honest key - the topology is keyed by MAC), else by
	// the address we dial.
	self := c.meshSelfRow(mesh)
	if self == nil {
		return nil, fmt.Errorf("network.topology: no row for router %q", c.host())
	}
	wan.Jacks = self.Jacks
	// The "exactly one up interface = the ONT drop" heuristic is still
	// computed here for EVERY model: on the pre-Wi-Fi-7 router it names
	// the WAN jack correctly (its WAN really was a 2.5G port). On the
	// Wi-Fi 7 gateway (t_5e0aa78a) the single up ETHER row is the LAN
	// bridge - the chairman's 8276/8501 Mbps router speedtest disproves
	// a 2.5G WAN beyond argument - so applyWan and the journal gate the
	// heuristic's label on the board model (GRBE331C) and the jack's
	// plan caps come from the cloud getonttopology RPC instead (see
	// applyOntTopo).
	var up []*EthJack
	for i := range wan.Jacks {
		if wan.Jacks[i].Up && wan.Jacks[i].Mbps > 0 {
			up = append(up, &wan.Jacks[i])
		}
	}
	if len(up) == 1 {
		wan.Jack = up[0]
	}
	return wan, nil
}

// meshSelfRow finds the gateway's topology row: the key equal to the
// configured RouterMAC first (the topology's real join key), then the row
// whose LAN address equals the address we dial.
func (c *censusClient) meshSelfRow(mesh map[string]*MeshUnit) *MeshUnit {
	if mac := strings.ToUpper(strings.TrimSpace(c.macHint())); mesh != nil && mac != "" {
		if u := mesh[mac]; u != nil {
			return u
		}
	}
	for _, u := range mesh {
		if u.IP != "" && u.IP == c.host() {
			return u
		}
	}
	return nil
}

// host is the router address the census client dials - also the address the
// router's own row in network.topology carries (the honest join key).
func (c *censusClient) host() string {
	u, err := url.Parse(c.base)
	if err != nil {
		return ""
	}
	if h, _, err := net.SplitHostPort(u.Host); err == nil {
		return h
	}
	return u.Host
}

// wanIPv6Addr is one entry of the wan object's "ipv6-address" array. The
// box reports each address with its mask and preferred/valid lifetimes;
// "preferred" arrives raw because 0, false and absent all mean different
// things (same discipline as the native agent's ubusIPv6).
type wanIPv6Addr struct {
	Address   string          `json:"address"`
	Preferred json.RawMessage `json:"preferred"`
}

// decodeWanDevices reads the wan interface out of data_repo.webinfo.devices:
//
//	{"lan":{...},"wan":{"up":true,"ipv4-address":[{"address":"1.2.3.4","mask":20}],
//	  "ipv6-address":[{"address":"2605:...::1","mask":64,"preferred":64756,"valid":86356}]}}
func decodeWanDevices(raw json.RawMessage) (*WanStatus, error) {
	var obj struct {
		Wan *struct {
			Up          bool `json:"up"`
			IPv4Address []struct {
				Address string `json:"address"`
				Mask    int    `json:"mask"`
			} `json:"ipv4-address"`
			IPv6Address []wanIPv6Addr `json:"ipv6-address"`
		} `json:"wan"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("webinfo.devices: %w", err)
	}
	if obj.Wan == nil {
		return nil, fmt.Errorf("webinfo.devices: no wan object")
	}
	w := &WanStatus{Up: obj.Wan.Up}
	if len(obj.Wan.IPv4Address) > 0 {
		w.IPv4 = obj.Wan.IPv4Address[0].Address
		w.IPv4Net = obj.Wan.IPv4Address[0].Mask
	}
	w.IPv6 = selectGlobalIPv6(obj.Wan.IPv6Address)
	return w, nil
}

// selectGlobalIPv6 picks the address published as data.wan.ipv6, mirroring
// the native agent's globalIPv6() (#2275): the first GLOBAL address,
// skipping link-local (fe80::/10), ULA (fc00::/7), loopback and
// unspecified, and stripping any /prefix. A deprecated address (preferred
// lifetime at zero or false) is used only when nothing else remains, so a
// box mid prefix-change still reports something instead of nothing. The
// order the box returns is never trusted blindly.
func selectGlobalIPv6(addrs []wanIPv6Addr) string {
	fallback := ""
	for _, a := range addrs {
		raw := strings.TrimSpace(a.Address)
		if i := strings.IndexByte(raw, '/'); i >= 0 {
			raw = raw[:i]
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is6() || addr.IsLinkLocalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if deprecatedLifetime(a.Preferred) {
			if fallback == "" {
				fallback = addr.String()
			}
			continue
		}
		return addr.String()
	}
	return fallback
}

// deprecatedLifetime reports whether a raw "preferred" lifetime marks the
// address deprecated: zero seconds or false. Absent, null or true mean "no
// known expiry", which is not the same thing as deprecated (the native
// agent's semantics, kept identical).
func deprecatedLifetime(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null":
		return false
	case "false":
		return true
	}
	var seconds int64
	if err := json.Unmarshal(raw, &seconds); err == nil {
		return seconds == 0
	}
	return false
}

// topoDevice is one unit's row in network.topology: its addresses plus the
// per-interface media, MAC and negotiated link speed. Radios report media
// WLAN2G/WLAN5G/WLAN6G (firmware 1.1.6; older captures said IEEE80211 - the
// live shape wins, and anything that is not ETHER is not a jack). Speeds
// arrive as decimal strings ("2500", "0") or are absent on radio rows.
type topoDevice struct {
	IP       string   `json:"ip"`
	IPv6     []string `json:"ipv6"`
	Hostname string   `json:"hostname"`
	Info     map[string]struct {
		MAC        string `json:"mac"`
		MediumType string `json:"medium_type"`
		Speed      string `json:"speed"`
	} `json:"info"`
}

// decodeMesh reads the whole mesh out of network.topology, keyed by the
// unit MAC (uppercase). The gateway is just another row there.
func decodeMesh(raw json.RawMessage) (map[string]*MeshUnit, error) {
	var topo map[string]topoDevice
	if err := json.Unmarshal(raw, &topo); err != nil {
		return nil, fmt.Errorf("network.topology: %w", err)
	}
	mesh := make(map[string]*MeshUnit, len(topo))
	for macKey, dev := range topo {
		u := &MeshUnit{
			MAC:      strings.ToUpper(strings.TrimSpace(macKey)),
			IP:       strings.TrimSpace(dev.IP),
			IPv6:     dev.IPv6,
			Hostname: strings.TrimSpace(dev.Hostname),
			BandMACs: map[string][]string{},
		}
		names := make([]string, 0, len(dev.Info))
		for name := range dev.Info {
			names = append(names, name)
		}
		sort.Strings(names)
		macsSeen := map[string]bool{}
		for _, name := range names {
			e := dev.Info[name]
			if e.MAC != "" && !macsSeen[strings.ToUpper(e.MAC)] {
				macsSeen[strings.ToUpper(e.MAC)] = true
				u.IfaceMACs = append(u.IfaceMACs, strings.ToUpper(e.MAC))
			}
			switch strings.ToUpper(strings.TrimSpace(e.MediumType)) {
			case "ETHER":
				mbps, err := strconv.Atoi(strings.TrimSpace(e.Speed))
				if err != nil {
					mbps = 0
				}
				u.Jacks = append(u.Jacks, EthJack{Iface: name, Up: mbps > 0, Mbps: mbps})
			case "WLAN2G", "WLAN5G", "WLAN6G":
				suffix := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(e.MediumType)), "WLAN")
				band := map[string]string{"2G": "2.4 GHz", "5G": "5 GHz", "6G": "6 GHz"}[suffix]
				if e.MAC == "" || band == "" {
					continue
				}
				u.Bssids = append(u.Bssids, probe.OwnBSSID{Iface: name, BSSID: strings.ToUpper(e.MAC), SSID: ""})
				u.BandMACs[band] = append(u.BandMACs[band], strings.ToUpper(e.MAC))
			}
		}
		mesh[u.MAC] = u
	}
	if len(mesh) == 0 {
		return nil, fmt.Errorf("network.topology: empty mesh")
	}
	return mesh, nil
}

// unitExtrasFromMesh returns one row's decoration from the shared mesh
// decode, or nil when the mesh does not know that unit.
func unitExtrasFromMesh(mesh map[string]*MeshUnit, unitMAC string) *MeshUnit {
	if mesh == nil {
		return nil
	}
	return mesh[strings.ToUpper(strings.TrimSpace(unitMAC))]
}

// wifi7Gateway reports whether the board model decoded from the preload
// RPC names the Wi-Fi 7 gateway (GRBE331C). Only that model gets the
// t_5e0aa78a reading: its anonymous bus hides the WAN interface, so the
// single up ETHER row is the LAN bridge and wan.Port stays empty. Every
// other model - including an unknown one (preload failed this cycle) -
// keeps the pre-0.6.0 heuristic, where exactly one up interface IS the
// WAN jack: the old behavior is the safe default, never a new claim.
func wifi7Gateway(data *probe.PayloadData) bool {
	if data == nil || data.System == nil || data.System.Board == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(data.System.Board.Model), "GRBE331C")
}

// applyWan maps the box WAN truth onto the gateway payload. The addresses
// (v4 and v6) fill the contract's wan section (the server's overview
// publicIp). The gateway's ETHER rows ride fdb.ports, labelled per the
// board model (review round 2026-12-13): on the Wi-Fi 7 gateway every row
// is the "LAN bridge" and wan.Port stays an empty unknown (t_5e0aa78a: the
// box hides the WAN interface, and the 8276/8501 Mbps speedtest disproves
// a 2.5G WAN); on every other model the heuristic jack keeps its "WAN"
// label and wan.Port, exactly as before 0.6.0. A failed WAN probe leaves
// both sections absent, which the server reads as "no new data", never as
// "down".
func applyWan(data *probe.PayloadData, w *WanStatus) {
	wifi7 := wifi7Gateway(data)
	wan := &probe.WanInfo{IP: w.IPv4, Device: "wan"}
	// The contract's v6 slot landed 2026-12-02 (netpulse#2226; #2274
	// contract + #2276 agent): `data.wan.ipv6`, omitempty. The box reports
	// the delegated WAN prefix on the same webinfo.devices call that
	// carries v4, so the emit is free. When the ISP offers no v6 the field
	// stays absent - the honest unknown, never an invented "".
	wan.IPv6 = w.IPv6
	if !wifi7 && w.Jack != nil {
		wan.Port = w.Jack.Iface
	}
	data.Wan = wan
	if data.FDB == nil || len(w.Jacks) == 0 {
		return // no FDB to hang ports on this cycle; wan still stands
	}
	ports := make([]probe.EthPort, 0, len(w.Jacks))
	for _, j := range w.Jacks {
		label := j.Iface
		switch {
		case wifi7:
			label = "LAN bridge"
		case w.Jack != nil && j.Iface == w.Jack.Iface:
			label = "WAN"
		}
		p := probe.EthPort{ID: j.Iface, Label: label, Up: j.Up}
		if j.Up && j.Mbps > 0 {
			p.Iface = j.Iface
			p.Speed = fmtLinkSpeed(j.Mbps)
		}
		ports = append(ports, p)
	}
	data.FDB.Ports = ports
}

// fmtLinkSpeed mirrors the server's fmtSpeedMbps (#847): Gbps with one
// decimal when not a whole multiple (2500 → "2.5 Gbps"), Mbps otherwise -
// the pusher and the OpenWrt agent must put the same string on the wire.
func fmtLinkSpeed(mbps int) string {
	if mbps >= 1000 {
		if mbps%1000 == 0 {
			return strconv.Itoa(mbps/1000) + " Gbps"
		}
		return strconv.FormatFloat(float64(mbps)/1000, 'f', 1, 64) + " Gbps"
	}
	return strconv.Itoa(mbps) + " Mbps"
}

// netmaskCIDR renders a prefix length as a dotted netmask for the journal
// (20 → 255.255.240.0); the chairman reads masks that way off the portal.
func netmaskCIDR(prefix int) string {
	if prefix < 0 || prefix > 32 {
		return "-"
	}
	m := net.IP(net.CIDRMask(prefix, 32))
	return m.String()
}

// wanJackString names the WAN jack for the journal, under the same board
// model gate as applyWan: on the Wi-Fi 7 gateway the anonymous bus does
// not expose the jack's interface (t_5e0aa78a), so the honest answer is
// "not exposed" and the plan caps ride the cloud getonttopology journal
// line; on every other model the heuristic jack is named as before.
func wanJackString(w *WanStatus, wifi7 bool) string {
	if wifi7 {
		if len(w.Jacks) == 0 {
			return "-"
		}
		return "link not exposed on anon bus"
	}
	if w.Jack == nil {
		if len(w.Jacks) == 0 {
			return "-"
		}
		return "ambiguous"
	}
	return w.Jack.Iface + " " + fmtLinkSpeed(w.Jack.Mbps)
}

// ontTopoResp is the cloud getonttopology payload: the fiber jack's own
// identity and PLAN caps (t_5e0aa78a scope expansion, chairman directive).
// Live-verified shape (2026-12-02, hiro): {"internetComponentStatus":"GREEN",
// "ontDetailed":{"model":"GOXP330C","nickname":"Fiber Jack",
// "serialNumber":"JNCG…","maxDownloadSpeed":"8 Gbps","maxUploadSpeed":"8 Gbps"}}.
type ontTopoResp struct {
	InternetComponentStatus string `json:"internetComponentStatus"`
	OntDetailed             struct {
		Model            string `json:"model"`
		Nickname         string `json:"nickname"`
		SerialNumber     string `json:"serialNumber"`
		MaxDownloadSpeed string `json:"maxDownloadSpeed"`
		MaxUploadSpeed   string `json:"maxUploadSpeed"`
	} `json:"ontDetailed"`
}

// applyOntTopo pushes the jack panel truth onto the gateway row as a
// labeled port-list entry: the PLAN caps ("Fiber Jack · GOXP330C · plan
// 8 Gbps/8 Gbps · GREEN"), never a negotiated link - the jack-router
// 10GbE attachment is spec, not a readable measurement anywhere yet, so
// Speed stays empty (t_5e0aa78a: "label honestly"). The entry describes a
// SERVICE COMPONENT, not a link, so Up is always true and the component
// status rides the LABEL (review round 2026-12-13): during an ISP outage
// the row must not render as a down link while the jack itself is fine.
// The plan chunk only renders when BOTH caps are present (a single-speed
// payload must not read "plan /8 Gbps"). The summary-card plan field is
// server-computed; this does not force it. Rides fdb.ports because that
// is the contract's home for the unit detail's port list; requires a live
// FDB (bus up) - when the bus is down the fact is journalled but not
// pushed (best-effort, like every other section).
func applyOntTopo(data *probe.PayloadData, ont *ontTopoResp) {
	if ont == nil || data.FDB == nil {
		return
	}
	if ont.OntDetailed.Model == "" && ont.OntDetailed.MaxDownloadSpeed == "" {
		return // empty payload: nothing honest to say
	}
	label := "Fiber Jack"
	if ont.OntDetailed.Model != "" {
		label += " · " + ont.OntDetailed.Model
	}
	if ont.OntDetailed.MaxDownloadSpeed != "" && ont.OntDetailed.MaxUploadSpeed != "" {
		label += " · plan " + ont.OntDetailed.MaxDownloadSpeed + "/" + ont.OntDetailed.MaxUploadSpeed
	}
	if status := strings.ToUpper(strings.TrimSpace(ont.InternetComponentStatus)); status != "" {
		label += " · " + status
	}
	data.FDB.Ports = append(data.FDB.Ports, probe.EthPort{
		ID:    "fiber-jack",
		Label: label,
		Up:    true,
	})
}
