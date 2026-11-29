// Router-local WAN truth: public addressing and the jack that carries it.
//
// The cloud portal never reports the WAN IP; the box SPA reads it from the
// privileged network.interface dump, which the anonymous bus session cannot
// call (-32002 Access denied, measured 2026-11-29). The same facts ride two
// objects the anonymous session IS granted: data_repo.webinfo.devices names
// the wan interface and its addresses, and network.topology carries each
// unit's per-interface link state — the router's own ETHER row is the fiber
// jack, and its speed is what the portal's Internet section shows.
//
// Both ride the census session: one login per cycle, three calls total —
// the bus answers slowly and 500s under probe bursts, so no extra mint.
package gfiber

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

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
	// order. Jack is the WAN-carrying jack: set only when exactly one
	// interface is up with speed > 0 (the fiber appliance has one — the
	// ONT drop). Ambiguity leaves it nil rather than guessing.
	Jacks []EthJack
	Jack  *EthJack
}

// boxStatus is one bus cycle of router-local truth. A failed section comes
// back nil/errored on its own: the census falls back to the static map,
// the WAN section stays absent (nil = probe failed; never invented).
type boxStatus struct {
	rows   []CensusRow
	err    error // census rows: attribution fallback signal
	wan    *WanStatus
	wanErr error // WAN truth: section omitted
}

// status mints one anonymous session and reads the census rows plus the WAN
// truth over it (see header comment for why these three calls share a ride).
func (c *censusClient) status(ctx context.Context) boxStatus {
	var bs boxStatus
	sid, err := c.login(ctx)
	if err != nil {
		bs.err, bs.wanErr = err, err
		return bs
	}
	rows, err := c.topologyWith(ctx, sid)
	if err != nil {
		bs.err = fmt.Errorf("get_topology: %w", err)
	} else {
		bs.rows = rows
	}
	wan, werr := c.wanWith(ctx, sid)
	if werr != nil {
		bs.wanErr = werr
	} else {
		bs.wan = wan
	}
	return bs
}

// wanWith reads the WAN addresses and the jack link speed for an
// authenticated session.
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
	jacks, err := decodeWanJacks(raw, c.host())
	if err != nil {
		return nil, err
	}
	wan.Jacks = jacks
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

// host is the router address the census client dials — also the address the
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

// decodeWanDevices reads the wan interface out of data_repo.webinfo.devices:
//
//	{"lan":{...},"wan":{"up":true,"ipv4-address":[{"address":"1.2.3.4","mask":20}],
//	  "ipv6-address":[{"address":"2605:...::1",...}]}}
func decodeWanDevices(raw json.RawMessage) (*WanStatus, error) {
	var obj struct {
		Wan *struct {
			Up          bool `json:"up"`
			IPv4Address []struct {
				Address string `json:"address"`
				Mask    int    `json:"mask"`
			} `json:"ipv4-address"`
			IPv6Address []struct {
				Address string `json:"address"`
			} `json:"ipv6-address"`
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
	if len(obj.Wan.IPv6Address) > 0 {
		w.IPv6 = obj.Wan.IPv6Address[0].Address
	}
	return w, nil
}

// topoDevice is one unit's row in network.topology: its LAN address plus
// per-interface media and negotiated link speed. Radios ride medium_type
// "DOCSIS"? No — they report IEEE80211 media; only ETHER rows are jacks.
// Speeds arrive as decimal strings ("2500", "0").
type topoDevice struct {
	IP   string `json:"ip"`
	Info map[string]struct {
		MediumType string `json:"medium_type"`
		Speed      string `json:"speed"`
	} `json:"info"`
}

// decodeWanJacks reads the router's own Ethernet interfaces out of
// network.topology. The router's row is the one whose ip equals the address
// we dial; everything that is not an ETHER port (radios) is not a jack.
func decodeWanJacks(raw json.RawMessage, hostIP string) ([]EthJack, error) {
	var topo map[string]topoDevice
	if err := json.Unmarshal(raw, &topo); err != nil {
		return nil, fmt.Errorf("network.topology: %w", err)
	}
	if hostIP == "" {
		return nil, fmt.Errorf("network.topology: no router address to match")
	}
	var self *topoDevice
	for _, v := range topo {
		if v.IP == hostIP {
			row := v
			self = &row
			break
		}
	}
	if self == nil {
		return nil, fmt.Errorf("network.topology: no row for router %q", hostIP)
	}
	names := make([]string, 0, len(self.Info))
	for name := range self.Info {
		names = append(names, name)
	}
	sort.Strings(names)
	var jacks []EthJack
	for _, name := range names {
		e := self.Info[name]
		if !strings.EqualFold(e.MediumType, "ETHER") {
			continue
		}
		mbps, err := strconv.Atoi(strings.TrimSpace(e.Speed))
		if err != nil {
			mbps = 0
		}
		jacks = append(jacks, EthJack{Iface: name, Up: mbps > 0, Mbps: mbps})
	}
	return jacks, nil
}

// applyWan maps the box WAN truth onto the gateway payload. The addresses
// fill the contract's wan section (the server's overview publicIp); the jack
// rides fdb.ports, where the contract keeps per-port up/speed — the
// WAN-carrying jack is labelled "WAN" the way an OpenWrt agent labels its
// uplink port. A failed WAN probe leaves both sections absent, which the
// server reads as "no new data", never as "down".
func applyWan(data *probe.PayloadData, w *WanStatus) {
	wan := &probe.WanInfo{IP: w.IPv4, Device: "wan"}
	if w.Jack != nil {
		wan.Port = w.Jack.Iface
	}
	data.Wan = wan
	if data.FDB == nil || len(w.Jacks) == 0 {
		return // no FDB to hang ports on this cycle; wan still stands
	}
	ports := make([]probe.EthPort, 0, len(w.Jacks))
	for _, j := range w.Jacks {
		label := j.Iface
		if w.Jack != nil && j.Iface == w.Jack.Iface {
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
// decimal when not a whole multiple (2500 → "2.5 Gbps"), Mbps otherwise —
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
		return "—"
	}
	m := net.IP(net.CIDRMask(prefix, 32))
	return m.String()
}

// wanJackString names the WAN jack and its link for the journal.
func wanJackString(w *WanStatus) string {
	if w.Jack == nil {
		if len(w.Jacks) == 0 {
			return "—"
		}
		return "ambiguous"
	}
	return w.Jack.Iface + " " + fmtLinkSpeed(w.Jack.Mbps)
}
