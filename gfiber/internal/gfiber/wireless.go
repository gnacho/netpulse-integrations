// Gateway radios: data_repo.webinfo.wireless on the anonymous session.
//
// The gateway row had no wireless section at all: the census names each
// client's radio and SSID, but the row itself could not show its own
// networks. One extra call on the census session answers the whole radio
// set - band, SSID (primary and guest), enable and up state. The contract's
// Radio aggregates per band ({"2.4 GHz","5 GHz","6 GHz"}), so the two
// networks sharing a band are merged into one radio with the honest
// client count from the census; the guest SSID and the up flag have no
// contract slot yet (named as upstream proposals, not faked - t_690b555c).
package gfiber

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/gnacho/netpulse/agent/probe"
)

// WifiRadio is one SSID × band network the gateway advertises.
type WifiRadio struct {
	Band    string // contract band string ("2.4 GHz" | "5 GHz" | "6 GHz")
	SSID    string
	Network string // "Primary" | "Guest"
	Enabled bool
	Up      bool
}

// wirelessWith reads data_repo.webinfo.wireless on an authenticated session.
func (c *censusClient) wirelessWith(ctx context.Context, sid string) ([]WifiRadio, error) {
	raw, err := c.ubusCall(ctx, sid, "data_repo.webinfo", "wireless", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("webinfo.wireless: %w", err)
	}
	return decodeWifiRadios(raw)
}

func decodeWifiRadios(raw json.RawMessage) ([]WifiRadio, error) {
	var obj struct {
		Wireless []struct {
			Band    string `json:"band"`
			Enable  int    `json:"enable"`
			Network string `json:"network"`
			SSID    string `json:"ssid"`
			Up      int    `json:"up"`
		} `json:"wireless"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("webinfo.wireless: %w", err)
	}
	var out []WifiRadio
	for _, w := range obj.Wireless {
		band := censusBand(w.Band)
		if band == "" {
			continue // unknown band: nothing honest to push
		}
		out = append(out, WifiRadio{
			Band:    band,
			SSID:    strings.TrimSpace(w.SSID),
			Network: strings.TrimSpace(w.Network),
			Enabled: w.Enable != 0,
			Up:      w.Up != 0,
		})
	}
	return out, nil
}

// applyRadios fills the gateway wireless section: one Radio per band that
// is enabled and up, named by the contract's band vocabulary. Clients per
// radio counts the census stations riding that band on the gateway (the
// census is authoritative for associations; the radio list is authoritative
// for what exists). Clients is 0 when the census did not answer this cycle.
func applyRadios(data *probe.PayloadData, wifi []WifiRadio, gwClients []CensusRow) {
	var radios []probe.Radio
	byBand := map[string]bool{}
	for _, w := range wifi {
		if !w.Enabled || !w.Up {
			continue // contract Radio has no up/enable slot; a down radio
			// would read as a green one - omit rather than lie.
		}
		byBand[w.Band] = true
	}
	if len(byBand) == 0 {
		return
	}
	bands := make([]string, 0, len(byBand))
	for b := range byBand {
		bands = append(bands, b)
	}
	sort.Strings(bands)
	counts := map[string]int{}
	for _, r := range gwClients {
		if r.Band != "" && !r.IsUnitSelf {
			counts[r.Band]++
		}
	}
	for _, b := range bands {
		radios = append(radios, probe.Radio{Name: b, Clients: counts[b]})
	}
	if data.Wireless == nil {
		data.Wireless = &probe.WirelessData{}
	}
	data.Wireless.Radios = radios
}

// applyUnitExtras decorates one fleet row with what the shared
// network.topology decode knows about it: ethernet port states, its full
// BSSID set (OwnBssids), and every interface MAC (IfaceMACs - the server
// absorbs those as unit identities, #1765). Nil-safe on every axis; a
// unit the mesh does not know is left exactly as the cloud built it.
func applyUnitExtras(pl *probe.PayloadData, u *MeshUnit) {
	if u == nil {
		return
	}
	if len(u.IfaceMACs) > 0 {
		if pl.System == nil {
			pl.System = &probe.SystemData{}
		}
		pl.System.IfaceMACs = append([]string(nil), u.IfaceMACs...)
	}
	if len(u.Jacks) > 0 && pl.FDB != nil {
		// Ports hang off the FDB section; a row with no FDB this cycle
		// (no clients) keeps the server's last-good instead of a bare
		// {} that could wipe its learned MACs.
		ports := make([]probe.EthPort, 0, len(u.Jacks))
		for _, j := range u.Jacks {
			p := probe.EthPort{ID: j.Iface, Label: j.Iface, Up: j.Up}
			if j.Up && j.Mbps > 0 {
				p.Iface = j.Iface
				p.Speed = fmtLinkSpeed(j.Mbps)
			}
			ports = append(ports, p)
		}
		pl.FDB.Ports = ports
	}
	if len(u.Bssids) > 0 {
		if pl.Wireless == nil {
			pl.Wireless = &probe.WirelessData{}
		}
		pl.Wireless.OwnBssids = append([]probe.OwnBSSID(nil), u.Bssids...)
	}
}

// censusV6Only counts the census clients that carry an IPv6 while the
// gateway ARP carries nothing for them at all: the v6-only population the
// cloud map cannot resolve (atlas §3). Their address is deliberately NOT
// written into data.Arp: the server assigns Device.IP straight from that
// map (no To4 guard), so a v6 in a field that feeds the mDNS-by-IP join,
// the WireGuard peer names and the front's IP sort needs a contract slot
// of its own first (the per-unit IPv6 proposal). The count is journaled,
// so the day the population stops being zero is loud, not silent.
func censusV6Only(data *probe.PayloadData, rows []CensusRow) int {
	n := 0
	for _, r := range rows {
		if r.IPv6 == "" || r.IsUnitSelf {
			continue
		}
		if _, have := data.Arp[r.MAC]; !have {
			n++
		}
	}
	return n
}

// censusProtocol heuristically maps a PHY rate (Mbps, either direction)
// to the Wi-Fi generation it implies. It is a DISPLAY proposal only:
// WirelessClient has no protocol slot in the contract, so the pusher
// journals the decode and the card carries the contract proposal
// (t_690b555c) rather than faking it into Band.
//
// Rate floors are the max PHY of the PREVIOUS generation, so an
// unambiguous higher-generation rate always wins and an ambiguous one
// (e.g. 866.7 = 80 MHz VHT or 4-stream 433 HT) falls to the lower name:
// never over-claim. 0/unknown = "".
func censusProtocol(mbps int) string {
	switch {
	case mbps >= 2402:
		return "Wi-Fi 7" // EHT single-stream starts at 2402
	case mbps >= 1201:
		return "Wi-Fi 6" // HE 160 MHz / 8-stream max of 80 MHz is below 1201
	case mbps >= 400:
		return "Wi-Fi 5" // VHT; below 400 no VHT rate exists and HT's max is 600
	case mbps >= 73:
		return "Wi-Fi 4" // HT 40 MHz 2-stream floor above any legacy OFDM rate
	case mbps > 0:
		return "802.11a/g"
	}
	return ""
}
