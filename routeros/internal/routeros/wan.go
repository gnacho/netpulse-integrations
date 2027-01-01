package routeros

// WAN telemetry (issue #106).
//
// The native agent fills the Wan section from ubus network.interface dump,
// which does not exist on RouterOS. This file rebuilds the same shape from
// the menus the box does answer: /ip/address (the uplink address), /ip/route
// (the gateway, already read for the rate) and /ip/dns (the resolver list the
// router actually uses, the closest analogue to the ISP DNS the agent reads).
//
// Everything here is best-effort and bounded: a router with no default route
// (an AP, a switch) never reaches these queries, and a missing or refused
// menu leaves the field empty instead of failing the poll, exactly like the
// optional health and ethernet sections.

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

// wanRoute is the default route's egress interface and its next hop, read
// from one route menu. A dial-on-demand link names the interface where the
// gateway word would sit, so the two are split from the same row to stay
// consistent with the rate measurement in routerOSWANInterface.
type wanRoute struct {
	iface   string
	gateway string
}

// routerOSWANRoute extracts the egress interface and the gateway address of
// the default route from one menu's rows. The interface is found the same way
// routerOSWANInterface does; the gateway is the row's gateway word when it is
// an address, or the address side of an immediate-gw or gateway-status
// "gateway%interface" entry.
func routerOSWANRoute(rows []map[string]string) wanRoute {
	iface := routerOSWANInterface(rows)
	if iface == "" {
		return wanRoute{}
	}
	var gateway string
	for _, row := range rows {
		if row["dst-address"] != "0.0.0.0/0" {
			continue
		}
		if gw := strings.TrimSpace(row["gateway"]); gw != "" && net.ParseIP(gw) != nil {
			gateway = gw
		}
		if gw := wanGatewayOf(row["immediate-gw"]); gw != "" {
			gateway = gw
		}
		if gw := wanGatewayOf(row["gateway-status"]); gw != "" {
			gateway = gw
		}
		break
	}
	return wanRoute{iface: iface, gateway: gateway}
}

// wanGatewayOf extracts the gateway address from a comma-separated list of
// immediate-gw or gateway-status entries. An entry packs it as
// "<gateway>%<interface>"; the address is what sits before the "%".
func wanGatewayOf(raw string) string {
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		before, _, ok := strings.Cut(entry, "%")
		if !ok {
			continue
		}
		if ip := strings.TrimSpace(before); net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// routerOSWanAddress returns the IPv4 address (no prefix) bound to the WAN
// interface. The dynamic address (assigned by the ISP over DHCP or PPPoE) is
// preferred; a static uplink falls back to the address it declared. Rows the
// box disabled or marked invalid are skipped.
func routerOSWanAddress(rows []map[string]string, wanIface string) string {
	var fallback string
	for _, row := range rows {
		if strings.TrimSpace(row["interface"]) != wanIface {
			continue
		}
		if row["disabled"] == "true" || row["invalid"] == "true" {
			continue
		}
		addr := strings.TrimSpace(row["address"])
		if addr == "" {
			continue
		}
		ip := strings.SplitN(addr, "/", 2)[0]
		if net.ParseIP(ip) == nil {
			continue
		}
		if row["dynamic"] == "true" {
			return ip
		}
		if fallback == "" {
			fallback = ip
		}
	}
	return fallback
}

// routerOSWanProto guesses the uplink protocol. A pppoe-out interface is
// PPPoE; otherwise the address menu decides, because the dynamic flag is the
// only way to tell a DHCP uplink from a static one. A box that answers
// neither the interface nor the address menu returns empty rather than
// inventing a protocol.
func routerOSWanProto(ifRows, addrRows []map[string]string, wanIface string) string {
	for _, row := range ifRows {
		if strings.TrimSpace(row["name"]) != wanIface {
			continue
		}
		if strings.HasPrefix(row["type"], "pppoe") {
			return "pppoe"
		}
	}
	for _, row := range addrRows {
		if strings.TrimSpace(row["interface"]) != wanIface {
			continue
		}
		if row["dynamic"] == "true" {
			return "dhcp"
		}
		return "static"
	}
	return ""
}

// routerOSWanPort reports the physical socket under the uplink when the
// egress interface is itself a physical port; a PPPoE or VLAN egress leaves
// it empty (the mapping to the underlying boca needs another menu and is not
// worth an extra query here).
func routerOSWanPort(ifRows []map[string]string, wanIface string) string {
	for _, row := range ifRows {
		if strings.TrimSpace(row["name"]) != wanIface {
			continue
		}
		if row["type"] == "ether" {
			return wanIface
		}
		return ""
	}
	return ""
}

// routerOSWanDNS reads the resolver list the router uses. RouterOS does not
// expose a per-interface DNS, so the ISP-provided dynamic servers (closest to
// what the native agent reads from the WAN interface) are preferred and the
// manually configured list is the fallback. A box that answers neither
// contributes nothing.
func routerOSWanDNS(rows []map[string]string) []string {
	for _, row := range rows {
		for _, key := range []string{"dynamic-servers", "servers"} {
			raw := strings.TrimSpace(row[key])
			if raw == "" {
				continue
			}
			var ips []string
			for _, s := range strings.Split(raw, ",") {
				if s = strings.TrimSpace(s); net.ParseIP(s) != nil {
					ips = append(ips, s)
				}
			}
			if len(ips) > 0 {
				return ips
			}
		}
	}
	return nil
}

// pollWan builds the Wan section for a box that has a default route. It reads
// /ip/address and /ip/dns, both optional: a missing or refused menu leaves
// the corresponding field empty rather than failing the poll. It returns nil
// when the router contributed nothing worth a section, which keeps the server
// on whatever it last knew instead of clearing the connection panel.
func pollWan(conn *routerOSAPIConn, ifRows []map[string]string, route wanRoute) (*probe.WanInfo, error) {
	addrRows, err := conn.queryRows("/ip/address/print")
	if err != nil {
		if !isMenuMissing(err) && !isPermissionDenied(err) {
			return nil, err
		}
		addrRows = nil
	}
	ip := routerOSWanAddress(addrRows, route.iface)
	proto := routerOSWanProto(ifRows, addrRows, route.iface)
	port := routerOSWanPort(ifRows, route.iface)

	dnsRows, err := conn.queryRows("/ip/dns/print")
	if err != nil {
		if !isMenuMissing(err) && !isPermissionDenied(err) {
			return nil, err
		}
		dnsRows = nil
	}
	dns := routerOSWanDNS(dnsRows)

	if ip == "" && proto == "" && route.gateway == "" && len(dns) == 0 {
		return nil, nil
	}
	return &probe.WanInfo{
		Proto:   proto,
		Device:  route.iface,
		IP:      ip,
		Gateway: route.gateway,
		DNS:     dns,
		Port:    port,
	}, nil
}

// routerOSPing parses the !re rows of one bounded /ping command. The summary
// row carries packet-loss (an integer percentage); latency comes from avg-rtt
// when the build reports it, and from averaging the per-reply time values
// otherwise. Both are best-effort: a value the parser cannot read leaves the
// field nil, which the server renders as unavailable, never as a fabricated
// zero.
func routerOSPing(rows []map[string]string) (latencyMs *float64, lossPct *float64) {
	var times []float64
	for _, row := range rows {
		if raw := strings.TrimSpace(row["packet-loss"]); raw != "" {
			if pct := parseRouterOSPercent(raw); pct >= 0 {
				lossPct = floatPtr(pct)
			}
		}
		if raw := strings.TrimSpace(row["avg-rtt"]); raw != "" {
			if ms, ok := parseRouterOSMs(raw); ok {
				latencyMs = floatPtr(ms)
			}
		}
		if raw := strings.TrimSpace(row["time"]); raw != "" {
			if ms, ok := parseRouterOSMs(raw); ok {
				times = append(times, ms)
			}
		}
	}
	if latencyMs == nil && len(times) > 0 {
		var sum float64
		for _, t := range times {
			sum += t
		}
		latencyMs = floatPtr(sum / float64(len(times)))
	}
	return latencyMs, lossPct
}

// parseRouterOSPercent reads "0", "0%" or "100" as a percentage 0-100. It
// returns -1 when the value is not a percentage.
func parseRouterOSPercent(raw string) float64 {
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || n < 0 || n > 100 {
		return -1
	}
	return n
}

// parseRouterOSMs reads a latency as milliseconds: a bare number ("8") or the
// units RouterOS writes, which v7 splits ("9ms228us", "363us", "1s20ms").
// Duration spellings ("00:00:00") and timeouts are not a latency and return
// ok=false.
func parseRouterOSMs(raw string) (float64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, ":") {
		return 0, false
	}
	if n, err := strconv.ParseFloat(raw, 64); err == nil {
		return n, n >= 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, false
	}
	return float64(d.Microseconds()) / 1000, true
}

func floatPtr(v float64) *float64 { return &v }
