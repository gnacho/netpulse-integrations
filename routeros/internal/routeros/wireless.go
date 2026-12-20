package routeros

import (
	"strconv"
	"strings"

	"github.com/gnacho/netpulse/agent/probe"
)

// Wireless (issue #74).
//
// A RouterOS box usually bridges every port and every radio into one bridge,
// so the forwarding database alone cannot tell a wired client from one joined
// to a radio: both appear behind the same bridge port. The only table that
// says it is the station registration one, and RouterOS 7 ships two drivers
// that may coexist in the same unit:
//
//   - /interface/wifi/registration-table, the new driver (wifi-qcom, the one
//     an ax device runs)
//   - /interface/wireless/registration-table, the legacy driver
//
// Both are read when present and the rows are merged, because a unit can have
// radios of both kinds. A missing menu is not a failure: it means this device
// has nothing to say about that driver, and a box with no radios at all ends
// with no wireless section.

// wirelessSignal reads the station signal in dBm from either driver. The new
// one reports a plain number ("-55") and the legacy one a compound string
// ("-55dBm@6Mbps"), so the leading signed integer is what both have in common.
func wirelessSignal(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	end := 0
	for i, r := range s {
		if i == 0 && (r == '-' || r == '+') {
			end = i + 1
			continue
		}
		if r < '0' || r > '9' {
			break
		}
		end = i + 1
	}
	n, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0
	}
	return n
}

// leadingInt returns the leading non-negative integer of a value, stopping at
// the first non-digit. RouterOS spells the channel frequency as a pool
// ("5170-5730", "5180,5200,5220"), the monitor channel as a compound string
// ("5180/ax/eCee") and an unset value as "( unset )" or empty, so the leading
// run of digits is the frequency in MHz in every form and a value with no
// leading digits is zero.
func leadingInt(raw string) int {
	s := strings.TrimSpace(raw)
	end := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			break
		}
		end = i + 1
	}
	if end == 0 {
		return 0
	}
	n, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0
	}
	return n
}

// bandFromFrequency maps a channel frequency to the band name NetPulse uses.
// Empty when the radio does not report a frequency, which keeps the client
// classified as wireless without guessing where it is.
func bandFromFrequency(mhz int) string {
	switch {
	case mhz <= 0:
		return ""
	case mhz < 3000:
		return "2.4 GHz"
	case mhz < 5925:
		return "5 GHz"
	default:
		return "6 GHz"
	}
}

// wirelessRadio is what the per-interface table adds to a client: the band it
// is on and the SSID it joined.
type wirelessRadio struct {
	Band string
	SSID string
}

// wirelessRadios indexes the interface table by interface name. freqKey is
// "channel.frequency" for the new driver and "frequency" for the legacy one.
// The frequency is read through leadingInt so a pool ("5170-5730") or a comma
// list yields the band instead of erroring to zero; an unset value still maps
// to an empty band, which is honest (bandFromFrequency refuses to guess).
func wirelessRadios(rows []map[string]string, freqKey string) map[string]wirelessRadio {
	out := make(map[string]wirelessRadio, len(rows))
	for _, row := range rows {
		name := strings.TrimSpace(row["name"])
		if name == "" {
			continue
		}
		mhz := leadingInt(row[freqKey])
		out[name] = wirelessRadio{Band: bandFromFrequency(mhz), SSID: strings.TrimSpace(row["ssid"])}
	}
	return out
}

// wirelessClients merges the registration rows of both drivers into the
// payload map. A MAC registered twice keeps the entry with a signal, which is
// the row that actually saw the station.
func wirelessClients(rows []map[string]string, radios map[string]wirelessRadio) map[string]probe.WirelessClient {
	out := make(map[string]probe.WirelessClient, len(rows))
	for _, row := range rows {
		mac := strings.ToUpper(strings.TrimSpace(row["mac-address"]))
		if mac == "" {
			continue
		}
		iface := strings.TrimSpace(row["interface"])
		radio := radios[iface]
		client := probe.WirelessClient{
			SignalDbm: wirelessSignal(row["signal"]),
			Band:      radio.Band,
			Iface:     iface,
			SSID:      radio.SSID,
		}
		if prev, ok := out[mac]; ok && prev.SignalDbm != 0 && client.SignalDbm == 0 {
			continue
		}
		out[mac] = client
	}
	return out
}

// wirelessMenu is one driver: where its registration table and its interface
// table live, which property carries the frequency, and how to read the
// operating channel from the per-interface monitor command.
type wirelessMenu struct {
	registration string
	interfaces   string
	freqKey      string
	// monitor is the per-interface monitor command that reports the channel
	// actually in use, the peer count and the tx power. It needs the row .id
	// and the =once= parameter (see the /interface/ethernet/monitor pattern).
	monitor string
	// monitorPeers is the monitor property counting associated stations:
	// "registered-peers" for the new driver, "registered-clients" for the
	// legacy one.
	monitorPeers string
	// monitorPower is the monitor property carrying the tx power as a plain
	// number ("tx-power" for the new driver). Empty when the driver reports
	// no such property: the legacy driver packs power into current-tx-powers,
	// a multi, so its PowerDbm stays zero rather than being invented.
	monitorPower string
}

var wirelessMenus = []wirelessMenu{
	{
		registration: "/interface/wifi/registration-table/print",
		interfaces:   "/interface/wifi/print",
		freqKey:      "channel.frequency",
		monitor:      "/interface/wifi/monitor",
		monitorPeers: "registered-peers",
		monitorPower: "tx-power",
	},
	{
		registration: "/interface/wireless/registration-table/print",
		interfaces:   "/interface/wireless/print",
		freqKey:      "frequency",
		monitor:      "/interface/wireless/monitor",
		monitorPeers: "registered-clients",
	},
}

// wirelessChannelFreq extracts the operating frequency in MHz from the
// compound channel string the monitor reports. Forms seen in the wild:
// "5180/ax/eCee", "2412/n(20)", "5500/ax/Ceee", "2437/n", "5180/ac/I",
// "5500/ac/Ceee/D". The leading integer is the frequency; the protocol
// ("ax", "ac", "n(20)") and the extension-channel suffix ("eCee", "Ceee")
// that follow encode the channel width, but that encoding differs per
// protocol and the suffix also carries non-width flags ("/I", "/D"), so the
// width is left zero rather than guessed. The native agent defaults an
// unknown width to 20 MHz; we deliberately do not, because saying 20 for an
// ax radio that is most likely on 80 is worse than saying nothing.
// See leadingInt.
func wirelessChannelFreq(raw string) int {
	return leadingInt(raw)
}

// mhzToChannel converts a frequency in MHz to the channel number the server
// channel planner uses. RouterOS reports a frequency but probe.Radio.Channel
// carries a channel number (the native agent's iwinfo path reports 36, never
// 5180), so the two are kept apart. Each band has a 5 MHz grid with two
// off-grid special cases: 2484 is 2.4 GHz channel 14 and 5935 is 6 GHz
// channel 2. A frequency that does not land on a real channel returns 0.
func mhzToChannel(mhz int) int {
	switch mhz {
	case 2484:
		return 14
	case 5935:
		return 2
	}
	base := 0
	switch {
	case mhz >= 2412 && mhz < 2484:
		base = 2407
	case mhz >= 5000 && mhz < 5925:
		base = 5000
	case mhz >= 5925:
		base = 5950
	default:
		return 0
	}
	if (mhz-base)%5 != 0 {
		return 0
	}
	return (mhz - base) / 5
}

// wirelessMonitoredRadios reads the operating channel of each interface from
// its monitor command and returns one Radio per interface that reports one,
// plus the band it resolved per interface name. The monitor band is the
// frequency actually in use, so it is the primary source for the client band;
// the interface table stays the fallback for when the monitor is missing,
// refused or reports nothing. The monitor command needs the row .id from the
// interface print and the =once= parameter, the same pattern as
// /interface/ethernet/monitor. A device that refuses the monitor (missing
// menu or read-only permission) yields no radios and no bands and keeps its
// stations classified from the interface table; any other error fails the
// poll so the next cycle retries. An interface whose monitor reports no
// parseable channel is skipped, so radios are never filled with empty entries.
func wirelessMonitoredRadios(conn *routerOSAPIConn, menu wirelessMenu, ifRows []map[string]string) ([]probe.Radio, map[string]string, error) {
	var radios []probe.Radio
	bands := make(map[string]string)
	for _, row := range ifRows {
		name := strings.TrimSpace(row["name"])
		if name == "" || row[".id"] == "" {
			continue
		}
		monitor, err := conn.queryRows(menu.monitor, "=.id="+row[".id"], "=once=")
		if err != nil {
			if isMenuMissing(err) || isPermissionDenied(err) {
				continue
			}
			return nil, nil, err
		}
		if len(monitor) == 0 {
			continue
		}
		m := monitor[0]
		mhz := wirelessChannelFreq(m["channel"])
		band := bandFromFrequency(mhz)
		if band == "" {
			continue
		}
		bands[name] = band
		radio := probe.Radio{
			Name:    band,
			Channel: mhzToChannel(mhz),
		}
		if menu.monitorPower != "" {
			radio.PowerDbm = float64(leadingInt(m[menu.monitorPower]))
		}
		radio.Clients = leadingInt(m[menu.monitorPeers])
		radios = append(radios, radio)
	}
	return radios, bands, nil
}

// pollWireless reads every wireless driver the device has. No driver means no
// wireless section (nil, so the server keeps whatever it had). A driver whose
// table fails for a reason other than a missing menu fails the poll, the same
// rule the rest of the sections follow.
func pollWireless(conn *routerOSAPIConn) (*probe.WirelessData, error) {
	var rows []map[string]string
	radios := map[string]wirelessRadio{}
	var radioList []probe.Radio
	found := false
	for _, menu := range wirelessMenus {
		regRows, err := conn.queryRows(menu.registration)
		if err != nil {
			if isMenuMissing(err) {
				continue
			}
			return nil, err
		}
		found = true
		// The interface table provides the SSID and the monitor row id; the
		// band comes from the monitor (the channel actually in use) with the
		// interface table's configured frequency as the fallback. A device
		// that refuses the interface table still gets its stations
		// classified, and a device that refuses monitor keeps the clients but
		// reports no radios.
		if ifRows, err := conn.queryRows(menu.interfaces); err == nil {
			for name, radio := range wirelessRadios(ifRows, menu.freqKey) {
				radios[name] = radio
			}
			monitored, bands, err := wirelessMonitoredRadios(conn, menu, ifRows)
			if err != nil {
				return nil, err
			}
			// The monitor reports the channel actually in use, so its band
			// wins over the interface table's configured (pooled or unset)
			// frequency. The SSID keeps coming from the interface table.
			for name, band := range bands {
				r := radios[name]
				r.Band = band
				radios[name] = r
			}
			radioList = append(radioList, monitored...)
		}
		rows = append(rows, regRows...)
	}
	if !found {
		return nil, nil
	}
	return &probe.WirelessData{
		Clients: wirelessClients(rows, radios),
		Radios:  radioList,
	}, nil
}
