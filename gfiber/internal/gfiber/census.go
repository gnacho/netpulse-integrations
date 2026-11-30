// Router-local client census: the client→unit attribution source.
//
// The cloud portal census (getuserdevicestopology) says WHICH devices are
// connected but never WHICH mesh unit carries them. The gateway's own
// management bus does: the SPA at https://<router>/ posts JSON-RPC "call"
// envelopes to /ubus, and data_repo.webinfo.get_topology returns one row
// per associated client with an upstreamId - the MAC of the router or
// extender the client actually talks to (wired clients included: the
// upstreamId names the unit whose LAN segment carries them, which is the
// honest attribution behind a transparent dumb switch).
//
// Proven headless (t_bef62e67, 2026-11-29, from legion against
// https://192.168.1.1/ubus): the bus accepts an anonymous session login -
// call(sid=all-zeros, "session", "login", {"username":"","password":""})
// answers a real ubus_rpc_session - and that session's ACLs carry
// data_repo.webinfo. No router password is needed. A garbage sid is
// rejected (-32002 Access denied), so the sid is checked, not ignored;
// minting one fresh per poll costs a single extra RPC.
//
// This is LAN-local telemetry over a self-signed cert; the payload carries
// no secrets (MACs, IPs, hostnames, RSSI) and stays inside the house, so
// certificate verification is deliberately skipped rather than requiring
// the appliance to ship a trusted chain.
package gfiber

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// CensusRow is one client→unit association from the router-local bus.
type CensusRow struct {
	MAC        string // uppercase client MAC
	Hostname   string // may be empty (the portal nickname lives cloud-side)
	Upstream   string // uppercase MAC of the router/extender carrying it ("" when unknown)
	Ethernet   bool   // client is wired into that unit's LAN segment
	Band       string // "2.4 GHz" | "5 GHz" | "6 GHz" | "" (wired/unknown)
	SignalDbm  int    // Wi-Fi RSSI (0 when unknown)
	SSID       string // SSID the station is on ("" when unknown)
	IsUnitSelf bool   // row is the gateway or an extender itself

	// Free decodes of fields the census already carries (t_690b555c):
	// the bus row includes ipAddresses[], connections[].uptime and the
	// PHY rates - reading them costs no extra RPC.
	IPv6        string // global-ish v6 address ("" when the client has none)
	Type        string // bus device taxonomy, verbatim ("phone","TV","washer",…)
	PhyUpMbps   int    // uplink PHY rate (0 when unknown/wired)
	PhyDownMbps int    // downlink PHY rate (0 when unknown/wired)
	AssocEpoch  int64  // connections[].uptime: the wall-clock second the station
	// associated (measured: equals router uptime for never-roamed clients),
	// 0 when unknown. Not a duration - the bus clock epoch is 1970.
}

// censusClient talks to the router-local ubus bus.
type censusClient struct {
	base string // e.g. https://192.168.1.1
	mac  string // gateway bridge MAC (network.topology join key; "" = match by IP)
	http *http.Client
}

func newCensusClient(base, routerMAC string, fallback *http.Client) *censusClient {
	if base == "" {
		base = "https://192.168.1.1"
	}
	hc := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // self-signed appliance
		},
	}
	if fallback != nil && fallback.Transport != nil {
		// Tests drive an httptest server (plain http): honor injected
		// transports, but keep our own timeout posture.
		hc.Transport = fallback.Transport
	}
	return &censusClient{base: strings.TrimSuffix(base, "/"), mac: strings.ToUpper(strings.TrimSpace(routerMAC)), http: hc}
}

// macHint is the configured gateway bridge MAC (uppercase, possibly ""):
// the honest join key for the gateway's own row in network.topology.
func (c *censusClient) macHint() string { return c.mac }

// ubusCall posts one JSON-RPC "call" envelope and returns the raw result.
func (c *censusClient) ubusCall(ctx context.Context, sid, object, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "call",
		"params":  []any{sid, object, method, params},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/ubus", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gfiber census: %s.%s: %w", object, method, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("gfiber census: %s.%s: read: %w", object, method, err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gfiber census: %s.%s: HTTP %d", object, method, res.StatusCode)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("gfiber census: %s.%s: decode: %w", object, method, err)
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("gfiber census: %s.%s: ubus error %d (%s)", object, method, envelope.Error.Code, envelope.Error.Message)
	}
	// ubus "call" results are [status, payload]; status 0 is success.
	var pair []json.RawMessage
	if err := json.Unmarshal(envelope.Result, &pair); err != nil || len(pair) == 0 {
		return nil, fmt.Errorf("gfiber census: %s.%s: unexpected result shape", object, method)
	}
	var status int
	if err := json.Unmarshal(pair[0], &status); err != nil || status != 0 {
		return nil, fmt.Errorf("gfiber census: %s.%s: ubus status %d", object, method, status)
	}
	if len(pair) < 2 {
		return nil, fmt.Errorf("gfiber census: %s.%s: missing result payload", object, method)
	}
	return pair[1], nil
}

// login mints an anonymous session (the zeros-sid is the bus's anonymous
// session; the SPA logs in through it with empty credentials).
func (c *censusClient) login(ctx context.Context) (string, error) {
	const anon = "00000000000000000000000000000000"
	payload, err := c.ubusCall(ctx, anon, "session", "login", map[string]string{"username": "", "password": ""})
	if err != nil {
		return "", err
	}
	var out struct {
		Session string `json:"ubus_rpc_session"`
	}
	if err := json.Unmarshal(payload, &out); err != nil || out.Session == "" {
		return "", fmt.Errorf("gfiber census: login returned no session")
	}
	return out.Session, nil
}

// topology fetches the client census with one fresh anonymous session.
func (c *censusClient) topology(ctx context.Context) ([]CensusRow, error) {
	sid, err := c.login(ctx)
	if err != nil {
		return nil, err
	}
	return c.topologyWith(ctx, sid)
}

// topologyWith dumps the census on an existing session (status() batches
// the cycle's bus reads over a single login).
func (c *censusClient) topologyWith(ctx context.Context, sid string) ([]CensusRow, error) {
	payload, err := c.ubusCall(ctx, sid, "data_repo.webinfo", "get_topology", map[string]any{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Results []struct {
			MACAddress  string `json:"macAddress"`
			Hostname    string `json:"hostname"`
			UpstreamID  string `json:"upstreamId"`
			Type        string `json:"type"`
			IPAddresses []struct {
				Address string `json:"address"`
				Version int    `json:"version"`
			} `json:"ipAddresses"`
			Connections []struct {
				Type     string `json:"type"`
				Uptime   int64  `json:"uptime"`
				Wireless *struct {
					Radio           string `json:"radio"`
					SSID            string `json:"ssid"`
					RSSI            int    `json:"rssi"`
					UplinkPhyRate   int    `json:"uplinkPhyRate"`
					DownlinkPhyRate int    `json:"downlinkPhyRate"`
				} `json:"wireless"`
			} `json:"connections"`
		} `json:"results"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("gfiber census: decode topology: %w", err)
	}
	rows := make([]CensusRow, 0, len(out.Results))
	for _, r := range out.Results {
		mac := strings.ToUpper(strings.TrimSpace(r.MACAddress))
		if mac == "" {
			continue
		}
		row := CensusRow{
			MAC:        mac,
			Hostname:   strings.TrimSpace(r.Hostname),
			Upstream:   strings.ToUpper(strings.TrimSpace(r.UpstreamID)),
			Type:       strings.TrimSpace(r.Type),
			IsUnitSelf: strings.EqualFold(strings.TrimSpace(r.Type), "Router") || strings.EqualFold(strings.TrimSpace(r.Type), "Extender"),
		}
		for _, ip := range r.IPAddresses {
			addr := strings.TrimSpace(ip.Address)
			if addr == "" {
				continue
			}
			// v4 already rides the cloud census (ARP/DHCP); keep the first
			// non-link-local, non-ULA v6 for the v6-only gap journal
			// (censusV6Only) - a ULA
			// (fd00::/8) is a local scheme, not a routable identity the
			// ledger should prefer over a real lease.
			if ip.Version == 6 && row.IPv6 == "" && !strings.HasPrefix(strings.ToLower(addr), "fe80:") && !strings.HasPrefix(strings.ToLower(addr), "fd") {
				row.IPv6 = addr
			}
		}
		for _, cn := range r.Connections {
			row.AssocEpoch = cn.Uptime // last seen connection's association stamp
			switch strings.ToLower(strings.TrimSpace(cn.Type)) {
			case "ethernet":
				row.Ethernet = true
			case "wireless":
				if cn.Wireless != nil {
					row.Band = censusBand(cn.Wireless.Radio)
					row.SignalDbm = cn.Wireless.RSSI
					row.SSID = strings.TrimSpace(cn.Wireless.SSID)
					row.PhyUpMbps = cn.Wireless.UplinkPhyRate
					row.PhyDownMbps = cn.Wireless.DownlinkPhyRate
				}
			}
			if row.Ethernet || row.Band != "" {
				break
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// censusBand maps the bus radio label to the contract band strings.
func censusBand(radio string) string {
	switch strings.ToLower(strings.TrimSpace(radio)) {
	case "2.4ghz", "2g", "2.4 ghz":
		return "2.4 GHz"
	case "5ghz", "5g":
		return "5 GHz"
	case "6ghz", "6g":
		return "6 GHz"
	}
	return ""
}
