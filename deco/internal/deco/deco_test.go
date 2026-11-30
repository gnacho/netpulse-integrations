package deco

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// --- pure crypto / payload helpers -----------------------------------------

func TestSUEncryptMatchesReference(t *testing.T) {
	// Vector computed from the device's own tpencrypt.js (the source of
	// truth), so a regression in the XOR/pad logic is caught in CI.
	const (
		key      = "a3F9k2Lm8Qw1Zx4V"
		value    = "e10adc3949ba59abbe56e057f20f883e" // md5("123456")
		alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		want     = "EC4aPTDWMqVSxDX0fkSRkPSQjNPjHHMk"
	)
	if got := suEncrypt(key, value, alphabet); got != want {
		t.Fatalf("suEncrypt = %q, want %q", got, want)
	}
	// The shorter side is padded with 0xBB up to the longer length, so a
	// 16-char key against a 32-char value must not panic and must still
	// produce 32 characters.
	if got := suEncrypt("k3y3vAlUeFOrTeSt", value, alphabet); len(got) != len(value) {
		t.Fatalf("suEncrypt length = %d, want %d", len(got), len(value))
	}
	// Deterministic: same inputs, same output.
	if a, b := suEncrypt(key, value, alphabet), suEncrypt(key, value, alphabet); a != b {
		t.Fatalf("suEncrypt not deterministic: %q vs %q", a, b)
	}
}

func TestAesRoundtrip(t *testing.T) {
	const (
		key   = "0123456789abcdef"
		iv    = "fedcba9876543210"
		plain = `{"error_code":0,"result":{"device_list":[]}}`
	)
	enc, err := aesEncryptB64(key, iv, plain)
	if err != nil {
		t.Fatalf("aesEncryptB64: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(enc); err != nil {
		t.Fatalf("ciphertext is not valid base64: %v", err)
	}
	got, err := aesDecryptB64(key, iv, enc)
	if err != nil {
		t.Fatalf("aesDecryptB64: %v", err)
	}
	if got != plain {
		t.Fatalf("roundtrip = %q, want %q", got, plain)
	}
}

func TestAesDecryptRejectsBadPadding(t *testing.T) {
	// A well-formed AES block that does not carry valid PKCS#7 padding must
	// be rejected rather than silently returning garbage.
	const key = "0123456789abcdef"
	const iv = "fedcba9876543210"
	enc, _ := aesEncryptB64(key, iv, "ok")
	raw, _ := base64.StdEncoding.DecodeString(enc)
	// Corrupt the final byte so the padding check fails.
	raw[len(raw)-1] ^= 0xFF
	if _, err := aesDecryptB64(key, iv, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("aesDecryptB64 accepted corrupt padding, want error")
	}
}

func TestMacNorm(t *testing.T) {
	for in, want := range map[string]string{
		"B0-19-21-88-4E-D4":    "B01921884ED4",
		"  ab-cd-ef-00-11-22 ": "ABCDEF001122",
		"":                     "",
	} {
		if got := macNorm(in); got != want {
			t.Errorf("macNorm(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBandName(t *testing.T) {
	for in, want := range map[string]string{
		"band2_4": "2.4 GHz",
		"band5":   "5 GHz",
		"wired":   "",
		"":        "",
	} {
		if got := bandName(in); got != want {
			t.Errorf("bandName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSignalDbm(t *testing.T) {
	for level, want := range map[int]int{
		0:  -80,
		1:  -70,
		2:  -60,
		3:  -50,
		-1: -80, // out of range clamps to the weakest bar
		9:  -80,
	} {
		if got := signalDbm(level); got != want {
			t.Errorf("signalDbm(%d) = %d, want %d", level, got, want)
		}
	}
}

func TestProtoName(t *testing.T) {
	for in, want := range map[string]string{
		"dynamic_ip": "dhcp",
		"static_ip":  "static",
		"pppoe":      "pppoe",
		"custom":     "custom", // unknown values pass through
	} {
		if got := protoName(in); got != want {
			t.Errorf("protoName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestB64(t *testing.T) {
	for in, want := range map[string]string{
		base64.StdEncoding.EncodeToString([]byte("Dans")): "Dans",
		"":             "",
		"not-base64!!": "", // invalid degrades to ""
	} {
		if got := b64(in); got != want {
			t.Errorf("b64(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMergeClients(t *testing.T) {
	mk := func(mac string, online bool) meshClient {
		var c meshClient
		c.MAC = mac
		c.Online = online
		return c
	}
	// Disjoint MACs: combined, first-seen order preserved.
	got := mergeClients(
		[]meshClient{mk("aa-bb-cc-dd-ee-ff", true), mk("11-22-33-44-55-66", true)},
		[]meshClient{mk("99-88-77-66-55-44", true)},
	)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].MAC != "aa-bb-cc-dd-ee-ff" || got[2].MAC != "99-88-77-66-55-44" {
		t.Errorf("order = %+v, want first-seen preserved", got)
	}

	// Duplicate MAC: the online entry wins, an offline one never replaces it.
	offline := mk("aa-bb-cc-dd-ee-ff", false)
	offline.IP = "stale-ip"
	online := mk("aa-bb-cc-dd-ee-ff", true)
	online.IP = "live-ip"
	got = mergeClients([]meshClient{offline}, []meshClient{online})
	if len(got) != 1 || got[0].IP != "live-ip" {
		t.Errorf("dup = %+v, want single live-ip entry", got)
	}

	// The reverse: an online entry already present must not be clobbered by an
	// offline duplicate.
	got = mergeClients([]meshClient{online}, []meshClient{offline})
	if len(got) != 1 || got[0].IP != "live-ip" {
		t.Errorf("dup = %+v, want single live-ip entry", got)
	}

	// Empty MACs are dropped, never indexed.
	got = mergeClients(nil, []meshClient{mk("", true), mk("aa-bb-cc-dd-ee-ff", true)})
	if len(got) != 1 || got[0].MAC != "aa-bb-cc-dd-ee-ff" {
		t.Errorf("empty-mac = %+v, want only the valid MAC", got)
	}
}

func TestBuildPayload(t *testing.T) {
	master := unit{
		DeviceID: "abc123", MAC: "b0-19-21-88-4e-d4", Role: "master",
		DeviceModel: "S7", SoftwareVer: "1.6.3 Build 20260327",
		IP: "192.168.1.15", BSSID2G: "b0-19-21-88-4e-78", BSSID5G: "b0-19-21-88-8e-74",
		CustomNick: base64.StdEncoding.EncodeToString([]byte("Dans")),
	}
	slave := unit{
		DeviceID: "def456", MAC: "b0-19-21-88-99-99", Role: "slave",
		Connection: []string{"wired"},
	}
	client := meshClient{
		MAC: "aa-bb-cc-dd-ee-ff", IP: "192.168.1.50",
		Name: base64.StdEncoding.EncodeToString([]byte("phone")), Online: true,
		Linked: struct {
			SignalLevel struct {
				Band24 int `json:"band2_4"`
				Band5  int `json:"band5"`
			} `json:"signal_level"`
			Connection []string `json:"connection_type"`
			DeviceID   string   `json:"device_id"`
		}{
			SignalLevel: struct {
				Band24 int `json:"band2_4"`
				Band5  int `json:"band5"`
			}{Band24: 3},
			Connection: []string{"band2_4"},
			DeviceID:   "abc123", // associated with the master unit
		},
	}
	wl := &wlan{}
	wl.Band24.Host.Enable = true
	wl.Band24.Backhaul.Channel = 6
	wl.Band24.Host.SSID = base64.StdEncoding.EncodeToString([]byte("SKY67NSU"))
	wl.Band51.Host.Enable = true
	wl.Band51.Backhaul.Channel = 48
	wl.Band51.Host.SSID = base64.StdEncoding.EncodeToString([]byte("SKY67NSU"))
	wan := &wanV4{}
	wan.Wan.DialType = "dynamic_ip"
	wan.Wan.IPInfo = ipInfo{IP: "203.0.113.10", Gateway: "198.51.100.1", DNS1: "1.1.1.1", DNS2: "8.8.8.8"}

	cpu31, mem58 := "0.31", "0.58"
	perf := &performance{CPUUsage: &cpu31, MemUsage: &mem58}

	data := buildPayload([]unit{master, slave}, []meshClient{client}, wl, wan, perf)

	if data.System == nil || data.System.Board == nil {
		t.Fatal("missing system/board")
	}
	// Vitals: Deco's 0-1 fractions must land as CPU=31 % and the memory
	// encoding (total=100, used=58, available=42) the server's memUsagePct
	// turns back into 58 %.
	if data.System.CPU == nil || *data.System.CPU != 31 {
		t.Errorf("cpu = %v, want 31", data.System.CPU)
	}
	if data.System.SysInfo == nil {
		t.Fatal("missing SysInfo for memory")
	}
	m := data.System.SysInfo.Memory
	if m.Total != 100 || m.Used != 58 || m.Available != 42 {
		t.Errorf("memory = %+v, want total=100 used=58 available=42", m)
	}
	// Out-of-range and malformed fractions must degrade to "no measurement"
	// instead of a bogus 0 %.
	for _, in := range []string{"1.7", "abc"} {
		if pct, ok := fracPct(&in); ok || pct != 0 {
			t.Errorf("fracPct(%q) = %d,%v, want 0,false", in, pct, ok)
		}
	}
	if _, ok := fracPct(nil); ok {
		t.Error("fracPct(nil) accepted")
	}
	if got := data.System.Board.Model; got != "Deco S7" {
		t.Errorf("model = %q, want %q", got, "Deco S7")
	}
	if got := data.System.Board.Hostname; got != "Dans" {
		t.Errorf("hostname = %q, want %q", got, "Dans")
	}
	if got := data.System.Backhaul; got != "cable" {
		t.Errorf("backhaul = %q, want %q", got, "cable")
	}
	if len(data.Wireless.Radios) != 2 {
		t.Fatalf("radios = %d, want 2", len(data.Wireless.Radios))
	}
	if wc, ok := data.Wireless.Clients["AABBCCDDEEFF"]; !ok {
		t.Fatal("wireless client missing")
	} else {
		if wc.Band != "2.4 GHz" || wc.SignalDbm != -50 {
			t.Errorf("client band/signal = %q/%d, want 2.4 GHz/-50", wc.Band, wc.SignalDbm)
		}
		// Per-router association: Iface must be the MAC of the unit the client
		// is linked to (the master), and SSID the band's SSID.
		if wc.Iface != "B01921884ED4" {
			t.Errorf("client Iface = %q, want B01921884ED4 (master)", wc.Iface)
		}
		if wc.SSID != "SKY67NSU" {
			t.Errorf("client SSID = %q, want SKY67NSU", wc.SSID)
		}
	}
	if data.Arp["AABBCCDDEEFF"] != "192.168.1.50" {
		t.Errorf("arp = %v, want 192.168.1.50", data.Arp["AABBCCDDEEFF"])
	}
	if data.DHCP == nil || data.DHCP.Leases[0].Hostname != "phone" {
		t.Errorf("dhcp lease wrong: %+v", data.DHCP)
	}
	if data.Wan == nil || data.Wan.Proto != "dhcp" || data.Wan.IP != "203.0.113.10" {
		t.Errorf("wan wrong: %+v", data.Wan)
	}
	if len(data.Wan.DNS) != 2 {
		t.Errorf("wan dns = %v, want 2 entries", data.Wan.DNS)
	}
}

// --- full login + poll against a mocked device -----------------------------

// mockDeco plays the role of a Deco mesh for the login handshake and the four
// read endpoints. It derives the client's AES key/IV from the RSA key-exchange
// step and answers /admin calls with base64(AES(JSON)) exactly like firmware,
// so the whole crypto path is exercised in CI.
type mockDeco struct {
	priv     *rsa.PrivateKey
	key3     string
	alphabet string
	password string

	mu     sync.Mutex
	aesKey string
	aesIV  string
	// apiResults maps "area/form" to the JSON object the device returns for
	// that call (the inner "result" value is wrapped automatically).
	apiResults map[string]any
	// refusePerUnitClientList makes the device reject client/client_list when
	// it is scoped to a specific unit (device_mac != "default"), like a
	// firmware build that does not support the scoped form. The poller must
	// then fall back to the mesh-wide list.
	refusePerUnitClientList bool
}

// deviceMAC extracts the device_mac a /admin read was scoped to from the
// decrypted request JSON. The poller sends it as a flat string field.
func deviceMAC(plain string) (string, bool) {
	var req struct {
		DeviceMAC string `json:"device_mac"`
	}
	if err := json.Unmarshal([]byte(plain), &req); err != nil {
		return "", false
	}
	return req.DeviceMAC, req.DeviceMAC != ""
}

func newMockDeco(password string, results map[string]any) (*mockDeco, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &mockDeco{
		priv:       priv,
		key3:       "k3y3vAlUeFOrTeStInG0123456",
		alphabet:   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
		password:   password,
		apiResults: results,
	}, nil
}

func (m *mockDeco) decryptRSA(t *testing.T, hexCipher string) string {
	t.Helper()
	raw, err := hex.DecodeString(hexCipher)
	if err != nil {
		t.Fatalf("device: ciphertext not hex: %v", err)
	}
	plain, err := rsa.DecryptPKCS1v15(rand.Reader, m.priv, raw)
	if err != nil {
		t.Fatalf("device: RSA decrypt: %v", err)
	}
	return string(plain)
}

func (m *mockDeco) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b := string(body)
		q := r.URL.Query()

		// ---- /admin/<area> API calls --------------------------------------
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			area := strings.TrimPrefix(r.URL.Path, "/admin/")
			form := q.Get("form")
			key, iv := m.sessionKey(t)
			// The client's request body is "sign=<hex>&data=<b64>"; decrypt
			// the data to confirm the client and device agree on the key.
			data := b
			if i := strings.Index(b, "data="); i >= 0 {
				data = b[i+len("data="):]
			}
			plain, err := aesDecryptB64(key, iv, data)
			if err != nil {
				t.Errorf("device could not decrypt client payload for %s/%s: %v", area, form, err)
			}
			// Deco scopes a read to one unit via the request's device_mac. The
			// mock honours that: a result keyed "area/form@<device_mac>" wins
			// over the mesh-wide "area/form" default, so tests can assert the
			// per-unit client lists are combined rather than the shared table.
			// A firmware that refuses the unit-scoped client form answers an
			// error for device_mac != "default" on that endpoint.
			if m.refusePerUnitClientList && area == "client" && form == "client_list" {
				if dm, ok := deviceMAC(plain); ok && dm != "default" {
					out, _ := json.Marshal(map[string]any{"error_code": 90001})
					enc, e := aesEncryptB64(key, iv, string(out))
					if e != nil {
						t.Fatalf("device encrypt: %v", e)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(enc))
					return
				}
			}
			result := m.apiResults[area+"/"+form]
			if dm, ok := deviceMAC(plain); ok && dm != "default" {
				if r, has := m.apiResults[area+"/"+form+"@"+dm]; has {
					result = r
				}
			}
			if result == nil {
				// Endpoint not served for this scope: answer like firmware does
				// for an unsupported form (a non-success error_code).
				out, _ := json.Marshal(map[string]any{"error_code": 90001})
				enc, e := aesEncryptB64(key, iv, string(out))
				if e != nil {
					t.Fatalf("device encrypt: %v", e)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(enc))
				return
			}
			resp := map[string]any{"error_code": 0, "result": result}
			out, _ := json.Marshal(resp)
			enc, err := aesEncryptB64(key, iv, string(out))
			if err != nil {
				t.Fatalf("device encrypt: %v", err)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(enc))
			return
		}

		// ---- login handshake ---------------------------------------------
		code, asyn := q.Get("code"), q.Get("asyn")
		switch {
		case code == "7" && asyn == "1":
			// 401 challenge: line 4 is the key, line 5 the alphabet.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("err\r\n\r\n\r\n" + m.key3 + "\r\n" + m.alphabet))
		case code == "16" && asyn == "0" && b == "enable":
			_, _ = w.Write([]byte("00000\r\n"))
		case code == "16" && asyn == "0" && b == "get":
			nn := m.priv.N.Text(16)
			ee := strconv.FormatInt(int64(m.priv.E), 16)
			_, _ = w.Write([]byte("00000\r\n" + ee + "\r\n" + nn + "\r\n0"))
		case code == "7" && asyn == "0" && q.Get("id") != "":
			// Password check: the body is RSA(password). Decrypt it to prove
			// the client's rsaEncrypt is correct, then accept or reject
			// exactly as firmware would.
			got := m.decryptRSA(t, b)
			if got == m.password {
				_, _ = w.Write([]byte("00000\r\n"))
			} else {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("90001\r\n")) // firmware-style rejection
			}
		case code == "16" && asyn == "0" && q.Get("id") != "" && strings.HasPrefix(b, "set "):
			// AES key exchange: body is "set " + RSA("k=<key>&i=<iv>").
			kv := m.decryptRSA(t, b[len("set "):])
			k, i := "", ""
			for _, part := range strings.Split(kv, "&") {
				if strings.HasPrefix(part, "k=") {
					k = strings.TrimPrefix(part, "k=")
				} else if strings.HasPrefix(part, "i=") {
					i = strings.TrimPrefix(part, "i=")
				}
			}
			m.mu.Lock()
			m.aesKey, m.aesIV = k, i
			m.mu.Unlock()
			_, _ = w.Write([]byte("00000\r\n"))
		default:
			t.Errorf("device: unexpected login request code=%q asyn=%q body=%q", code, asyn, b)
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

func (m *mockDeco) sessionKey(t *testing.T) (string, string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.aesKey == "" || m.aesIV == "" {
		t.Fatal("device: AES key/IV not exchanged yet")
	}
	return m.aesKey, m.aesIV
}

func TestPollAgainstMockDeco(t *testing.T) {
	const password = "s3cr3t-deco-pass"
	results := map[string]any{
		"device/device_list": map[string]any{
			"device_list": []map[string]any{
				{
					"device_id": "abc", "mac": "b0-19-21-88-4e-d4", "role": "master",
					"device_model": "S7", "software_ver": "1.6.3", "ip": "192.168.1.15",
					"bssid_2g": "b0-19-21-88-4e-78", "bssid_5g": "b0-19-21-88-8e-74",
					"custom_nickname": base64.StdEncoding.EncodeToString([]byte("Dans")),
				},
				{
					"device_id": "def", "mac": "b0-19-21-88-99-99", "role": "slave",
					"connection_type": []string{"wired"},
				},
			},
		},
		// Per-unit client lists: each unit reports the clients it currently has
		// attached. The poller must combine these two into the connected set.
		"client/client_list@b0-19-21-88-4e-d4": map[string]any{
			"client_list": []map[string]any{
				{
					"mac": "aa-bb-cc-dd-ee-ff", "ip": "192.168.1.50",
					"name": base64.StdEncoding.EncodeToString([]byte("phone")), "online": true,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 2, "band5": 0},
						"connection_type": []string{"band2_4"},
						"device_id":       "abc",
					},
				},
			},
		},
		"client/client_list@b0-19-21-88-99-99": map[string]any{
			"client_list": []map[string]any{
				{
					"mac": "11-22-33-44-55-66", "ip": "192.168.1.51",
					"name": base64.StdEncoding.EncodeToString([]byte("tablet")), "online": true,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 3, "band5": 0},
						"connection_type": []string{"band2_4"},
						"device_id":       "def",
					},
				},
			},
		},
		// The mesh-wide table (device_mac "default") is the DHCP cache: it also
		// carries a stale device ("James-S-23") that is offline. The poller
		// must NOT use this as the source of truth, so that stale entry must
		// never reach the payload.
		"client/client_list": map[string]any{
			"client_list": []map[string]any{
				{
					"mac": "aa-bb-cc-dd-ee-ff", "ip": "192.168.1.50",
					"name": base64.StdEncoding.EncodeToString([]byte("phone")), "online": true,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 2, "band5": 0},
						"connection_type": []string{"band2_4"},
					},
				},
				{
					"mac": "de-ca-f0-0d-00-23", "ip": "192.168.1.99",
					"name": base64.StdEncoding.EncodeToString([]byte("James-S-23")), "online": false,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 0, "band5": 0},
						"connection_type": []string{},
					},
				},
			},
		},
		"wireless/wlan": map[string]any{
			"band2_4": map[string]any{
				"host":     map[string]any{"ssid": base64.StdEncoding.EncodeToString([]byte("home")), "enable": true},
				"backhaul": map[string]any{"channel": 6},
			},
			"band5_1": map[string]any{
				"host":     map[string]any{"ssid": base64.StdEncoding.EncodeToString([]byte("home-5")), "enable": true},
				"backhaul": map[string]any{"channel": 48},
			},
		},
		"network/wan_ipv4": map[string]any{
			"wan": map[string]any{
				"dial_type": "dynamic_ip",
				"ip_info":   map[string]any{"ip": "203.0.113.10", "gateway": "198.51.100.1", "dns1": "1.1.1.1", "dns2": "8.8.8.8"},
			},
			"lan": map[string]any{"ip_info": map[string]any{"ip": "192.168.1.1"}},
		},
		"network/performance": map[string]any{
			"cpu_usage": "0.31",
			"mem_usage": "0.58",
		},
	}

	mock, err := newMockDeco(password, results)
	if err != nil {
		t.Fatalf("newMockDeco: %v", err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(mock.handler(t)))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	p := New(Config{Host: host, Password: password, Insecure: true})
	data, err := p.Poll(t.Context())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if data == nil {
		t.Fatal("Poll returned nil payload")
	}

	// Sanity: every section the mock served must have made it into the
	// neutral payload, proving login + crypto + decode all worked.
	if data.System == nil || data.System.Board == nil || data.System.Board.Model != "Deco S7" {
		t.Errorf("system/board wrong: %+v", data.System)
	}
	if len(data.Wireless.Radios) != 2 {
		t.Errorf("radios = %d, want 2", len(data.Wireless.Radios))
	}
	if _, ok := data.Wireless.Clients["AABBCCDDEEFF"]; !ok {
		t.Error("wireless client AABBCCDDEEFF (master unit) missing")
	}
	// The tablet is attached to the slave unit: it must appear in the
	// combined per-unit client set, on the slave's radio.
	if wc, ok := data.Wireless.Clients["112233445566"]; !ok {
		t.Error("wireless client 112233445566 (slave unit) missing")
	} else if wc.Iface != "B01921889999" {
		t.Errorf("tablet Iface = %q, want B01921889999 (slave unit)", wc.Iface)
	}
	if data.Arp["112233445566"] != "192.168.1.51" {
		t.Errorf("arp[112233445566] = %q, want 192.168.1.51", data.Arp["112233445566"])
	}
	// The stale cached device ("James-S-23") lives only in the mesh-wide
	// DHCP table and is offline: it must NOT be reported as connected, on
	// any of ARP, DHCP leases or wireless clients.
	if ip, ok := data.Arp["DECAF00D0023"]; ok {
		t.Errorf("stale device DECAF00D0023 present in arp with ip %q; want absent", ip)
	}
	if _, ok := data.Wireless.Clients["DECAF00D0023"]; ok {
		t.Error("stale device DECAF00D0023 present in wireless clients; want absent")
	}
	if data.DHCP != nil {
		for _, l := range data.DHCP.Leases {
			if l.MAC == "DECAF00D0023" {
				t.Errorf("stale device DECAF00D0023 present in DHCP leases; want absent")
			}
		}
	}
	if data.Wan == nil || data.Wan.IP != "203.0.113.10" {
		t.Errorf("wan wrong: %+v", data.Wan)
	}
	if data.System.CPU == nil || *data.System.CPU != 31 {
		t.Errorf("cpu = %v, want 31 (from fraction 0.31)", data.System.CPU)
	}
	if data.System.SysInfo == nil {
		t.Fatal("missing SysInfo")
	}
	if m := data.System.SysInfo.Memory; m.Total != 100 || m.Used != 58 || m.Available != 42 {
		t.Errorf("memory = %+v, want total=100 used=58 available=42", m)
	}
}

// TestPollFallbackWhenPerUnitRefused covers a firmware build that rejects the
// unit-scoped client form. The poller must fall back to the mesh-wide list so
// it still reports clients — and the online gate must still drop the stale
// cached device that only the mesh-wide table carries.
func TestPollFallbackWhenPerUnitRefused(t *testing.T) {
	const password = "s3cr3t-deco-pass"
	results := map[string]any{
		"device/device_list": map[string]any{
			"device_list": []map[string]any{
				{
					"device_id": "abc", "mac": "b0-19-21-88-4e-d4", "role": "master",
					"device_model": "S7", "software_ver": "1.6.3", "ip": "192.168.1.15",
					"bssid_2g": "b0-19-21-88-4e-78", "bssid_5g": "b0-19-21-88-8e-74",
				},
			},
		},
		// Mesh-wide table: one live client plus a stale cached device (offline,
		// cached IP) that must not be reported as connected.
		"client/client_list": map[string]any{
			"client_list": []map[string]any{
				{
					"mac": "aa-bb-cc-dd-ee-ff", "ip": "192.168.1.50",
					"name": base64.StdEncoding.EncodeToString([]byte("phone")), "online": true,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 2, "band5": 0},
						"connection_type": []string{"band2_4"},
						"device_id":       "abc",
					},
				},
				{
					"mac": "de-ca-f0-0d-00-23", "ip": "192.168.1.99",
					"name": base64.StdEncoding.EncodeToString([]byte("James-S-23")), "online": false,
					"linked_device_info": map[string]any{
						"signal_level":    map[string]any{"band2_4": 0, "band5": 0},
						"connection_type": []string{},
					},
				},
			},
		},
		"wireless/wlan": map[string]any{
			"band2_4": map[string]any{
				"host":     map[string]any{"ssid": base64.StdEncoding.EncodeToString([]byte("home")), "enable": true},
				"backhaul": map[string]any{"channel": 6},
			},
		},
		"network/wan_ipv4": map[string]any{
			"wan": map[string]any{
				"dial_type": "dynamic_ip",
				"ip_info":   map[string]any{"ip": "203.0.113.10", "gateway": "198.51.100.1", "dns1": "1.1.1.1", "dns2": "8.8.8.8"},
			},
			"lan": map[string]any{"ip_info": map[string]any{"ip": "192.168.1.1"}},
		},
		"network/performance": map[string]any{"cpu_usage": "0.31", "mem_usage": "0.58"},
	}

	mock, err := newMockDeco(password, results)
	if err != nil {
		t.Fatalf("newMockDeco: %v", err)
	}
	mock.refusePerUnitClientList = true
	ts := httptest.NewTLSServer(http.HandlerFunc(mock.handler(t)))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	p := New(Config{Host: host, Password: password, Insecure: true})
	data, err := p.Poll(t.Context())
	if err != nil {
		t.Fatalf("Poll (per-unit refused): %v", err)
	}
	if data == nil {
		t.Fatal("Poll returned nil payload")
	}
	// The live client must still be present (ARP + wireless) even though we fell
	// back to the mesh-wide table.
	if data.Arp["AABBCCDDEEFF"] != "192.168.1.50" {
		t.Errorf("arp[AABBCCDDEEFF] = %q, want 192.168.1.50", data.Arp["AABBCCDDEEFF"])
	}
	if _, ok := data.Wireless.Clients["AABBCCDDEEFF"]; !ok {
		t.Error("wireless client AABBCCDDEEFF missing after fallback")
	}
	// The stale cached device must still be excluded by the online gate.
	if ip, ok := data.Arp["DECAF00D0023"]; ok {
		t.Errorf("stale device DECAF00D0023 present in arp with ip %q; want absent", ip)
	}
	if _, ok := data.Wireless.Clients["DECAF00D0023"]; ok {
		t.Error("stale device DECAF00D0023 present in wireless clients; want absent")
	}
	if data.DHCP != nil {
		for _, l := range data.DHCP.Leases {
			if l.MAC == "DECAF00D0023" {
				t.Errorf("stale device DECAF00D0023 present in DHCP leases; want absent")
			}
		}
	}
}

func TestPollWrongPassword(t *testing.T) {
	mock, err := newMockDeco("correct-password", map[string]any{"device/device_list": []any{}})
	if err != nil {
		t.Fatalf("newMockDeco: %v", err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(mock.handler(t)))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	p := New(Config{Host: host, Password: "wrong-password", Insecure: true})
	_, err = p.Poll(t.Context())
	if err == nil {
		t.Fatal("Poll succeeded with wrong password, want error")
	}
}
