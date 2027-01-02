package opnsense

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gnacho/netpulse/agent/probe"
)

type Config struct {
	Host         string
	APIKey       string
	APISecret    string
	Insecure     bool
	CACert       string
	CertFP       string
	Timeout      time.Duration
	WANInterface string
	// TrafficInterfaces: logical OPNsense interface names whose per-host rates
	// feed the client traffic section, comma separated ("lan", "lan,opt1").
	// OPNsense accepts them in one call. Empty means "lan".
	TrafficInterfaces string
}

type Poller struct {
	cfg    Config
	base   string
	client *http.Client
	// trafficClient: traffic/top tarda lo que tarde iftop en muestrear (2 s)
	// más las resoluciones inversas, y el script se corta a los 10 s, así que
	// necesita más margen que el resto de peticiones.
	trafficClient *http.Client
	err           error
	now           func() time.Time

	mu   sync.Mutex
	prev *wanSample
	// bw: bytes acumulados por MAC, integrados a partir de la tasa medida.
	// bwAt: instante de la última muestra buena de tráfico por cliente.
	bw   map[string]bwCounters
	bwAt time.Time
}

// bwCounters: bytes acumulados de un cliente. La API no da contadores de por
// vida para un host, solo tasas, así que el pusher integra cada muestra y
// guarda el total en el formato que espera el servidor (#65).
type bwCounters struct {
	rx, tx float64
}

type wanSample struct {
	rx, tx uint64
	at     time.Time
}

type AuthenticationError struct{ message string }

func (e *AuthenticationError) Error() string  { return e.message }
func (e *AuthenticationError) Terminal() bool { return true }

func New(cfg Config) *Poller {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if strings.TrimSpace(cfg.TrafficInterfaces) == "" {
		cfg.TrafficInterfaces = defaultTrafficInterfaces
	}
	base, err := normalizeBase(cfg.Host)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsConfig, tlsErr := buildTLSConfig(cfg)
	if err == nil {
		err = tlsErr
	}
	transport.TLSClientConfig = tlsConfig
	return &Poller{
		cfg:           cfg,
		base:          base,
		client:        &http.Client{Timeout: cfg.Timeout, Transport: transport},
		trafficClient: &http.Client{Timeout: trafficTimeout, Transport: transport},
		err:           err,
		now:           time.Now,
	}
}

func normalizeBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("opnsense: host is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("opnsense: invalid host: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("opnsense: host must be an https URL without credentials, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func buildTLSConfig(cfg Config) (*tls.Config, error) {
	caCert := strings.TrimSpace(cfg.CACert)
	certFP := strings.TrimSpace(cfg.CertFP)
	if caCert != "" && certFP != "" {
		return nil, errors.New("opnsense: ca_cert and cert_fp are mutually exclusive")
	}
	if certFP != "" {
		fingerprint, err := parseCertFP(certFP)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // the exact certificate is verified below
			MinVersion:         tls.VersionTLS12,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return errors.New("opnsense: TLS peer sent no certificate")
				}
				sum := sha256.Sum256(state.PeerCertificates[0].Raw)
				if got := hex.EncodeToString(sum[:]); got != fingerprint {
					return fmt.Errorf("opnsense: certificate fingerprint %s does not match cert_fp", got)
				}
				return nil
			},
		}, nil
	}
	if caCert != "" {
		encoded, err := os.ReadFile(caCert)
		if err != nil {
			return nil, fmt.Errorf("opnsense: read CA certificate: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(encoded) {
			return nil, errors.New("opnsense: CA file contains no valid certificates")
		}
		return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, nil
	}
	if cfg.Insecure {
		return &tls.Config{InsecureSkipVerify: true}, nil //nolint:gosec // explicit opt-out
	}
	return nil, nil
}

func parseCertFP(raw string) (string, error) {
	// Operators copy the fingerprint from the GUI, which prints it as
	// AB:CD:... so separators are accepted and dropped.
	fingerprint := strings.ToLower(raw)
	fingerprint = strings.NewReplacer(":", "", " ", "", "\t", "").Replace(fingerprint)
	decoded, err := hex.DecodeString(fingerprint)
	if err != nil || len(decoded) != sha256.Size {
		return "", fmt.Errorf("opnsense: cert_fp must be a SHA-256 certificate fingerprint (64 hex characters, colons optional)")
	}
	return fingerprint, nil
}

type systemInformation struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
}

type interfaceStats struct {
	Name    string      `json:"name"`
	Network string      `json:"network"`
	Flags   string      `json:"flags"`
	RxBytes json.Number `json:"received-bytes"`
	TxBytes json.Number `json:"sent-bytes"`
	RxErr   json.Number `json:"received-errors"`
	TxErr   json.Number `json:"sent-errors"`
}

type interfaceStatistics struct {
	Statistics map[string]interfaceStats `json:"statistics"`
}

type arpResponse struct {
	Rows []struct {
		MAC     string `json:"mac"`
		IP      string `json:"ip"`
		Intf    string `json:"intf"`
		Expired bool   `json:"expired"`
	} `json:"rows"`
}

// systemResources: memoria del firewall. `total` llega como cadena y `used`
// como número, así que json.Number acepta las dos formas (#55).
type systemResources struct {
	Memory struct {
		Total json.Number `json:"total"`
		Used  json.Number `json:"used"`
	} `json:"memory"`
}

// temperatureReading: una entrada por sensor, con la temperatura como cadena
// decimal.
type temperatureReading struct {
	Temperature json.Number `json:"temperature"`
	Type        string      `json:"type"`
}

// systemTime: uptime y carga media. OPNsense formatea el uptime ya calculado
// (formatUptime() en el controlador del core) y la carga como tres decimales
// separados por coma, o "N/A" cuando no puede leer vm.loadavg (#55).
type systemTime struct {
	Uptime  string `json:"uptime"`
	LoadAvg string `json:"loadavg"`
}

// cpuSample: un evento del stream de cpu_usage. `total` es el porcentaje
// ocupado (100 - idle) que calcula el script que lo sirve, y el resto son los
// componentes de ese tiempo.
type cpuSample struct {
	Total int `json:"total"`
	Idle  int `json:"idle"`
}

// gatewayRow: una puerta de enlace con lo que mide dpinger. `defaultgw` marca la
// que está en uso ahora mismo, una por familia IP. Sin monitor, o sin datos
// todavía, delay y loss llegan como "~" (#121).
type gatewayRow struct {
	IPProtocol string `json:"ipprotocol"`
	DefaultGW  bool   `json:"defaultgw"`
	Delay      string `json:"delay"`
	Loss       string `json:"loss"`
}

type gatewaySearch struct {
	Rows []gatewayRow `json:"rows"`
}

const (
	systemTimePath = "/api/diagnostics/system/system_time"
	// gatewaysPath: a diferencia de routes/gateway/status, dice cuál es la
	// puerta por defecto. Los dos piden el mismo privilegio.
	gatewaysPath = "/api/routing/settings/search_gateway"
	// cpuStreamPath sirve un evento por segundo y no termina solo: se corta en
	// cuanto llega el primer dato.
	cpuStreamPath = "/api/diagnostics/cpu_usage/stream"
	// cpuStreamWait acota esa lectura. El bucle del pusher se queda esperando
	// el evento, así que no puede colgarse con el stream abierto.
	cpuStreamWait  = 5 * time.Second
	trafficTopPath = "/api/diagnostics/traffic/top/"
	// trafficTimeout: iftop muestrea 2 s y el script se corta a los 10 s (más
	// las resoluciones inversas), así que esta petición necesita más margen que
	// el resto.
	trafficTimeout = 12 * time.Second
	// defaultTrafficInterfaces: la interfaz lógica que OPNsense asigna a la LAN
	// por defecto. Un firewall con la LAN renombrada solo tiene que decirlo.
	defaultTrafficInterfaces = "lan"
	// networkInsightPath: raíz del endpoint "top" de Network Insight. El resto
	// de la ruta lo arma insightPath (provider/from/to/fields/measure/max).
	networkInsightPath = "/api/diagnostics/networkinsight/top/FlowSourceAddrTotals/"
	// networkInsightMaxHits: top-N de hosts que se piden. Los hosts que quedan
	// fuera caen en la fila "everything else" (src_addr vacío), que no es un
	// cliente y se descarta.
	networkInsightMaxHits = 500
	// networkInsightWindow: la ventana fija "hoy" (medianoche UTC a ahora) en
	// segundos. Fija, no rodante, para que el total por host sea monótono
	// dentro del día y el reset de medianoche lo absorba el server como hace
	// con el periodo de nlbwmon.
	networkInsightWindow = 86400
)

// trafficInterface: respuesta de traffic/top por interfaz. `status` es "ok" o
// "timeout" (iftop no respondió a tiempo).
type trafficInterface struct {
	Status  string          `json:"status"`
	Records []trafficRecord `json:"records"`
}

// trafficRecord: un host de esa interfaz tal como lo mide iftop en una ventana
// de 2 s. Las tasas van en bit/s y `cumulative_bytes` cubre SOLO esa ventana,
// no la vida del host, así que no sirve como contador (#65).
type trafficRecord struct {
	Address     string `json:"address"`
	RateBits    int64  `json:"rate_bits"`
	RateBitsIn  int64  `json:"rate_bits_in"`
	RateBitsOut int64  `json:"rate_bits_out"`
}

// insightRow: una fila de FlowSourceAddrTotals. Cada host sale dos veces, una
// por dirección, y el "everything else" (src_addr vacío) cierra la lista. El
// total puede venir fraccionario (NetFlow reparte un flujo entre ventanas de
// agregación), de ahí float64 y el redondeo al empaquetar (#78).
type insightRow struct {
	SrcAddr   string  `json:"src_addr"`
	Direction string  `json:"direction"`
	Total     float64 `json:"total"`
}

// uptimePattern: "HH:MM:SS" sin días y "N days, HH:MM:SS" con ellos. Es el
// formato literal de formatUptime() en OPNsense (day en singular con 1).
var uptimePattern = regexp.MustCompile(`^(?:(\d+)\s+days?,\s*)?(\d+):(\d{2}):(\d{2})$`)

func (p *Poller) Poll(ctx context.Context) (*probe.PayloadData, error) {
	if p.err != nil {
		return nil, p.err
	}
	var system systemInformation
	if err := p.get(ctx, "/api/diagnostics/system/system_information", &system); err != nil {
		return nil, err
	}
	var statistics interfaceStatistics
	if err := p.get(ctx, "/api/diagnostics/interface/get_interface_statistics", &statistics); err != nil {
		return nil, err
	}
	var arp arpResponse
	if err := p.get(ctx, "/api/diagnostics/interface/search_arp", &arp); err != nil {
		return nil, err
	}
	counters, err := parseCounters(statistics)
	if err != nil {
		return nil, err
	}
	board := &probe.BoardInfo{Hostname: strings.TrimSpace(system.Name), System: "opnsense"}
	for _, line := range system.Versions {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "OPNsense") {
			continue
		}
		board.Model = fields[0]
		versionArch := fields[1]
		if dash := strings.LastIndex(versionArch, "-"); dash > 0 && dash < len(versionArch)-1 {
			board.Release.Version = versionArch[:dash]
			board.Release.Target = versionArch[dash+1:]
		} else {
			board.Release.Version = versionArch
			if len(fields) > 2 {
				board.Release.Target = strings.Trim(fields[2], "()")
			}
		}
		board.Release.Description = strings.Join(fields[:2], " ")
		break
	}
	data := &probe.PayloadData{
		System: &probe.SystemData{Board: board},
		NetIf:  counters,
	}
	if ports := buildPorts(statistics, counters); len(ports) > 0 {
		data.FDB = &probe.FDBData{Ports: ports}
	}
	if name := strings.TrimSpace(p.cfg.WANInterface); name != "" {
		if counters, ok := counters[name]; ok {
			data.Wan = &probe.WanInfo{Device: name, Port: name}
			data.System.RxBps, data.System.TxBps = p.wanRates(counters)
		}
	}
	data.Arp, data.ArpDevs, data.ArpStale = parseARP(arp)

	// Vitals best effort: uptime y carga de system_time, memoria de
	// system_resources, el sensor más caliente de system_temperature y la CPU
	// del stream de cpu_usage. Un usuario sin el privilegio del dashboard no
	// debe costar los contadores ni el ARP (#55).
	sysInfo := &probe.SysInfo{}
	haveSysInfo := false
	var clock systemTime
	if err := p.get(ctx, systemTimePath, &clock); err == nil {
		if seconds, ok := parseUptime(clock.Uptime); ok {
			sysInfo.Uptime, haveSysInfo = seconds, true
		}
		if load := parseLoadAvg(clock.LoadAvg); len(load) > 0 {
			sysInfo.Load, haveSysInfo = load, true
		}
	}
	var resources systemResources
	if err := p.get(ctx, "/api/diagnostics/system/system_resources", &resources); err == nil {
		if total, err := parseNumber(resources.Memory.Total); err == nil && total > 0 {
			used, _ := parseNumber(resources.Memory.Used)
			sysInfo.Memory.Total = total
			sysInfo.Memory.Used = used
			haveSysInfo = true
		}
	}
	if haveSysInfo {
		data.System.SysInfo = sysInfo
	}
	var temps []temperatureReading
	if err := p.get(ctx, "/api/diagnostics/system/system_temperature", &temps); err == nil {
		if t, ok := hottestSensor(temps); ok {
			data.System.Temp = &t
		}
	}
	if cpu, err := p.cpuUsage(ctx); err == nil {
		data.System.CPU = cpu
	}
	if bw := p.clientTraffic(ctx, invertARP(data.Arp)); bw != nil {
		data.ClientBw = bw
	}
	var gateways gatewaySearch
	if err := p.get(ctx, gatewaysPath, &gateways); err == nil {
		data.System.LatencyMs, data.System.LossPct = wanQuality(gateways.Rows)
	}
	return data, nil
}

// wanQuality da la latencia y la pérdida de la puerta por defecto, la IPv4 si
// hay una por familia. Si esa no se monitoriza no se usa otra: sería la medida
// de una línea distinta.
func wanQuality(rows []gatewayRow) (latency, loss *float64) {
	var def *gatewayRow
	for i := range rows {
		row := &rows[i]
		if row.DefaultGW && (def == nil || (def.IPProtocol != "inet" && row.IPProtocol == "inet")) {
			def = row
		}
	}
	if def == nil {
		return nil, nil
	}
	latency = parseMeasure(def.Delay, "ms")
	loss = parseMeasure(def.Loss, "%")
	if loss != nil && *loss > 100 {
		loss = nil
	}
	// Sin ninguna respuesta OPNsense da "0.0 ms", que no es una latencia.
	if loss != nil && *loss == 100 {
		latency = nil
	}
	return latency, loss
}

// parseMeasure lee "9.4 ms" o "1.5 %". "~" es que no hay medida.
func parseMeasure(raw, unit string) *float64 {
	n, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), unit)), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
		return nil
	}
	return &n
}

// invertARP: el payload lleva MAC -> IPv4 y traffic/top viene por IP.
func invertARP(arp map[string]string) map[string]string {
	out := make(map[string]string, len(arp))
	for mac, ip := range arp {
		if ip != "" {
			out[ip] = mac
		}
	}
	return out
}

// trafficPath valida la lista de interfaces lógicas (lan, wan, opt1) y arma la
// ruta. OPNsense las acepta en una sola llamada separadas por comas.
func trafficPath(raw string) (string, bool) {
	list := strings.ToLower(strings.TrimSpace(raw))
	if list == "" {
		return "", false
	}
	for _, r := range list {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != ',' {
			return "", false
		}
	}
	return trafficTopPath + list, true
}

// topTraffic arma la sección clientBw con el tráfico por cliente (#65). La
// API no da contadores de por vida por host, solo la tasa que iftop mide en
// una ventana de 2 s, así que cada muestra se integra en un total por MAC
// (el ARP da la correspondencia IP -> MAC). El servidor diferencia esos
// totales entre pushes, así que la cifra que llega a la lista de clientes es
// una media de las muestras, no bytes contados por el firewall. Un host cuya
// IP no esté en el ARP se descarta: sin MAC no hay cliente que pintar.
func (p *Poller) topTraffic(ctx context.Context, macByIP map[string]string) *probe.ClientBwData {
	if len(macByIP) == 0 {
		return nil
	}
	path, ok := trafficPath(p.cfg.TrafficInterfaces)
	if !ok {
		return nil
	}
	var top map[string]trafficInterface
	if err := p.getWith(ctx, p.trafficClient, path, &top); err != nil {
		// Muestra fallida: no se integra nada y el siguiente éxito arranca una
		// ventana nueva, para no inventar tráfico del hueco.
		p.mu.Lock()
		p.bwAt = time.Time{}
		p.mu.Unlock()
		// Sin el privilegio no es un fallo pasajero: se declara la fuente como
		// no disponible para que el servidor no reutilice los últimos
		// contadores y escriba ceros falsos en el histórico del cliente.
		var authErr *AuthenticationError
		if errors.As(err, &authErr) {
			return &probe.ClientBwData{Available: false}
		}
		return nil
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	elapsed := 0.0
	if !p.bwAt.IsZero() {
		if seconds := now.Sub(p.bwAt).Seconds(); seconds > 0 {
			elapsed = seconds
		}
	}
	p.bwAt = now
	if elapsed == 0 {
		// Primera muestra: solo sirve de referencia temporal.
		return nil
	}
	if p.bw == nil {
		p.bw = map[string]bwCounters{}
	}
	for _, intf := range top {
		if intf.Status != "ok" {
			continue
		}
		for _, record := range intf.Records {
			mac := macByIP[record.Address]
			if mac == "" {
				continue
			}
			c := p.bw[mac]
			// En la interfaz lan, rate_bits_in es tráfico hacia el host (su
			// descarga) y rate_bits_out el que sale de él: comprobado con una
			// descarga conocida sobre top/lan (#65).
			c.rx += float64(record.RateBitsIn) * elapsed / 8
			c.tx += float64(record.RateBitsOut) * elapsed / 8
			p.bw[mac] = c
		}
	}
	if len(p.bw) == 0 {
		return nil
	}
	hosts := make(map[string]probe.NlbwCounter, len(p.bw))
	for mac, c := range p.bw {
		hosts[mac] = probe.NlbwCounter{RxBytes: uint64(c.rx), TxBytes: uint64(c.tx)}
	}
	return &probe.ClientBwData{Available: true, Hosts: hosts}
}

// clientTraffic resuelve la sección clientBw: Network Insight (totales exactos
// por host, #78) cuando la fuente está disponible, y traffic/top (la tasa viva
// integrada, #65) como respaldo para despliegues sin el privilegio de Insight.
func (p *Poller) clientTraffic(ctx context.Context, macByIP map[string]string) *probe.ClientBwData {
	if bw := p.insightTraffic(ctx, macByIP); bw != nil {
		return bw
	}
	return p.topTraffic(ctx, macByIP)
}

// insightTraffic lee FlowSourceAddrTotals para la ventana "hoy" y convierte el
// total exacto de cada host en su contador acumulado. `out` es tráfico hacia
// el host (su descarga) e `in` el que sale (subida), al revés que traffic/top.
// nil = fuente no disponible (sin privilegio o fallo): el caller cae al
// respaldo. Una lectura exitosa con cero hosts devuelve Available=true con
// Hosts vacío (honesto), no nil.
func (p *Poller) insightTraffic(ctx context.Context, macByIP map[string]string) *probe.ClientBwData {
	if len(macByIP) == 0 {
		return nil
	}
	var rows []insightRow
	if err := p.get(ctx, p.insightPath(p.now()), &rows); err != nil {
		return nil
	}
	hosts := parseInsightTotals(rows, macByIP)
	if len(hosts) == 0 {
		return &probe.ClientBwData{Available: true, Hosts: map[string]probe.NlbwCounter{}}
	}
	return &probe.ClientBwData{Available: true, Hosts: hosts}
}

// insightPath arma la ruta del endpoint top: provider FlowSourceAddrTotals con
// la ventana fija "hoy" (medianoche UTC a ahora), los campos src_addr+direction
// y la medida octets.
func (p *Poller) insightPath(now time.Time) string {
	to := now.Unix()
	from := to - (to % networkInsightWindow)
	return fmt.Sprintf("%s%d/%d/src_addr,direction/octets/%d", networkInsightPath, from, to, networkInsightMaxHits)
}

// parseInsightTotals fusiona las dos filas por host (una por dirección) en un
// contador por MAC. La fila "everything else" (src_addr vacío) y las IPs que
// no están en el ARP se descartan: sin MAC no hay cliente que pintar.
func parseInsightTotals(rows []insightRow, macByIP map[string]string) map[string]probe.NlbwCounter {
	hosts := make(map[string]probe.NlbwCounter)
	for _, row := range rows {
		if row.SrcAddr == "" {
			continue
		}
		mac := macByIP[row.SrcAddr]
		if mac == "" {
			continue
		}
		c := hosts[mac]
		switch row.Direction {
		case "out":
			c.RxBytes += uint64(math.Round(row.Total))
		case "in":
			c.TxBytes += uint64(math.Round(row.Total))
		}
		hosts[mac] = c
	}
	return hosts
}

// parseUptime convierte el texto de system_time en segundos. Un formato
// inesperado (una versión que cambie el texto, o una traducción de "N/A") no
// inventa un uptime: se deja sin dato.
func parseUptime(raw string) (float64, bool) {
	match := uptimePattern.FindStringSubmatch(strings.TrimSpace(raw))
	if match == nil {
		return 0, false
	}
	values := make([]int, 0, 3)
	for _, field := range match[2:] {
		v, err := strconv.Atoi(field)
		if err != nil {
			return 0, false
		}
		values = append(values, v)
	}
	days := 0
	if match[1] != "" {
		d, err := strconv.Atoi(match[1])
		if err != nil {
			return 0, false
		}
		days = d
	}
	return float64(days*86400 + values[0]*3600 + values[1]*60 + values[2]), true
}

// parseLoadAvg: "0.24, 0.14, 0.06" (1, 5 y 15 minutos). Cualquier valor que no
// sea una lista de números deja la carga sin informar.
func parseLoadAvg(raw string) []float64 {
	fields := strings.Split(strings.TrimSpace(raw), ",")
	if len(fields) == 0 || len(fields) > 3 {
		return nil
	}
	load := make([]float64, 0, len(fields))
	for _, field := range fields {
		v, err := strconv.ParseFloat(strings.TrimSpace(field), 64)
		if err != nil {
			return nil
		}
		load = append(load, v)
	}
	return load
}

// cpuUsage lee el primer evento del stream SSE de cpu_usage y cierra la
// conexión. El firewall solo publica el dato ya calculado, así que no se
// deriva nada en el pusher.
func (p *Poller) cpuUsage(ctx context.Context) (*int, error) {
	ctx, cancel := context.WithTimeout(ctx, cpuStreamWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+cpuStreamPath, nil)
	if err != nil {
		return nil, fmt.Errorf("opnsense: build request: %w", err)
	}
	req.SetBasicAuth(p.cfg.APIKey, p.cfg.APISecret)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("opnsense: GET %s: %w", cpuStreamPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, &AuthenticationError{message: fmt.Sprintf("opnsense: GET %s: %s: credentials rejected", cpuStreamPath, resp.Status)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("opnsense: GET %s: %s", cpuStreamPath, resp.Status)
	}
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 64<<10))
	for scanner.Scan() {
		payload, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), "data:")
		if !ok {
			continue
		}
		var sample cpuSample
		if err := json.Unmarshal([]byte(strings.TrimSpace(payload)), &sample); err != nil {
			return nil, fmt.Errorf("opnsense: GET %s: decode event: %w", cpuStreamPath, err)
		}
		used := min(max(sample.Total, 0), 100)
		return &used, nil
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("opnsense: GET %s: read stream: %w", cpuStreamPath, err)
	}
	return nil, fmt.Errorf("opnsense: GET %s: stream ended before the first event", cpuStreamPath)
}

// parseNumber acepta el número JSON y la cadena decimal que devuelve la API.
func parseNumber(n json.Number) (float64, error) {
	if n == "" {
		return 0, nil
	}
	return strconv.ParseFloat(string(n), 64)
}

// hottestSensor: el contrato del payload lleva una sola temperatura, así que
// se informa el sensor más caliente. Un firewall puede declarar varias zonas
// y la más alta es la que interesa vigilar.
func hottestSensor(readings []temperatureReading) (int, bool) {
	best := 0.0
	found := false
	for _, r := range readings {
		v, err := parseNumber(r.Temperature)
		if err != nil {
			continue
		}
		if !found || v > best {
			best = v
			found = true
		}
	}
	if !found {
		return 0, false
	}
	return int(math.Round(best)), true
}

func (p *Poller) wanRates(counters probe.IfCounters) (*float64, *float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	current := wanSample{rx: counters.Rx, tx: counters.Tx, at: p.now()}
	previous := p.prev
	p.prev = &current
	if previous == nil || counters.Rx < previous.rx || counters.Tx < previous.tx {
		return nil, nil
	}
	seconds := current.at.Sub(previous.at).Seconds()
	if seconds <= 0 {
		return nil, nil
	}
	rx := float64(counters.Rx-previous.rx) * 8 / seconds
	tx := float64(counters.Tx-previous.tx) * 8 / seconds
	return &rx, &tx
}

func (p *Poller) get(ctx context.Context, path string, out any) error {
	return p.getWith(ctx, p.client, path, out)
}

// getWith: la misma petición con un cliente distinto, para las rutas que
// necesitan más plazo que el resto.
func (p *Poller) getWith(ctx context.Context, client *http.Client, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+path, nil)
	if err != nil {
		return fmt.Errorf("opnsense: build request: %w", err)
	}
	req.SetBasicAuth(p.cfg.APIKey, p.cfg.APISecret)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("opnsense: GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &AuthenticationError{message: fmt.Sprintf("opnsense: GET %s: %s: credentials rejected", path, resp.Status)}
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("opnsense: GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return fmt.Errorf("opnsense: GET %s: decode response: %w", path, err)
	}
	return nil
}

// parseCounters reads one entry per interface. The firewall reports a row for
// every address, and the row whose network is "<Link#N>" carries the totals of
// the whole interface, so it wins over the rows for single addresses.
func parseCounters(raw interfaceStatistics) (map[string]probe.IfCounters, error) {
	keys := make([]string, 0, len(raw.Statistics))
	for key := range raw.Statistics {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	counters := make(map[string]probe.IfCounters, len(keys))
	// Sorted keys keep the fallback stable for an interface without a link row.
	for _, linksOnly := range []bool{true, false} {
		for _, key := range keys {
			sample := raw.Statistics[key]
			name := strings.TrimSpace(sample.Name)
			if name == "" {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(sample.Network), "<Link#") != linksOnly {
				continue
			}
			if _, done := counters[name]; done {
				continue
			}
			values, err := parseCounterValues(name, sample.RxBytes, sample.TxBytes, sample.RxErr, sample.TxErr)
			if err != nil {
				return nil, err
			}
			counters[name] = values
		}
	}
	return counters, nil
}

func parseCounterValues(name string, raw ...json.Number) (probe.IfCounters, error) {
	parsed := make([]uint64, len(raw))
	for i, value := range raw {
		// The address rows omit the error counters, so an absent field is zero.
		if value == "" {
			continue
		}
		n, err := strconv.ParseUint(value.String(), 10, 64)
		if err != nil {
			return probe.IfCounters{}, fmt.Errorf("opnsense: interface %s: invalid counter %q: %w", name, value.String(), err)
		}
		parsed[i] = n
	}
	return probe.IfCounters{Rx: parsed[0], Tx: parsed[1], RxErr: parsed[2], TxErr: parsed[3]}, nil
}

// FreeBSD interface flags as get_interface_statistics reports them, in hex
// (an up ethernet interface arrives as 0x8843).
const (
	ifFlagUp           = 0x1
	ifFlagBroadcast    = 0x2
	ifFlagLoopback     = 0x8
	ifFlagPointToPoint = 0x10
)

// buildPorts turns the ethernet interfaces into the port list the server uses
// to attach per-port counters. Only the link row of each interface is read, and
// only broadcast interfaces qualify: loopback, pflog, pfsync and enc carry no
// user traffic. OPNsense exposes no negotiated speed here, so the field stays
// empty.
func buildPorts(raw interfaceStatistics, counters map[string]probe.IfCounters) []probe.EthPort {
	keys := make([]string, 0, len(raw.Statistics))
	for key, sample := range raw.Statistics {
		if strings.Contains(sample.Network, "<Link#") && strings.TrimSpace(sample.Name) != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	ports := make([]probe.EthPort, 0, len(keys))
	for _, key := range keys {
		sample := raw.Statistics[key]
		flags := parseIfFlags(sample.Flags)
		if flags&ifFlagBroadcast == 0 || flags&(ifFlagLoopback|ifFlagPointToPoint) != 0 {
			continue
		}
		name := strings.TrimSpace(sample.Name)
		port := probe.EthPort{
			ID:    name,
			Label: name,
			Up:    flags&ifFlagUp != 0,
			Iface: name,
		}
		if c, ok := counters[name]; ok {
			port.RxBytes, port.TxBytes = c.Rx, c.Tx
			port.RxErrs, port.TxErrs = c.RxErr, c.TxErr
		}
		ports = append(ports, port)
	}
	return ports
}

func parseIfFlags(raw string) uint64 {
	value := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "0x")
	flags, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		return 0
	}
	return flags
}

func parseARP(raw arpResponse) (map[string]string, map[string]string, []string) {
	arp := map[string]string{}
	devs := map[string]string{}
	var stale []string
	for _, row := range raw.Rows {
		mac, err := net.ParseMAC(strings.TrimSpace(row.MAC))
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(row.IP))
		if ip == nil || ip.To4() == nil {
			continue
		}
		macText := strings.ToUpper(mac.String())
		arp[macText] = ip.To4().String()
		if intf := strings.TrimSpace(row.Intf); intf != "" {
			devs[macText] = intf
		}
		if row.Expired {
			stale = append(stale, macText)
		}
	}
	return arp, devs, stale
}
