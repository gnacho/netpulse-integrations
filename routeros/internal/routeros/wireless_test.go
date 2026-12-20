package routeros

import (
	"context"
	"testing"
	"time"
)

// #74: los dos drivers de RouterOS 7 reportan la señal de forma distinta.
func TestWirelessSignal(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"-55", -55},          // driver nuevo
		{"-55dBm@6Mbps", -55}, // legacy
		{"-71dBm@130Mbps", -71},
		{"  -48  ", -48},
		{"+3", 3},
		{"", 0},
		{"sin dato", 0},
	}
	for _, c := range cases {
		if got := wirelessSignal(c.raw); got != c.want {
			t.Errorf("wirelessSignal(%q) = %d, want %d", c.raw, got, c.want)
		}
	}
}

func TestBandFromFrequency(t *testing.T) {
	cases := []struct {
		mhz  int
		want string
	}{
		{0, ""},
		{2412, "2.4 GHz"},
		{2484, "2.4 GHz"},
		{5180, "5 GHz"},
		{5925, "6 GHz"},
		{6115, "6 GHz"},
	}
	for _, c := range cases {
		if got := bandFromFrequency(c.mhz); got != c.want {
			t.Errorf("bandFromFrequency(%d) = %q, want %q", c.mhz, got, c.want)
		}
	}
}

func TestWirelessRadios(t *testing.T) {
	// Driver nuevo: la frecuencia va anidada como channel.frequency.
	nuevo := wirelessRadios([]map[string]string{
		{"name": "wifi1", `channel.frequency`: "5180", "ssid": "casa5"},
		{"name": "wifi2", `channel.frequency`: "2437", "ssid": "casa24"},
		{"name": "", `channel.frequency`: "5180"},
	}, `channel.frequency`)
	if got := nuevo["wifi1"]; got.Band != "5 GHz" || got.SSID != "casa5" {
		t.Errorf("wifi1 = %+v", got)
	}
	if got := nuevo["wifi2"]; got.Band != "2.4 GHz" || got.SSID != "casa24" {
		t.Errorf("wifi2 = %+v", got)
	}
	if len(nuevo) != 2 {
		t.Errorf("una fila sin nombre no debe indexarse: %+v", nuevo)
	}

	// Legacy: frequency plana.
	legacy := wirelessRadios([]map[string]string{
		{"name": "wlan1", "frequency": "2412", "ssid": "casa"},
	}, "frequency")
	if got := legacy["wlan1"]; got.Band != "2.4 GHz" || got.SSID != "casa" {
		t.Errorf("wlan1 = %+v", got)
	}
}

func TestWirelessClients(t *testing.T) {
	radios := map[string]wirelessRadio{
		"wifi1": {Band: "5 GHz", SSID: "casa5"},
		"wifi2": {Band: "2.4 GHz", SSID: "casa24"},
	}
	rows := []map[string]string{
		// Estación del driver nuevo.
		{"mac-address": "d8:3a:dd:00:00:01", "interface": "wifi1", "signal": "-52"},
		// Estación del legacy, MAC en minúsculas.
		{"mac-address": "d8:3a:dd:00:00:02", "interface": "wifi2", "signal": "-70dBm@6Mbps"},
		// Sin MAC: se ignora.
		{"interface": "wifi1", "signal": "-60"},
		// Interfaz desconocida: queda wireless sin banda, que es honesto.
		{"mac-address": "d8:3a:dd:00:00:03", "interface": "wifi9", "signal": "-65"},
	}
	got := wirelessClients(rows, radios)
	if len(got) != 3 {
		t.Fatalf("clientes = %d, want 3: %+v", len(got), got)
	}
	uno := got["D8:3A:DD:00:00:01"]
	if uno.SignalDbm != -52 || uno.Band != "5 GHz" || uno.SSID != "casa5" || uno.Iface != "wifi1" {
		t.Errorf("estación nueva = %+v", uno)
	}
	dos := got["D8:3A:DD:00:00:02"]
	if dos.SignalDbm != -70 || dos.Band != "2.4 GHz" || dos.SSID != "casa24" {
		t.Errorf("estación legacy = %+v", dos)
	}
	tres := got["D8:3A:DD:00:00:03"]
	if tres.Band != "" || tres.Iface != "wifi9" {
		t.Errorf("interfaz desconocida = %+v", tres)
	}
}

// La misma MAC en las dos tablas (equipo con radios de los dos drivers) no
// puede terminar con la señal a cero si una de las filas la trae.
func TestWirelessClientsPrefersTheRowWithSignal(t *testing.T) {
	radios := map[string]wirelessRadio{"wifi1": {Band: "5 GHz"}}
	rows := []map[string]string{
		{"mac-address": "aa:bb:cc:00:00:01", "interface": "wifi1", "signal": ""},
		{"mac-address": "aa:bb:cc:00:00:01", "interface": "wifi1", "signal": "-61"},
	}
	got := wirelessClients(rows, radios)
	if c := got["AA:BB:CC:00:00:01"]; c.SignalDbm != -61 {
		t.Errorf("señal = %d, want -61", c.SignalDbm)
	}
}

// #87: la frecuencia del print es un pool ("5170-5730") o "( unset )", no el
// canal en uso. La banda sale del primer entero, sin inventar nada cuando no
// hay dígitos.
func TestWirelessRadiosFrequencyForms(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"unset empty", "", ""},
		{"unset word", "( unset )", ""},
		{"pool range", "5170-5730", "5 GHz"},
		{"pool comma list", "5180,5200,5220", "5 GHz"},
		{"plain", "2412", "2.4 GHz"},
	}
	for _, c := range cases {
		radios := wirelessRadios([]map[string]string{
			{"name": "wifi1", "channel.frequency": c.raw},
		}, "channel.frequency")
		if got := radios["wifi1"].Band; got != c.want {
			t.Errorf("%s: band = %q, want %q", c.name, got, c.want)
		}
	}
}

// #87: el canal del monitor es compuesto; el entero inicial es la frecuencia
// y de ahí sale la banda. La anchura no se deriva (cada protocolo la codifica
// distinto y lleva banderas no de anchura), así que queda a cero.
func TestWirelessChannelFreq(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"5180/ax/eCee", 5180},
		{"2412/n(20)", 2412},
		{"5500/ax/Ceee", 5500},
		{"2412/ax", 2412},
		{"2437/n", 2437},
		{"5180/ac/I", 5180},
		{"5500/ac/Ceee/D", 5500},
		{"", 0},
	}
	for _, c := range cases {
		if got := wirelessChannelFreq(c.raw); got != c.want {
			t.Errorf("wirelessChannelFreq(%q) = %d, want %d", c.raw, got, c.want)
		}
	}
}

// #87: la frecuencia del monitor se convierte al número de canal que espera
// el channel planner del server; lo que no cae en un canal real es 0.
func TestMhzToChannel(t *testing.T) {
	cases := []struct {
		mhz  int
		want int
	}{
		{2412, 1},
		{2484, 14},
		{5180, 36},
		{5500, 100},
		{5955, 1},
		{5935, 2},
		{2413, 0}, // fuera de la rejilla de 5 MHz
		{3000, 0}, // hueco entre bandas
		{0, 0},    // sin dato
	}
	for _, c := range cases {
		if got := mhzToChannel(c.mhz); got != c.want {
			t.Errorf("mhzToChannel(%d) = %d, want %d", c.mhz, got, c.want)
		}
	}
}

// wirelessPollReplies responde todas las queries del poll con un radio wifi del
// driver nuevo vivo (una estación, una interfaz con .id, ssid y la frecuencia
// de configuración que pase el test) y el monitor que pase el test. Una
// frecuencia vacía deja la interfaz sin channel.frequency, el caso por
// defecto. El menú legacy queda ausente, como en fixtureAPIReplies.
func wirelessPollReplies(freq string, monitor [][]byte) map[string][][]byte {
	replies := fixtureAPIReplies()
	replies["/interface/wifi/registration-table/print"] = [][]byte{
		testSentence("!re", "=.id=*3C", "=interface=wifi1", "=mac-address=d0:ea:11:df:99:01",
			"=signal=-55", "=authorized=true"),
		testSentence("!done"),
	}
	row := []string{"=.id=*6", "=name=wifi1", "=mac-address=D0:EA:11:DF:99:49", "=ssid=casa5"}
	if freq != "" {
		row = append(row, "=channel.frequency="+freq)
	}
	replies["/interface/wifi/print"] = [][]byte{
		testSentence(append([]string{"!re"}, row...)...),
		testSentence("!done"),
	}
	replies["/interface/wifi/monitor"] = monitor
	return replies
}

// #87: el monitor rellena Radios (banda, canal, potencia y clientes); el
// canal se convierte a número (5180 MHz -> 36).
func TestWirelessRadiosFromMonitor(t *testing.T) {
	monitor := [][]byte{
		testSentence("!re", "=channel=5180/ax/eCee", "=registered-peers=2", "=tx-power=22"),
		testSentence("!done"),
	}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte {
		return wirelessPollReplies("5180", monitor)[cmd]
	}, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wireless == nil {
		t.Fatal("wireless section missing")
	}
	if c := data.Wireless.Clients["D0:EA:11:DF:99:01"]; c.SignalDbm != -55 || c.Band != "5 GHz" || c.SSID != "casa5" {
		t.Fatalf("station = %+v, want -55 on 5 GHz casa5", c)
	}
	if len(data.Wireless.Radios) != 1 {
		t.Fatalf("radios = %+v, want one radio", data.Wireless.Radios)
	}
	r := data.Wireless.Radios[0]
	if r.Name != "5 GHz" || r.Channel != 36 || r.Clients != 2 || r.PowerDbm != 22 {
		t.Fatalf("radio = %+v, want {Name:\"5 GHz\" Channel:36 Clients:2 PowerDbm:22}", r)
	}
	if r.WidthMhz != 0 {
		t.Fatalf("width = %d, want 0 (not derived)", r.WidthMhz)
	}
}

// #87: un usuario de solo lectura al que el monitor se le niega (permisos)
// sigue empujando los clientes clasificados; solo faltan los radios.
func TestWirelessMonitorRefusedByPermissions(t *testing.T) {
	monitor := [][]byte{
		testSentence("!trap", "=category=9", "=message=not enough permissions"),
	}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte {
		return wirelessPollReplies("5180", monitor)[cmd]
	}, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wireless == nil {
		t.Fatal("wireless section missing")
	}
	if c := data.Wireless.Clients["D0:EA:11:DF:99:01"]; c.SignalDbm != -55 || c.Band != "5 GHz" {
		t.Fatalf("station = %+v, want -55 on 5 GHz despite the refused monitor", c)
	}
	if len(data.Wireless.Radios) != 0 {
		t.Fatalf("radios = %+v, want none when the monitor is refused", data.Wireless.Radios)
	}
}

// #87: igual cuando el monitor falta del todo (menú ausente).
func TestWirelessMonitorMenuMissing(t *testing.T) {
	monitor := [][]byte{
		testSentence("!trap", "=category=0", "=message=no such command or directory (wifi monitor)"),
	}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte {
		return wirelessPollReplies("5180", monitor)[cmd]
	}, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wireless == nil {
		t.Fatal("wireless section missing")
	}
	if c := data.Wireless.Clients["D0:EA:11:DF:99:01"]; c.SignalDbm != -55 || c.Band != "5 GHz" {
		t.Fatalf("station = %+v, want -55 on 5 GHz despite the missing monitor", c)
	}
	if len(data.Wireless.Radios) != 0 {
		t.Fatalf("radios = %+v, want none when the monitor menu is missing", data.Wireless.Radios)
	}
}

// #87: la banda del cliente sale del monitor cuando la frecuencia de
// configuración no está, que es exactamente el caso del issue (unidad por
// defecto). Si se quita el monitor como fuente de banda, este test falla.
func TestWirelessClientBandFromMonitorWhenFrequencyUnset(t *testing.T) {
	monitor := [][]byte{
		testSentence("!re", "=channel=5180/ax/eCee", "=registered-peers=1", "=tx-power=22"),
		testSentence("!done"),
	}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte {
		return wirelessPollReplies("", monitor)[cmd]
	}, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wireless == nil {
		t.Fatal("wireless section missing")
	}
	c := data.Wireless.Clients["D0:EA:11:DF:99:01"]
	if c.SignalDbm != -55 || c.Band != "5 GHz" || c.SSID != "casa5" {
		t.Fatalf("station = %+v, want -55 on 5 GHz casa5 from the monitor (no config frequency)", c)
	}
}

// #87: la banda del monitor gana a una frecuencia de configuración que no
// coincide (el monitor es el canal realmente en uso).
func TestWirelessMonitorBandWinsOverConfigFrequency(t *testing.T) {
	monitor := [][]byte{
		testSentence("!re", "=channel=5180/ax/eCee", "=registered-peers=1", "=tx-power=22"),
		testSentence("!done"),
	}
	poller, _ := fakeAPIPoller(t, func(cmd string) [][]byte {
		return wirelessPollReplies("2412", monitor)[cmd]
	}, 2*time.Second)

	data, err := poller.pollAPI(context.Background())
	if err != nil {
		t.Fatalf("pollAPI: %v", err)
	}
	if data.Wireless == nil {
		t.Fatal("wireless section missing")
	}
	c := data.Wireless.Clients["D0:EA:11:DF:99:01"]
	if c.Band != "5 GHz" {
		t.Fatalf("station band = %q, want 5 GHz from the monitor (config said 2.4 GHz)", c.Band)
	}
	if len(data.Wireless.Radios) != 1 || data.Wireless.Radios[0].Channel != 36 {
		t.Fatalf("radios = %+v, want one radio on channel 36", data.Wireless.Radios)
	}
}
