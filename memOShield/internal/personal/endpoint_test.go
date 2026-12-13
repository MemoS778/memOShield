package personal

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func observation(id, value string) Observation {
	return Observation{ID: id, Label: id, Values: map[string]string{"value": value}, Reason: "test observation", Severity: "low"}
}
func TestInventoryBaselineRestartAndRepeatedTransitions(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ctx := context.Background()
	apply := func(items []Observation, want int) {
		t.Helper()
		n, err := s.ApplyInventory(ctx, "files", "fixture", items, now)
		if err != nil || n != want {
			t.Fatalf("changes=%d err=%v want=%d", n, err, want)
		}
	}
	apply([]Observation{observation("a", "1")}, 0)
	apply([]Observation{observation("a", "2"), observation("b", "1")}, 2)
	apply([]Observation{observation("a", "1")}, 2)
	s.Close()
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	apply([]Observation{observation("a", "1")}, 0)
	apply([]Observation{observation("a", "2"), observation("b", "1")}, 2)
	events, err := s.EndpointEvents()
	if err != nil || len(events) != 6 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	for _, event := range events {
		if event.Change == nil || event.SourceIP != "" {
			t.Fatal("endpoint event has no structured evidence or exposes ban action")
		}
	}
	view, err := s.Inventory("files", 0)
	if err != nil || len(view.Items) != 2 || !view.Items[0].FirstSeen.Equal(now) {
		t.Fatalf("inventory lost: %+v %v", view, err)
	}
}
func TestInventoryAtomicFailureAndPartialVisibility(t *testing.T) {
	s, _, _ := fixture(t, "monitor")
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := s.ApplyInventory(ctx, "processes", "user", []Observation{observation("a", "1")}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_inventory_event BEFORE INSERT ON personal_events BEGIN SELECT RAISE(ABORT, 'test disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyInventory(ctx, "processes", "user", []Observation{observation("a", "2")}, now.Add(time.Second)); err == nil {
		t.Fatal("transaction should fail")
	}
	view, _ := s.Inventory("processes", 0)
	if view.Items[0].Values["value"] != "1" {
		t.Fatal("reference committed without event")
	}
	s.db.Exec(`DROP TRIGGER fail_inventory_event`)
	n, err := s.applyInventory(ctx, "processes", "user", []Observation{observation("b", "1")}, now.Add(time.Second), false)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	view, _ = s.Inventory("processes", 0)
	if len(view.Items) != 2 || !view.Items[0].LastSeen.Equal(now) {
		t.Fatal("invisible process removed or falsely refreshed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ApplyInventory(canceled, "processes", "user", nil, now); err == nil {
		t.Fatal("canceled scan committed")
	}
}
func TestOfflineFileStartupChangesAndReadFailure(t *testing.T) {
	s, _, _ := fixture(t, "monitor")
	root := t.TempDir()
	ctx := context.Background()
	scan := func(sensor string, want int) {
		t.Helper()
		items, denied, err := scanPath(root)
		if err != nil || len(denied) != 0 {
			t.Fatal(denied, err)
		}
		n, err := s.ApplyInventory(ctx, sensor, root, items, time.Now().UTC())
		if err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	scan("startup", 0)
	path := filepath.Join(root, "example.service")
	if err := os.WriteFile(path, []byte("[Service]\nExecStart=/usr/bin/true"), 0600); err != nil {
		t.Fatal(err)
	}
	scan("startup", 1)
	scan("startup", 0)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	scan("startup", 1)
	if err := os.WriteFile(path, []byte("[Service]\nExecStart=/usr/bin/false"), 0644); err != nil {
		t.Fatal(err)
	}
	scan("startup", 1)
	if os.Getuid() != 0 {
		os.Chmod(path, 0000)
		items, denied, err := scanPath(root)
		if err != nil || len(items) != 0 || len(denied) != 1 || denied[0] != path {
			t.Fatal("unreadable file not reported as denied", items, denied, err)
		}
		if n, err := s.applyInventory(ctx, "startup", root, items, time.Now().UTC(), false); err != nil || n != 0 {
			t.Fatal("permission limit reported as change", n, err)
		}
		view, _ := s.Inventory("startup", 0)
		if len(view.Items) != 1 {
			t.Fatal("reference lost on failed read")
		}
		os.Chmod(path, 0644)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	scan("startup", 1)
	events, _ := s.EndpointEvents()
	if len(events) != 4 {
		t.Fatal(len(events))
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "ExecStart=") {
		t.Fatal("file contents leaked")
	}
}
func TestFileSymlinksAndNonblockingSpecialFiles(t *testing.T) {
	root := t.TempDir()
	masked := filepath.Join(root, "masked.service")
	if err := os.Symlink("/dev/null", masked); err != nil {
		t.Fatal(err)
	}
	items, _, err := scanPath(root)
	if err != nil || len(items) != 1 || items[0].Values["link"] != "/dev/null" {
		t.Fatal(items, err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanPath(root); err == nil {
		t.Fatal("FIFO was not rejected")
	}
}
func TestProcAddressesAndSocketClassification(t *testing.T) {
	for raw, want := range map[string]string{"0100007F:0016": "127.0.0.1:22", "00000000000000000000000001000000:01BB": "[::1]:443", "0000000000000000FFFF0000010200C0:01BB": "192.0.2.1:443"} {
		got, err := procAddress(raw)
		if err != nil || got.String() != want {
			t.Fatalf("%s -> %s %v", raw, got, err)
		}
	}
	if _, err := parseProcNet([]byte("bad header"), "tcp"); err == nil {
		t.Fatal("bad header accepted")
	}
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "net"), 0700)
	header := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	for _, protocol := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if err := os.WriteFile(filepath.Join(root, "net", protocol), []byte(header), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rows := header + "0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n" + "1: 0100007F:C001 010200C0:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 43\n" + "2: 0100007F:C002 010200C0:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 44\n"
	os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(rows), 0600)
	listeners, connections, err := scanNetwork(root, processView{Owners: map[string]string{"43": "/usr/bin/browser", "44": "/usr/bin/browser"}}, 1000)
	if err != nil || len(listeners) != 1 || len(connections) != 1 {
		t.Fatal(listeners, connections, err)
	}
	if connections[0].Values["executable"] != "/usr/bin/browser" {
		t.Fatal("missing process attribution")
	}
	os.Remove(filepath.Join(root, "net", "tcp6"))
	if _, _, err := scanNetwork(root, processView{}, 1000); err == nil {
		t.Fatal("partial scan accepted as complete")
	}
}
func TestProcessGroupingAndSuspicionEvidence(t *testing.T) {
	root := t.TempDir()
	for _, pid := range []string{"100", "101"} {
		dir := filepath.Join(root, pid)
		os.MkdirAll(filepath.Join(dir, "fd"), 0700)
		os.Symlink("/tmp/test-program", filepath.Join(dir, "exe"))
		os.Symlink("socket:[42]", filepath.Join(dir, "fd", "3"))
		os.WriteFile(filepath.Join(dir, "stat"), []byte(pid+" (a name with ) parentheses) S "+strings.Repeat("0 ", 18)+"123 0"), 0600)
	}
	processes, err := scanProcesses(root, os.Getuid())
	if err != nil || processes.Incomplete || len(processes.Items) != 1 {
		t.Fatal(processes, err)
	}
	if processes.Items[0].Severity != "medium" || processes.Owners["42"] != "/tmp/test-program" {
		t.Fatal("missing explainable temporary-executable signal")
	}
}
func TestFirewallIgnoresCountersNotRules(t *testing.T) {
	raw := func(port, packets int, other string) []byte {
		return []byte(fmt.Sprintf(`{"nftables":[{"metainfo":{"version":"test"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":10,"expr":[{"match":{"right":%d}},{"counter":{"packets":%d,"bytes":200}}]}},{"table":{"family":"inet","name":"memoshield_personal"}},{"element":{"family":"inet","table":"memoshield_personal","elem":[%s]}}]}`, port, packets, other))
	}
	a, err := firewallObservation(raw(22, 1, "1"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := firewallObservation(raw(22, 100, "2"))
	c, _ := firewallObservation(raw(23, 100, "2"))
	if a[0].Values["sha256"] != b[0].Values["sha256"] {
		t.Fatal("counter or own ban caused event")
	}
	if a[0].Values["sha256"] == c[0].Values["sha256"] {
		t.Fatal("rule change missed")
	}
	if _, err := firewallObservation([]byte(`{}`)); err == nil {
		t.Fatal("missing ruleset treated as empty")
	}
}
func TestInventoryPaginationAPIAndNoAutoResponse(t *testing.T) {
	s, e, backend := fixture(t, "auto")
	ctx := context.Background()
	now := time.Now().UTC()
	for _, sensor := range endpointSensors {
		if _, err := s.ApplyInventory(ctx, sensor, "test", nil, now); err != nil {
			t.Fatal(err)
		}
		items := []Observation{}
		for i := 0; i < 205; i++ {
			items = append(items, observation(fmt.Sprintf("%03d", i), "1"))
		}
		if _, err := s.ApplyInventory(ctx, sensor, "test", items, now); err != nil {
			t.Fatal(err)
		}
	}
	if backend.calls != 0 {
		t.Fatal("endpoint findings caused firewall intervention")
	}
	view, err := s.Inventory("files", 200)
	if err != nil || len(view.Items) != 5 || view.Truncated {
		t.Fatal(view, err)
	}
	handler := NewLocalAPI(e, strings.Repeat("a", 64))
	request := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost"+path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, r)
		return rw
	}
	for _, path := range []string{"/api/inventory", "/api/changes"} {
		if request(path, nil).Code != 401 {
			t.Fatal("endpoint API unauthenticated")
		}
	}
	login := httptest.NewRequest("POST", "http://localhost/api/login", strings.NewReader(`{"token":"`+strings.Repeat("a", 64)+`"}`))
	login.Header.Set("Origin", "http://localhost")
	login.Header.Set("Content-Type", "application/json")
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, login)
	cookie := rw.Result().Cookies()[0]
	for _, path := range []string{"/api/inventory?sensor=files&offset=200", "/api/changes"} {
		if got := request(path, cookie); got.Code != 200 {
			t.Fatal(got.Code, got.Body.String())
		}
	}
	for _, path := range []string{"/api/inventory?sensor=unknown", "/api/inventory?offset=-1"} {
		if request(path, cookie).Code != 400 {
			t.Fatal("invalid filter accepted")
		}
	}
}
func TestEndpointConfig(t *testing.T) {
	t.Setenv("MEMOSHIELD_ENDPOINT", "1")
	t.Setenv("MEMOSHIELD_ENDPOINT_INTERVAL", "5s")
	c, err := LoadConfig()
	if err != nil || !c.Endpoint || c.EndpointInterval != 5*time.Second {
		t.Fatal(c, err)
	}
	for _, value := range []string{"0s", "4s", "2h", "invalid"} {
		t.Setenv("MEMOSHIELD_ENDPOINT_INTERVAL", value)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("invalid interval accepted", value)
		}
	}
}

func TestLiveProcAndNewListeningPort(t *testing.T) {
	root := "/proc"
	processes, err := scanProcesses(root, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range processes.Items {
		if item.Values["executable"] == exe {
			found = true
		}
	}
	if !found {
		t.Fatal("current test process not observed")
	}
	s, _, _ := fixture(t, "monitor")
	ctx := context.Background()
	initial, _, err := scanNetwork(root, processes, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyInventory(ctx, "listeners", "live", initial, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// Loopback ephemeral ports are treated as per-run IPC; use a fixed service port.
	var listener net.Listener
	for port := 20000; port < 20100 && listener == nil; port++ {
		listener, _ = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	}
	if listener == nil {
		t.Skip("no free non-ephemeral loopback port")
	}
	defer listener.Close()
	observed, _, err := scanNetwork(root, processes, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyInventory(ctx, "listeners", "live", observed, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	events, err := s.EndpointEvents()
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, event := range events {
		if event.Change.After != nil && event.Change.After.Values["local"] == listener.Addr().String() {
			found = true
		}
	}
	if !found {
		t.Fatal("new loopback listener was not detected without SSH")
	}
}

func TestEndpointCycleWithoutSSH(t *testing.T) {
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CONFIG_DIRS", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	s, e, backend := fixture(t, "auto")
	e.config.Endpoint = true
	e.config.Journal = false
	e.scanEndpoint(context.Background())
	dir := filepath.Join(config, "autostart")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "example.desktop")
	if err := os.WriteFile(path, []byte("[Desktop Entry]\nType=Application\nExec=/usr/bin/true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e.scanEndpoint(context.Background())
	events, err := s.EndpointEvents()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Source == "startup" && event.Change.After != nil && event.Change.After.ID == path {
			found = true
		}
	}
	if !found {
		t.Fatal("startup change not detected with journal disabled")
	}
	if backend.calls != 0 {
		t.Fatal("endpoint cycle called privileged firewall backend")
	}
	statuses := e.Statuses()
	for _, name := range endpointSensors {
		if statuses[name].State == "disabled" {
			t.Fatal("sensor never attempted", name)
		}
	}
}

func TestTransientListenersAreIgnored(t *testing.T) {
	addr := func(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
	for _, c := range []struct {
		protocol, local string
		transient       bool
	}{
		{"udp", "224.0.0.251:5353", true},
		{"udp6", "[fe80::1]:546", true},
		{"udp", "0.0.0.0:68", true},
		{"udp", "192.168.1.201:57192", true},
		{"tcp", "127.0.0.1:57343", true},
		{"tcp", "127.0.0.1:631", false},
		{"tcp", "0.0.0.0:37842", false},
		{"tcp", "0.0.0.0:27036", false},
		{"udp", "0.0.0.0:5353", false},
	} {
		if got := transientListener(c.protocol, addr(c.local), 32768, 60999); got != c.transient {
			t.Errorf("%s %s: transient=%v want %v", c.protocol, c.local, got, c.transient)
		}
	}
}

func TestVolatileInventoryRetentionWithoutRemovalEvents(t *testing.T) {
	s, _, _ := fixture(t, "monitor")
	ctx := context.Background()
	now := time.Now().UTC()
	policy := inventoryPolicy{expire: time.Hour}
	apply := func(at time.Time, want int, ids ...string) {
		t.Helper()
		items := []Observation{}
		for _, id := range ids {
			items = append(items, observation(id, "1"))
		}
		if n, err := s.applyInventoryPolicy(ctx, "listeners", "net", items, at, policy); err != nil || n != want {
			t.Fatalf("changes=%d err=%v want=%d", n, err, want)
		}
	}
	apply(now, 0, "steam")
	apply(now.Add(time.Minute), 0)            // closed: no "removed" event
	apply(now.Add(2*time.Minute), 0, "steam") // reopened within retention: no event
	apply(now.Add(3*time.Minute), 1, "steam", "new")
	apply(now.Add(2*time.Hour), 0) // stale objects drop silently
	view, _ := s.Inventory("listeners", 0)
	if len(view.Items) != 0 {
		t.Fatal("stale objects retained", view.Items)
	}
	apply(now.Add(3*time.Hour), 1, "steam") // truly new again after expiry
	events, _ := s.EndpointEvents()
	for _, event := range events {
		if event.Kind == "endpoint_removed" {
			t.Fatal("volatile sensor emitted removal event")
		}
	}
}

func TestUnchangedScanSkipsReferenceRewrite(t *testing.T) {
	s, _, _ := fixture(t, "monitor")
	ctx := context.Background()
	now := time.Now().UTC()
	items := []Observation{observation("a", "1")}
	if _, err := s.ApplyInventory(ctx, "files", "f", items, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyInventory(ctx, "files", "f", items, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	view, _ := s.Inventory("files", 0)
	if !view.Items[0].LastSeen.Equal(now) || !view.Scopes[0].Observed.Equal(now.Add(time.Minute).Truncate(time.Millisecond)) {
		t.Fatal("unchanged scan rewrote reference or lost observed time", view)
	}
	if _, err := s.ApplyInventory(ctx, "files", "f", items, now.Add(inventoryRefresh)); err != nil {
		t.Fatal(err)
	}
	view, _ = s.Inventory("files", 0)
	if !view.Items[0].LastSeen.Equal(now.Add(inventoryRefresh)) {
		t.Fatal("LastSeen never refreshed")
	}
}

func TestMigrationDropsLegacyConnections(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	s.ApplyInventory(ctx, "connections", "current-network-namespace", nil, now)
	s.ApplyInventory(ctx, "connections", "current-network-namespace", []Observation{observation("tcp:x:1.2.3.4:443", "1")}, now)
	s.SaveCheckpoint("schema_version", "1")
	s.Close()
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	view, _ := s.Inventory("connections", 0)
	events, _ := s.EndpointEvents()
	if len(view.Scopes) != 0 || len(events) != 0 {
		t.Fatal("legacy connections kept", view, events)
	}
}
