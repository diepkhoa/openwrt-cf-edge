package ddos

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ubus"
)

func TestComputeRatesSubtractsOverlayAndLAN(t *testing.T) {
	t0 := time.Unix(1000, 0)
	prev := RawCounters{
		Timestamp:      t0,
		Conntrack:      200,
		WANRxBytes:     1000,
		WANRxPackets:   100,
		OverlayTxBytes: 500,
		LANTxBytes:     200,
	}
	// +1s: WAN RX = 500 Mbps (62,500,000 bytes), Overlay TX = 100 Mbps, LAN TX = 300 Mbps => Junk = 100 Mbps
	cur := RawCounters{
		Timestamp:      t0.Add(time.Second),
		Conntrack:      350,
		WANRxBytes:     1000 + 62_500_000,
		WANRxPackets:   100 + 85_000,
		OverlayTxBytes: 500 + 12_500_000,
		LANTxBytes:     200 + 37_500_000,
	}

	r := ComputeRates(prev, cur)
	if !r.Valid {
		t.Fatal("expected valid rates")
	}
	if r.RXWANMbps != 500 || r.TXOverlayMbps != 100 || r.TXLANMbps != 300 || r.JunkMbps != 100 {
		t.Fatalf("unexpected Mbps rates: %+v", r)
	}
	if r.RXPPS != 85_000 {
		t.Fatalf("RXPPS = %v, want 85000", r.RXPPS)
	}

	// Counter wrap/reset should mark sample invalid instead of overflowing.
	wrapped := ComputeRates(cur, RawCounters{Timestamp: t0.Add(2 * time.Second), WANRxBytes: 10})
	if wrapped.Valid {
		t.Fatalf("expected invalid rate on counter reset, got %+v", wrapped)
	}
}

func TestBuildShieldScriptUsesIifnameAndIngressOnly(t *testing.T) {
	script := BuildShieldScript([]string{"pppoe-wan", "eth1.35", "pppoe-wan"}, 443)
	if !strings.Contains(script, `iifname { "eth1.35", "pppoe-wan" }`) {
		t.Fatalf("expected iifname with deduplicated sorted interfaces, got:\n%s", script)
	}
	if strings.Contains(script, " iif ") || strings.Contains(script, "hook output") {
		t.Fatalf("script must not use iif or touch outbound traffic:\n%s", script)
	}
	if !strings.Contains(script, "tcp dport 443 drop") || !strings.Contains(script, "udp dport 443 drop") {
		t.Fatalf("missing tcp/udp dport 443 drop rules:\n%s", script)
	}
	if !strings.Contains(script, "priority -20") {
		t.Fatalf("expected cf_edge_shield priority -20 ahead of edge_firewall (-10/-5), got:\n%s", script)
	}
}

type fakeUbus struct {
	downs atomic.Int32
	ups   atomic.Int32
}

func (f *fakeUbus) Status(_ context.Context, iface string) (ubus.InterfaceStatus, error) {
	return ubus.InterfaceStatus{
		Up:          true,
		Device:      "eth1",
		L3Device:    "pppoe-" + iface,
		IPv4Address: []ubus.IPv4Address{{Address: "198.51.100.77"}},
	}, nil
}
func (f *fakeUbus) Down(context.Context, string) error { f.downs.Add(1); return nil }
func (f *fakeUbus) Up(context.Context, string) error   { f.ups.Add(1); return nil }

type fakeFirewall struct {
	mu      sync.Mutex
	active  bool
	applies int
	removes int
}

func (f *fakeFirewall) ApplyShield(context.Context, []string, int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = true
	f.applies++
	return nil
}
func (f *fakeFirewall) RemoveShield(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = false
	f.removes++
	return nil
}
func (f *fakeFirewall) IsActive(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active, nil
}

type fakePinger struct{ fail bool }

func (p fakePinger) Ping(context.Context, string, string, time.Duration) error {
	if p.fail {
		return errors.New("timeout")
	}
	return nil
}

type fakeReader struct {
	mu      sync.Mutex
	samples []RawCounters
	idx     int
}

func (r *fakeReader) Read(string, string, string) (RawCounters, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.samples[r.idx]
	if r.idx < len(r.samples)-1 {
		r.idx++
	}
	return s, nil
}

func TestShieldManagerEnterRateLimitAndWorkerResume(t *testing.T) {
	var reportedIP, reportedReason string
	workerAction := "hold"
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer w-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/edge/ddos":
			var p struct {
				NewIP  string `json:"new_ip"`
				Reason string `json:"reason"`
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			reportedIP = p.NewIP
			reportedReason = p.Reason
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/edge/status":
			mu.Lock()
			act := workerAction
			mu.Unlock()
			_, _ = w.Write([]byte(`{"action":"` + act + `"}`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "shield.lock")
	store := state.NewStore(filepath.Join(dir, "state.json"))
	ub := &fakeUbus{}
	fw := &fakeFirewall{}

	cfg := &config.Config{
		NodeName: "x96air",
		WAN:      config.WANConfig{IfaceV4: "wan", IfaceV6: "wan6", OverlayIface: "wt0", LANIface: "br-lan"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:            true,
			WorkerURL:          srv.URL,
			WorkerToken:        "w-tok",
			WANIngressPort:     443,
			CheckInterval:      config.Duration(5 * time.Millisecond),
			SustainDuration:    config.Duration(10 * time.Millisecond),
			ConntrackThreshold: 5000,
			JunkMbpsThreshold:  300,
			RXPPSThreshold:     80000,
			MaxRedialsPerHour:  1,
			StatusPollInterval: config.Duration(10 * time.Millisecond),
		},
	}

	t0 := time.Unix(2000, 0)
	reader := &fakeReader{
		samples: []RawCounters{
			{Timestamp: t0, Conntrack: 6000, WANRxBytes: 1000, WANRxPackets: 10},
			{Timestamp: t0.Add(time.Second), Conntrack: 6000, WANRxBytes: 2000, WANRxPackets: 20},
		},
	}
	var synced atomic.Int32
	var hooked atomic.Int32

	mgr := NewShieldManager(
		cfg, ub, fakePinger{}, reader, fw,
		NewHTTPWorkerClient(srv.URL, "w-tok", 0),
		store, nil,
		func(context.Context) (string, error) { return "198.51.100.77", nil },
		func(context.Context) error { synced.Add(1); return nil },
		lockPath, nil,
		WithTimings(time.Millisecond, 50*time.Millisecond, 2*time.Millisecond),
		WithRedialHook(func(active bool) {
			if active {
				hooked.Add(1)
			}
		}),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		mgr.Run(ctx)
	}()

	// Wait for detection + EnterShield (including redial + worker /edge/ddos report).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		gotRep := reportedIP
		mu.Unlock()
		if state.IsShielded(lockPath) && ub.ups.Load() >= 2 && gotRep != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !state.IsShielded(lockPath) {
		t.Fatal("expected shield.lock to be created after sustained conntrack breach")
	}
	if ub.downs.Load() != 2 || ub.ups.Load() != 2 || hooked.Load() == 0 {
		t.Fatalf("expected wan+wan6 redial and redialHook called, got downs=%d ups=%d hooked=%d", ub.downs.Load(), ub.ups.Load(), hooked.Load())
	}

	mu.Lock()
	if reportedIP != "198.51.100.77" || !strings.Contains(reportedReason, "conntrack") {
		mu.Unlock()
		t.Fatalf("unexpected worker report: ip=%q reason=%q", reportedIP, reportedReason)
	}
	workerAction = "resume"
	mu.Unlock()

	// Wait for recovery poll to trigger ExitShield + force sync.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && (state.IsShielded(lockPath) || synced.Load() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if state.IsShielded(lockPath) || synced.Load() == 0 {
		t.Fatalf("expected shield removed and syncForce>=1, shielded=%v synced=%d", state.IsShielded(lockPath), synced.Load())
	}

	// Stop background detector loop before testing direct EnterShield rate limit cleanly.
	cancel()
	<-runDone

	// Second EnterShield within 1 hour should hit MaxRedialsPerHour=1 and skip redial while still locking + applying nft.
	if err := mgr.EnterShield(context.Background(), "second attack", EnterOptions{}); err != nil {
		t.Fatalf("second EnterShield failed: %v", err)
	}
	if ub.downs.Load() != 2 {
		t.Fatalf("expected redial skipped due to hourly quota, downs=%d", ub.downs.Load())
	}
	if !state.IsShielded(lockPath) {
		t.Fatal("expected shield.lock written even when redial skipped")
	}
}

func TestEvaluateBreachMatrix(t *testing.T) {
	cfg := &config.Config{
		PPPoEGuard: config.PPPoEGuardConfig{PingTargets: []string{"1.1.1.1"}},
		DDoSShield: config.DDoSShieldConfig{
			ConntrackThreshold: 5000,
			JunkMbpsThreshold:  300,
			RXPPSThreshold:     80000,
		},
	}

	// Normal high-bandwidth download with healthy ping & PPS <= 80000: must NOT breach.
	mgrOK := NewShieldManager(cfg, &fakeUbus{}, fakePinger{fail: false}, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil)
	if r := mgrOK.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 500, JunkMbps: 450, RXPPS: 40000,
	}); r != "" {
		t.Fatalf("expected no breach on healthy ping & PPS<=80000, got %q", r)
	}

	// ISP outage (RX_WAN == 0, ping fails): must NOT breach.
	mgrOutage := NewShieldManager(cfg, &fakeUbus{}, fakePinger{fail: true}, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil)
	if r := mgrOutage.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 10, JunkMbps: 0, RXPPS: 0,
	}); r != "" {
		t.Fatalf("expected no breach during ISP outage, got %q", r)
	}

	// Junk > 300 Mbps + RX_PPS > 80000: must breach.
	if r := mgrOK.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 100, JunkMbps: 350, RXPPS: 95000,
	}); !strings.Contains(r, "rx_pps") {
		t.Fatalf("expected rx_pps breach, got %q", r)
	}

	// Junk > 300 Mbps + ping fail: must breach.
	if r := mgrOutage.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 100, JunkMbps: 350, RXPPS: 20000,
	}); !strings.Contains(r, "ping_loss") {
		t.Fatalf("expected ping_loss breach, got %q", r)
	}
}

type fakeNotifier struct {
	mu   sync.Mutex
	msgs []string
}

func (n *fakeNotifier) Send(_ context.Context, msg string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.msgs = append(n.msgs, msg)
	return nil
}

func (n *fakeNotifier) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.msgs)
}

func TestEnterShieldNoRedialAlwaysNotifiesWhileRateLimitThrottles(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "shield.lock")
	store := state.NewStore(filepath.Join(dir, "state.json"))
	ub := &fakeUbus{}
	fw := &fakeFirewall{}
	notifier := &fakeNotifier{}

	now := time.Unix(5000, 0)
	cfg := &config.Config{
		NodeName: "edge-test",
		WAN:      config.WANConfig{IfaceV4: "wan", OverlayIface: "wt0"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:           true,
			WANIngressPort:    443,
			MaxRedialsPerHour: 1,
		},
	}

	mgr := NewShieldManager(
		cfg, ub, fakePinger{}, nil, fw, nil, store, notifier,
		func(context.Context) (string, error) { return "198.51.100.88", nil },
		nil, lockPath, nil,
		WithTimings(0, 50*time.Millisecond, time.Millisecond),
		WithClock(func() time.Time { return now }),
	)

	// Two consecutive manual --no-redial calls within seconds must BOTH send Telegram notifications
	// and must not touch the hourly rate-limit notice window.
	if err := mgr.EnterShield(context.Background(), "manual test 1", EnterOptions{Manual: true, NoRedial: true}); err != nil {
		t.Fatalf("first --no-redial EnterShield failed: %v", err)
	}
	now = now.Add(5 * time.Second)
	if err := mgr.EnterShield(context.Background(), "manual test 2", EnterOptions{Manual: true, NoRedial: true}); err != nil {
		t.Fatalf("second --no-redial EnterShield failed: %v", err)
	}
	if notifier.Count() != 2 {
		t.Fatalf("expected 2 Telegram notifications for consecutive --no-redial calls, got %d", notifier.Count())
	}
	if ub.downs.Load() != 0 {
		t.Fatalf("expected no redials with --no-redial, got %d", ub.downs.Load())
	}

	// Exhaust MaxRedialsPerHour=1 via a normal redial, then trigger 2 rate-limited entries <10m apart.
	if err := mgr.EnterShield(context.Background(), "auto attack 1", EnterOptions{}); err != nil {
		t.Fatalf("auto EnterShield 1 failed: %v", err)
	}
	if err := mgr.EnterShield(context.Background(), "auto attack 2 (rate-limited)", EnterOptions{}); err != nil {
		t.Fatalf("auto EnterShield 2 failed: %v", err)
	}
	now = now.Add(30 * time.Second)
	if err := mgr.EnterShield(context.Background(), "auto attack 3 (throttled)", EnterOptions{}); err != nil {
		t.Fatalf("auto EnterShield 3 failed: %v", err)
	}

	// Expected total: 2 (--no-redial) + 1 (auto redial 1) + 1 (first rate-limit notice) = 4.
	if notifier.Count() != 4 {
		t.Fatalf("expected rate-limit notice to be throttled after 10m window check, got total=%d", notifier.Count())
	}
}

type fakeDropReader struct {
	mu     sync.Mutex
	counts []uint64
	idx    int
}

func (f *fakeDropReader) ReadDropPackets(context.Context) (uint64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.counts[f.idx]
	if f.idx < len(f.counts)-1 {
		f.idx++
	}
	return v, true, nil
}

func TestParseFWDropPacketsAndProxyFirstRedial(t *testing.T) {
	sampleJSON := []byte(`{
		"nftables": [
			{"rule": {"chain": "prerouting_raw", "expr": [{"counter": {"packets": 45000, "bytes": 2700000}}, {"drop": null}]}},
			{"rule": {"chain": "rule_in_haproxy", "expr": [{"counter": {"packets": 1200, "bytes": 72000}}, {"return": null}]}},
			{"rule": {"chain": "rule_in_haproxy", "expr": [{"counter": {"packets": 5000, "bytes": 300000}}, {"drop": null}]}}
		]
	}`)
	total, ok, err := ParseFWDropPackets(sampleJSON)
	if err != nil || !ok || total != 50000 {
		t.Fatalf("ParseFWDropPackets = (%d, %v, %v), want (50000, true, nil)", total, ok, err)
	}

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "shield.lock")
	store := state.NewStore(filepath.Join(dir, "state.json"))
	ub := &fakeUbus{}
	fw := &fakeFirewall{}
	notifier := &fakeNotifier{}
	var synced atomic.Int32

	cfg := &config.Config{
		NodeName: "x96air",
		WAN:      config.WANConfig{IfaceV4: "wan", IfaceV6: "wan6", OverlayDevice: "wt0", LANDevice: "eth1.20"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:            true,
			Mode:               "proxy_first",
			CheckInterval:      config.Duration(5 * time.Millisecond),
			SustainDuration:    config.Duration(10 * time.Millisecond),
			FWDropPPSThreshold: 20000,
			RXPPSThreshold:     50000,
			MaxRedialsPerHour:  2,
		},
	}

	t0 := time.Unix(7000, 0)
	reader := &fakeReader{
		samples: []RawCounters{
			{Timestamp: t0, Conntrack: 300, WANRxBytes: 1000, WANRxPackets: 100},
			{Timestamp: t0.Add(time.Second), Conntrack: 300, WANRxBytes: 50_000_000, WANRxPackets: 70_100},
			{Timestamp: t0.Add(2 * time.Second), Conntrack: 300, WANRxBytes: 100_000_000, WANRxPackets: 140_100},
			{Timestamp: t0.Add(3 * time.Second), Conntrack: 300, WANRxBytes: 150_000_000, WANRxPackets: 210_100},
			{Timestamp: t0.Add(4 * time.Second), Conntrack: 300, WANRxBytes: 200_000_000, WANRxPackets: 280_100},
			{Timestamp: t0.Add(5 * time.Second), Conntrack: 300, WANRxBytes: 250_000_000, WANRxPackets: 350_100},
		},
	}
	dropReader := &fakeDropReader{counts: []uint64{1000, 41000, 81000, 121000, 161000, 201000}}

	mgr := NewShieldManager(
		cfg, ub, fakePinger{}, reader, fw, nil, store, notifier,
		func(context.Context) (string, error) { return "1.54.5.10", nil },
		func(context.Context) error { synced.Add(1); return nil },
		lockPath, nil,
		WithTimings(time.Millisecond, 50*time.Millisecond, 2*time.Millisecond),
		WithDropReader(dropReader),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.Run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ub.ups.Load() >= 2 && synced.Load() >= 1 && notifier.Count() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if state.IsShielded(lockPath) || fw.applies != 0 {
		t.Fatalf("proxy_first mode must NOT write shield.lock or apply nft cf_edge_shield (shielded=%v applies=%d)", state.IsShielded(lockPath), fw.applies)
	}
	if ub.downs.Load() < 2 || ub.ups.Load() < 2 || synced.Load() == 0 {
		t.Fatalf("expected redial + DDNS sync in proxy_first mode, got downs=%d ups=%d synced=%d", ub.downs.Load(), ub.ups.Load(), synced.Load())
	}
}

type recordingNftRunner struct {
	args []string
	out  []byte
}

func (r *recordingNftRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.args = append([]string(nil), args...)
	return r.out, nil
}

func TestNftDropReaderUsesTerseJSONFlag(t *testing.T) {
	runner := &recordingNftRunner{
		out: []byte(`{"nftables":[{"rule":{"chain":"prerouting_raw","expr":[{"counter":{"packets":123,"bytes":7380}},{"drop":null}]}}]}`),
	}
	reader := NftDropReader{runner: runner}
	pkts, ok, err := reader.ReadDropPackets(context.Background())
	if err != nil || !ok || pkts != 123 {
		t.Fatalf("ReadDropPackets = (%d, %v, %v), want (123, true, nil)", pkts, ok, err)
	}
	wantArgs := []string{"-j", "-t", "list", "table", "inet", "cf_edge_fw"}
	if strings.Join(runner.args, " ") != strings.Join(wantArgs, " ") {
		t.Fatalf("nft args = %v, want %v", runner.args, wantArgs)
	}
}

type countingDropReader struct {
	calls atomic.Int32
}

func (c *countingDropReader) ReadDropPackets(context.Context) (uint64, bool, error) {
	c.calls.Add(1)
	return 0, true, nil
}

func TestDetectorSkipsNftBelowRXPPSThreshold(t *testing.T) {
	cfg := &config.Config{
		NodeName: "x96air",
		WAN:      config.WANConfig{IfaceV4: "wan", OverlayDevice: "wt0", LANDevice: "br-lan"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:            true,
			Mode:               "proxy_first",
			CheckInterval:      config.Duration(5 * time.Millisecond),
			SustainDuration:    config.Duration(50 * time.Millisecond),
			FWDropPPSThreshold: 20000,
			RXPPSThreshold:     50000,
		},
	}

	t0 := time.Unix(8000, 0)
	// Normal traffic: 5,000 pps <= 20,000 threshold on every tick.
	reader := &fakeReader{
		samples: []RawCounters{
			{Timestamp: t0, Conntrack: 100, WANRxBytes: 1000, WANRxPackets: 100},
			{Timestamp: t0.Add(time.Second), Conntrack: 100, WANRxBytes: 500_000, WANRxPackets: 5100},
			{Timestamp: t0.Add(2 * time.Second), Conntrack: 100, WANRxBytes: 1_000_000, WANRxPackets: 10100},
			{Timestamp: t0.Add(3 * time.Second), Conntrack: 100, WANRxBytes: 1_500_000, WANRxPackets: 15100},
			{Timestamp: t0.Add(4 * time.Second), Conntrack: 100, WANRxBytes: 2_000_000, WANRxPackets: 20100},
		},
	}
	dropReader := &countingDropReader{}

	mgr := NewShieldManager(
		cfg, &fakeUbus{}, fakePinger{}, reader, &fakeFirewall{}, nil,
		state.NewStore(filepath.Join(t.TempDir(), "state.json")), nil,
		nil, nil, filepath.Join(t.TempDir(), "shield.lock"), nil,
		WithDropReader(dropReader),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	mgr.Run(ctx)

	if got := dropReader.calls.Load(); got != 0 {
		t.Fatalf("expected 0 nft drop queries when RXPPS <= FWDropPPSThreshold, got %d", got)
	}
}

type countingUbus struct {
	fakeUbus
	statusCalls atomic.Int32
}

func (c *countingUbus) Status(ctx context.Context, iface string) (ubus.InterfaceStatus, error) {
	c.statusCalls.Add(1)
	return c.fakeUbus.Status(ctx, iface)
}

type failOnceReader struct {
	calls atomic.Int32
}

func (f *failOnceReader) Read(string, string, string) (RawCounters, error) {
	if f.calls.Add(1) == 2 {
		return RawCounters{}, errors.New("read wan rx_bytes: no such device")
	}
	return RawCounters{Timestamp: time.Now(), WANRxBytes: 100, WANRxPackets: 10}, nil
}

func TestResolveWANDevicesCacheTTLAndInvalidation(t *testing.T) {
	now := time.Unix(9000, 0)
	ub := &countingUbus{}
	cfg := &config.Config{
		WAN: config.WANConfig{IfaceV4: "wan", IfaceV6: "wan6", OverlayDevice: "wt0", LANDevice: "br-lan"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:       true,
			CheckInterval: config.Duration(5 * time.Millisecond),
		},
	}

	mgr := NewShieldManager(
		cfg, ub, fakePinger{}, &failOnceReader{}, &fakeFirewall{}, nil,
		nil, nil, nil, nil, filepath.Join(t.TempDir(), "shield.lock"), nil,
		WithClock(func() time.Time { return now }),
	)

	devs := mgr.resolveWANDevices(context.Background())
	if len(devs) == 0 {
		t.Fatal("expected resolved WAN devices")
	}
	if got := ub.statusCalls.Load(); got != 2 {
		t.Fatalf("initial resolveWANDevices ubus calls = %d, want 2", got)
	}

	// Mutate returned slice to confirm callers cannot corrupt internal cache.
	devs[0] = "corrupted"

	now = now.Add(30 * time.Second)
	devs2 := mgr.resolveWANDevices(context.Background())
	if devs2[0] == "corrupted" {
		t.Fatal("cache slice leaked mutation from caller")
	}
	if got := ub.statusCalls.Load(); got != 2 {
		t.Fatalf("cached resolveWANDevices within TTL made extra ubus calls: got %d, want 2", got)
	}

	// After 60s TTL expires, ubus should be queried again.
	now = now.Add(30 * time.Second)
	_ = mgr.resolveWANDevices(context.Background())
	if got := ub.statusCalls.Load(); got != 4 {
		t.Fatalf("resolveWANDevices after TTL expiry ubus calls = %d, want 4", got)
	}

	// Reader error in Run() should invalidate cache and trigger immediate ubus refresh on next tick.
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	mgr.Run(ctx)
	if got := ub.statusCalls.Load(); got < 6 {
		t.Fatalf("expected Run reader error to invalidate WAN cache and re-query ubus, calls = %d", got)
	}
}
