package ddos

import (
	"context"
	"errors"
	"os"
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

type pppoeBridgeUbus struct{}

func (pppoeBridgeUbus) Status(_ context.Context, iface string) (ubus.InterfaceStatus, error) {
	// L2 device ("eth1.11") is alphabetically before L3 ("pppoe-wan").
	return ubus.InterfaceStatus{
		Up:          true,
		Device:      "eth1.11",
		L3Device:    "pppoe-wan",
		IPv4Address: []ubus.IPv4Address{{Address: "42.112.57.151"}},
	}, nil
}
func (pppoeBridgeUbus) Down(context.Context, string) error { return nil }
func (pppoeBridgeUbus) Up(context.Context, string) error   { return nil }

type recordingPinger struct {
	fail  bool
	mu    sync.Mutex
	devs  []string
	calls atomic.Int32
}

func (p *recordingPinger) Ping(_ context.Context, _ string, iface string, _ time.Duration) error {
	p.calls.Add(1)
	p.mu.Lock()
	p.devs = append(p.devs, iface)
	p.mu.Unlock()
	if p.fail {
		return errors.New("timeout")
	}
	return nil
}

func (p *recordingPinger) Devices() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.devs...)
}

func TestResolveWANL3DevicesPrefersL3OverL2(t *testing.T) {
	cfg := &config.Config{
		WAN: config.WANConfig{IfaceV4: "wan", IfaceV6: "wan6", OverlayDevice: "wt0", LANDevice: "eth1.20"},
		PPPoEGuard: config.PPPoEGuardConfig{
			PingTargets: []string{"1.1.1.1"},
		},
		DDoSShield: config.DDoSShieldConfig{
			JunkPPSThreshold: 1000,
			RXPPSThreshold:   80000,
		},
	}

	pinger := &recordingPinger{fail: true}
	mgr := NewShieldManager(cfg, pppoeBridgeUbus{}, pinger, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil)

	l3Devs := mgr.resolveWANL3Devices(context.Background())
	if len(l3Devs) != 1 || l3Devs[0] != "pppoe-wan" {
		t.Fatalf("resolveWANL3Devices() = %v, want [pppoe-wan] (never L2 eth1.11)", l3Devs)
	}

	fwDevs := mgr.resolveWANDevices(context.Background())
	if len(fwDevs) != 2 || fwDevs[0] != "eth1.11" || fwDevs[1] != "pppoe-wan" {
		t.Fatalf("resolveWANDevices() = %v, want [eth1.11 pppoe-wan]", fwDevs)
	}

	reason := mgr.evaluateBreach(context.Background(), l3Devs[0], RateSnapshot{
		Valid:    true,
		JunkPPS:  5000,
		RXPPS:    5000,
		JunkMbps: 3,
	})
	if !strings.Contains(reason, "junk_pps=") {
		t.Fatalf("expected junk_pps trigger, got %q", reason)
	}
	devsPinged := pinger.Devices()
	if len(devsPinged) != 1 || devsPinged[0] != "pppoe-wan" {
		t.Fatalf("expected ping bound strictly to pppoe-wan, got %v", devsPinged)
	}
}

func writeCounterFile(t *testing.T, path, val string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(val+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProcSysReaderReadMultiAndJunkPPS(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	sysRoot := filepath.Join(root, "sys")

	writeCounterFile(t, filepath.Join(procRoot, "sys", "net", "netfilter", "nf_conntrack_count"), "420")
	// Secondary WAN 6in4-wan6 adds IPv6 RX traffic; eth1.30 adds guest LAN TX traffic.
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "pppoe-wan", "statistics", "rx_bytes"), "1000")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "pppoe-wan", "statistics", "rx_packets"), "100")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "6in4-wan6", "statistics", "rx_bytes"), "500")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "6in4-wan6", "statistics", "rx_packets"), "50")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "wt0", "statistics", "tx_bytes"), "300")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "wt0", "statistics", "tx_packets"), "30")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.20", "statistics", "tx_bytes"), "200")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.20", "statistics", "tx_packets"), "20")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.30", "statistics", "tx_bytes"), "100")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.30", "statistics", "tx_packets"), "10")

	reader := &ProcSysReader{
		procRoot:        procRoot,
		sysRoot:         sysRoot,
		extraLANDevices: []string{"eth1.30"},
	}

	c1, err := reader.ReadMulti([]string{"pppoe-wan", "6in4-wan6", "pppoe-wan", "missing-dev"}, "wt0", "eth1.20")
	if err != nil {
		t.Fatalf("ReadMulti c1 failed: %v", err)
	}
	if c1.Conntrack != 420 || c1.WANRxBytes != 1500 || c1.WANRxPackets != 150 ||
		c1.OverlayTxBytes != 300 || c1.OverlayTxPackets != 30 ||
		c1.LANTxBytes != 300 || c1.LANTxPackets != 30 {
		t.Fatalf("unexpected c1 counters: %+v", c1)
	}

	// Simulate +1s: +25,000 WAN RX packets (+2MB), +1,000 overlay packets (+500KB), +4,000 LAN packets (+1MB)
	// => JunkPPS = 25000 - 1000 - 4000 = 20000 pps.
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "pppoe-wan", "statistics", "rx_bytes"), "2001000")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "pppoe-wan", "statistics", "rx_packets"), "25100")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "wt0", "statistics", "tx_packets"), "1030")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.20", "statistics", "tx_packets"), "2020")
	writeCounterFile(t, filepath.Join(sysRoot, "class", "net", "eth1.30", "statistics", "tx_packets"), "2010")

	c2, err := reader.ReadMulti([]string{"pppoe-wan", "6in4-wan6"}, "wt0", "eth1.20")
	if err != nil {
		t.Fatalf("ReadMulti c2 failed: %v", err)
	}
	c1.Timestamp = time.Unix(1000, 0)
	c2.Timestamp = c1.Timestamp.Add(time.Second)

	rates := ComputeRates(c1, c2)
	if !rates.Valid || rates.RXPPS != 25000 || rates.OverlayTXPPS != 1000 || rates.LANTXPPS != 4000 || rates.JunkPPS != 20000 {
		t.Fatalf("unexpected PPS rates: %+v", rates)
	}
}

type multiTableNftRunner struct {
	outputs map[string][]byte
	errs    map[string]error
}

func (r *multiTableNftRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) >= 5 && args[2] == "list" && args[3] == "table" {
		key := args[4] + " " + args[5]
		if err, hasErr := r.errs[key]; hasErr {
			return nil, err
		}
		if out, ok := r.outputs[key]; ok {
			return out, nil
		}
	}
	return nil, errors.New("not found")
}

func TestParseFWDropPacketsCrowdSecNamedCountersAndMultiTable(t *testing.T) {
	crowdsecJSON := []byte(`{
		"nftables": [
			{"counter": {"name": "processed", "packets": 50000}},
			{"counter": {"name": "crowdsec-blacklists-CAPI", "packets": 300}},
			{"counter": {"name": "crowdsec-blacklists-crowdsec", "packets": 1200}},
			{"rule": {"chain": "crowdsec-chain-input", "expr": [{"counter": "processed"}]}},
			{"rule": {"chain": "crowdsec-chain-input", "expr": [{"counter": "crowdsec-blacklists-CAPI"}, {"drop": null}]}},
			{"rule": {"chain": "crowdsec-chain-input", "expr": [{"counter": "crowdsec-blacklists-crowdsec"}, {"drop": null}]}},
			{"rule": {"chain": "crowdsec-chain-forward", "expr": [{"counter": "crowdsec-blacklists-CAPI"}, {"drop": null}]}},
			{"rule": {"chain": "crowdsec-chain-forward", "expr": [{"counter": "crowdsec-blacklists-crowdsec"}, {"drop": null}]}}
		]
	}`)

	pkts, ok, err := ParseFWDropPackets(crowdsecJSON)
	if err != nil || !ok || pkts != 1500 {
		t.Fatalf("ParseFWDropPackets(crowdsec) = (%d, %v, %v), want (1500, true, nil)", pkts, ok, err)
	}

	runner := &multiTableNftRunner{
		outputs: map[string][]byte{
			"inet cf_edge_fw": []byte(`{"nftables":[{"rule":{"chain":"prerouting_raw","expr":[{"counter":{"packets":4000}},{"drop":null}]}}]}`),
			"ip crowdsec":     crowdsecJSON,
		},
		errs: map[string]error{
			"ip6 crowdsec6": errors.New("No such file or directory"),
		},
	}
	dropReader := NewNftDropReader(runner, []string{"inet cf_edge_fw", "ip crowdsec", "ip6 crowdsec6"})
	total, ok, err := dropReader.ReadDropPackets(context.Background())
	if err != nil || !ok || total != 5500 {
		t.Fatalf("ReadDropPackets multi-table = (%d, %v, %v), want (5500, true, nil)", total, ok, err)
	}
}

func TestBreachWindowDefeatsPulseWaveAndPreservesConsecutive(t *testing.T) {
	// Consecutive mode (sustainWindow=0): single false resets progress.
	consec := newBreachWindow(5*time.Second, 25*time.Second, 0)
	if consec.Required() != 5 || consec.Size() != 5 {
		t.Fatalf("consecutive window = req:%d size:%d, want 5/5", consec.Required(), consec.Size())
	}
	for i, b := range []bool{true, true, true, true, false, true, true, true, true} {
		trig, _, _, _ := consec.Record(b, "r")
		if trig {
			t.Fatalf("consecutive mode must not trigger at index %d", i)
		}
	}
	if trig, _, _, _ := consec.Record(true, "r"); !trig {
		t.Fatal("expected consecutive mode to trigger on 5th consecutive true")
	}

	// Sliding window mode (5 of 7 ticks = 25s in 35s): 20s on, 5s off, 5s on -> triggers on tick 6!
	win := newBreachWindow(5*time.Second, 25*time.Second, 35*time.Second)
	if win.Required() != 5 || win.Size() != 7 {
		t.Fatalf("sliding window = req:%d size:%d, want 5/7", win.Required(), win.Size())
	}
	for i, b := range []bool{true, true, true, true, false} {
		if trig, _, _, _ := win.Record(b, "junk_pps=30000"); trig {
			t.Fatalf("unexpected early trigger at tick %d", i)
		}
	}
	trig, hits, size, reason := win.Record(true, "junk_pps=32000")
	if !trig || hits != 5 || size != 7 || reason != "junk_pps=32000" {
		t.Fatalf("expected pulse-wave trigger at 5/7, got trig=%v hits=%d size=%d reason=%q", trig, hits, size, reason)
	}

	// Sparse noise must NOT trigger.
	win.Reset()
	for i, b := range []bool{true, false, false, true, false, false, true, false, true} {
		if trig, _, _, _ := win.Record(b, "noise"); trig {
			t.Fatalf("sparse noise triggered at tick %d", i)
		}
	}
}

func TestDetectorJunkPPSAndLANDownloadNoFalsePositive(t *testing.T) {
	cfg := &config.Config{
		PPPoEGuard: config.PPPoEGuardConfig{PingTargets: []string{"1.1.1.1", "8.8.8.8"}},
		DDoSShield: config.DDoSShieldConfig{
			JunkPPSThreshold:  25000,
			JunkMbpsThreshold: 220,
			RXPPSThreshold:    70000,
		},
	}

	pinger := &recordingPinger{fail: true}
	mgr := NewShieldManager(cfg, &fakeUbus{}, pinger, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil)

	// LAN downloading 300 Mbps: WAN RX == LAN TX => JunkPPS=0, JunkMbps=0 => NO breach despite ping_loss!
	if r := mgr.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 500, RXPPS: 26000, LANTXPPS: 26000, JunkPPS: 0, JunkMbps: 0,
	}); r != "" {
		t.Fatalf("expected no false positive during legitimate LAN download, got %q", r)
	}
	if calls := pinger.calls.Load(); calls != 0 {
		t.Fatalf("expected 0 pings when JunkPPS and JunkMbps are below thresholds, got %d", calls)
	}

	// Small-packet 64B UDP flood into closed ports: 30k pps (~15 Mbps), ping fails => triggers JunkPPS!
	if r := mgr.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 500, RXPPS: 30000, JunkPPS: 30000, JunkMbps: 15,
	}); !strings.Contains(r, "junk_pps=30000 > 25000 + ping_loss") {
		t.Fatalf("expected junk_pps ping_loss trigger, got %q", r)
	}
}

func TestDetectorConntrackTwoTierSignalAndHardCeiling(t *testing.T) {
	// 1. Legacy compatibility: ConntrackRequireSignal=false triggers immediately on soft threshold.
	legacyCfg := &config.Config{
		DDoSShield: config.DDoSShieldConfig{ConntrackThreshold: 12000},
	}
	legacyMgr := NewShieldManager(legacyCfg, &fakeUbus{}, fakePinger{fail: false}, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil)
	if r := legacyMgr.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 15000, JunkPPS: 10,
	}); !strings.Contains(r, "conntrack=15000 > 12000") {
		t.Fatalf("expected legacy soft conntrack trigger, got %q", r)
	}

	// 2. Two-tier conntrack with signal corroboration.
	dropReader := &countingDropReader{}
	v2Cfg := &config.Config{
		DDoSShield: config.DDoSShieldConfig{
			ConntrackThreshold:     12000,
			ConntrackHardThreshold: 40000,
			ConntrackRequireSignal: true,
			ConntrackMinJunkPPS:    1000,
			FWDropPPSThreshold:     25000,
		},
	}
	v2Mgr := NewShieldManager(v2Cfg, &fakeUbus{}, fakePinger{fail: false}, nil, &fakeFirewall{}, nil, nil, nil, nil, nil, "", nil, WithDropReader(dropReader))

	// LAN torrent: high conntrack (15000) but healthy ping and JunkPPS=50, RXPPS=500 => NO breach, AND skips nft query!
	curLow := RawCounters{Conntrack: 15000}
	lowRates := RateSnapshot{Valid: true, Conntrack: 15000, RXPPS: 500, JunkPPS: 50}
	if v2Mgr.shouldQueryFWDrops(lowRates, curLow) {
		t.Fatal("expected shouldQueryFWDrops=false when RXPPS < ConntrackMinJunkPPS")
	}
	if r := v2Mgr.evaluateBreach(context.Background(), "pppoe-wan", lowRates); r != "" {
		t.Fatalf("expected no trigger on LAN torrent with healthy WAN, got %q", r)
	}

	// High conntrack + JunkPPS corroboration => triggers!
	if r := v2Mgr.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 15000, RXPPS: 2500, JunkPPS: 2000,
	}); !strings.Contains(r, "conntrack=15000 > 12000 + junk_pps=2000") {
		t.Fatalf("expected corroborated conntrack+junk_pps trigger, got %q", r)
	}

	// High conntrack + FWDropPPS corroboration (e.g. RXPPS=2000, JunkPPS=400, FWDropPPS=1500).
	dropRates := RateSnapshot{Valid: true, Conntrack: 15000, RXPPS: 2000, JunkPPS: 400, HasFWDrops: true, FWDropPPS: 1500}
	if !v2Mgr.shouldQueryFWDrops(dropRates, curLow) {
		t.Fatal("expected shouldQueryFWDrops=true when conntrack > soft threshold and RXPPS >= MinJunkPPS")
	}
	if r := v2Mgr.evaluateBreach(context.Background(), "pppoe-wan", dropRates); !strings.Contains(r, "fw_drop_pps=1500") {
		t.Fatalf("expected corroborated conntrack+fw_drop_pps trigger, got %q", r)
	}

	// Conntrack hard ceiling (45000 > 40000) triggers even with zero WAN flood / healthy ping.
	if r := v2Mgr.evaluateBreach(context.Background(), "pppoe-wan", RateSnapshot{
		Valid: true, Conntrack: 45000, RXPPS: 10, JunkPPS: 10,
	}); !strings.Contains(r, "conntrack_hard=45000 > 40000") {
		t.Fatalf("expected conntrack_hard trigger, got %q", r)
	}

	// Verify Run() end-to-end with sliding window triggers redial on corroborated breach.
	dir := t.TempDir()
	store := state.NewStore(filepath.Join(dir, "state.json"))
	ub := &fakeUbus{}
	var synced atomic.Int32
	t0 := time.Unix(9500, 0)
	runCfg := &config.Config{
		NodeName: "x96air",
		WAN:      config.WANConfig{IfaceV4: "wan", OverlayDevice: "wt0", LANDevice: "eth1.20"},
		DDoSShield: config.DDoSShieldConfig{
			Enabled:                true,
			Mode:                   "proxy_first",
			CheckInterval:          config.Duration(5 * time.Millisecond),
			SustainDuration:        config.Duration(10 * time.Millisecond),
			SustainWindow:          config.Duration(15 * time.Millisecond), // 2 of 3 ticks
			ConntrackThreshold:     12000,
			ConntrackHardThreshold: 40000,
			ConntrackRequireSignal: true,
			ConntrackMinJunkPPS:    1000,
			MaxRedialsPerHour:      2,
		},
	}
	reader := &fakeReader{samples: []RawCounters{
		{Timestamp: t0, Conntrack: 15000, WANRxBytes: 1000, WANRxPackets: 100},
		{Timestamp: t0.Add(time.Second), Conntrack: 15000, WANRxBytes: 1_000_000, WANRxPackets: 3100},   // +3000 pps junk -> hit 1/3
		{Timestamp: t0.Add(2 * time.Second), Conntrack: 15000, WANRxBytes: 1_001_000, WANRxPackets: 3110}, // gap (+10 pps) -> still 1/3
		{Timestamp: t0.Add(3 * time.Second), Conntrack: 15000, WANRxBytes: 2_000_000, WANRxPackets: 6110}, // +3000 pps junk -> hit 2/3 -> trigger!
	}}
	runMgr := NewShieldManager(
		runCfg, ub, fakePinger{fail: false}, reader, &fakeFirewall{}, nil, store, &fakeNotifier{},
		func(context.Context) (string, error) { return "1.54.5.20", nil },
		func(context.Context) error { synced.Add(1); return nil },
		filepath.Join(dir, "shield.lock"), nil,
		WithTimings(time.Millisecond, 50*time.Millisecond, 2*time.Millisecond),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runMgr.Run(ctx)
	}()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ub.ups.Load() >= 1 && synced.Load() >= 1 {
			break
		}
	}
	cancel()
	<-done
	if synced.Load() == 0 {
		t.Fatal("expected sliding-window Run() to tolerate 1-tick gap and trigger proxy_first redial")
	}
}
