package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/cloudflare"
	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ubus"
)

func TestRenderStatusIncludesVersionAndDisabledFeaturesAsFalse(t *testing.T) {
	cfg := &config.Config{
		NodeName: "knr3053",
		WAN:      config.WANConfig{IfaceV4: "wan"},
		Cloudflare: config.CloudflareConfig{
			Enabled: true,
			Records: []config.RecordConfig{{Subdomain: "test.example.com", IPv4: true, IPv6: false}},
		},
		Reconcile:  config.ReconcileConfig{Enabled: false},
		PPPoEGuard: config.PPPoEGuardConfig{Enabled: false},
		DDoSShield: config.DDoSShieldConfig{Enabled: false},
		AutoUpdate: config.AutoUpdateConfig{Enabled: false, Time: "03:30", Restart: true},
		Telegram:   config.TelegramConfig{Enabled: false},
	}

	var buf bytes.Buffer
	renderStatus(&buf, statusReport{
		OS:        "linux/arm64",
		Version:   "v0.1.3",
		Cfg:       cfg,
		StateFile: "/tmp/cf-edge-state.json",
		State:     state.RuntimeState{LastIPv4: "42.118.213.53"},
		LiveIPv4:  "42.118.213.53",
		LiveL3Dev: "phy1-sta0",
		UbusStatus: ubus.InterfaceStatus{
			Up:       true,
			L3Device: "phy1-sta0",
		},
	})

	out := buf.String()
	for _, want := range []string{
		"OS:            linux/arm64",
		"Version:       v0.1.3",
		"IPv6 DDNS:     false",
		"Reconcile:     false",
		"PPPoE Guard:   false",
		"DDoS Shield:   false (shield=inactive, nft=false)",
		"Edge Firewall: false",
		"Metrics:       false",
		"Mesh Watchdog: false",
		"Auto-Update:   false",
		"Telegram:      false",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderStatusEnabledAutoUpdateAndFeatures(t *testing.T) {
	cfg := &config.Config{
		NodeName: "knr3053",
		WAN:      config.WANConfig{IfaceV4: "wan"},
		Cloudflare: config.CloudflareConfig{
			Enabled: true,
			Records: []config.RecordConfig{{Subdomain: "test.example.com", IPv4: true, IPv6: true}},
		},
		Reconcile:  config.ReconcileConfig{Enabled: true, Interval: config.Duration(10 * time.Minute)},
		PPPoEGuard: config.PPPoEGuardConfig{Enabled: true},
		DDoSShield: config.DDoSShieldConfig{Enabled: true, Mode: "proxy_first", FWDropPPSThreshold: 30000},
		AutoUpdate: config.AutoUpdateConfig{Enabled: true, Time: "04:15", Restart: true},
		Telegram:   config.TelegramConfig{Enabled: true},
	}

	var buf bytes.Buffer
	renderStatus(&buf, statusReport{
		OS:       "linux/arm64",
		Version:  "v0.1.3",
		Cfg:      cfg,
		LiveIPv4: "42.118.213.53",
		LiveIPv6: "2405::1",
		State: state.RuntimeState{
			PPPoEStatus: &state.PPPoERuntimeInfo{State: "healthy", RedialCount: 0, LastAction: "none"},
		},
	})

	out := buf.String()
	for _, want := range []string{
		"Auto-Update:   true (time=04:15, restart=true)",
		"Reconcile:     true (interval=10m0s)",
		"PPPoE Guard:   true (state=healthy redials=0 last_action=none)",
		"DDoS Shield:   true (mode=proxy_first, fw_drop_pps=30000, nft=false)",
		"Telegram:      true",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderStatusJSON(t *testing.T) {
	cfg := &config.Config{
		NodeName: "edge-main",
		WAN:      config.WANConfig{IfaceV4: "wan"},
		Cloudflare: config.CloudflareConfig{
			Enabled: true,
			Records: []config.RecordConfig{{Subdomain: "wg.example.com", IPv4: true, IPv6: false}},
		},
		Reconcile:  config.ReconcileConfig{Enabled: true, Interval: config.Duration(10 * time.Minute)},
		DDoSShield: config.DDoSShieldConfig{Enabled: true},
		AutoUpdate: config.AutoUpdateConfig{Enabled: false, Time: "03:30", Restart: true},
	}

	var buf bytes.Buffer
	err := renderStatusJSON(&buf, statusReport{
		OS:        "linux/arm64",
		Platform:  "openwrt (ubus, procd)",
		HasUbus:   true,
		Version:   "v0.1.5",
		Cfg:       cfg,
		StateFile: "/tmp/cf-edge-state.json",
		LiveIPv4:  "198.51.100.10",
		LiveL3Dev: "pppoe-wan",
		Shielded:  true,
		NftActive: true,
		Lock: state.ShieldLock{
			Active:         true,
			Reason:         "conntrack=6000",
			WANIngressPort: 443,
			EnteredAt:      time.Unix(1700000000, 0).UTC(),
		},
		UbusStatus: ubus.InterfaceStatus{Up: true, L3Device: "pppoe-wan", Uptime: 3600},
		State: state.RuntimeState{
			LastIPv4: "198.51.100.10",
			Records: map[string]state.RecordState{
				"wg.example.com|A": {RecordID: "rid-1", Subdomain: "wg.example.com", Type: "A", IP: "198.51.100.10"},
			},
		},
	})
	if err != nil {
		t.Fatalf("renderStatusJSON failed: %v", err)
	}

	var decoded statusJSON
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal status JSON failed: %v", err)
	}
	if decoded.Version != "v0.1.5" || !decoded.Shield.Active || !decoded.Shield.NftActive {
		t.Fatalf("unexpected shield/version JSON: %+v", decoded)
	}
	if !decoded.Features.DDNS || !decoded.Features.DDoSShield || decoded.Features.AutoUpdate || decoded.Features.IPv6DDNS {
		t.Fatalf("unexpected features JSON: %+v", decoded.Features)
	}
	if len(decoded.Records) != 1 || decoded.Records[0].RecordID != "rid-1" || !decoded.PPPoE.Up {
		t.Fatalf("unexpected records/pppoe JSON: %+v", decoded)
	}
}

func TestRenderStatusHidesDDNSAndReconcileWhenCloudflareDisabled(t *testing.T) {
	cfg := &config.Config{
		NodeName:   "router-no-ddns",
		WAN:        config.WANConfig{IfaceV4: "wan"},
		Cloudflare: config.CloudflareConfig{Enabled: false},
		Reconcile:  config.ReconcileConfig{Enabled: false},
	}

	rep := statusReport{
		OS:        "linux/arm64",
		Version:   "v0.1.9",
		Cfg:       cfg,
		StateFile: "/tmp/cf-edge-state.json",
		LiveIPv4:  "1.54.4.207",
		LiveL3Dev: "pppoe-wan",
		State: state.RuntimeState{
			LastIPv4:    "1.54.4.207",
			LastUpdated: time.Unix(1700000000, 0),
			Records: map[string]state.RecordState{
				"old.example.com|A": {Subdomain: "old.example.com", Type: "A", IP: "1.54.4.207"},
			},
		},
	}

	var txt bytes.Buffer
	renderStatus(&txt, rep)
	out := txt.String()
	for _, want := range []string{"DDNS:          false", "Reconcile:     false"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
	for _, hidden := range []string{"Cached IPv4", "Last Sync", "IPv6 DDNS", "DNS Records", "old.example.com"} {
		if strings.Contains(out, hidden) {
			t.Fatalf("expected %q hidden when cloudflare disabled, got:\n%s", hidden, out)
		}
	}

	var js bytes.Buffer
	if err := renderStatusJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	var decoded statusJSON
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Features.DDNS || decoded.Features.Reconcile || decoded.CachedIPv4 != "" || len(decoded.Records) != 0 {
		t.Fatalf("expected DDNS/Reconcile/records disabled in JSON, got %+v", decoded)
	}
}

type fakeStatusCFAPI struct {
	records map[string][]cloudflare.DNSRecord
	err     error
}

func (f *fakeStatusCFAPI) ListRecords(_ context.Context, _, recordType, name string) ([]cloudflare.DNSRecord, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.records[name+"|"+recordType], nil
}

func (f *fakeStatusCFAPI) CreateRecord(context.Context, string, cloudflare.DNSRecord) (cloudflare.DNSRecord, error) {
	return cloudflare.DNSRecord{}, nil
}

func (f *fakeStatusCFAPI) UpdateRecord(context.Context, string, string, cloudflare.DNSRecord) (cloudflare.DNSRecord, error) {
	return cloudflare.DNSRecord{}, nil
}

func (f *fakeStatusCFAPI) DeleteRecord(context.Context, string, string) error {
	return nil
}

func TestLiveDNSStatusAndCacheFallback(t *testing.T) {
	modTime := time.Unix(1700000500, 0).UTC()
	reconcileTime := time.Unix(1700000600, 0).UTC()
	cfg := &config.Config{
		NodeName: "x96air",
		WAN:      config.WANConfig{IfaceV4: "wan"},
		Cloudflare: config.CloudflareConfig{
			Enabled: true,
			ZoneID:  "zone-1",
			Records: []config.RecordConfig{
				{Subdomain: "wg.example.com", IPv4: true, IPv6: true, ProxiedOnIPChange: true},
			},
		},
		Reconcile: config.ReconcileConfig{Enabled: true, Interval: config.Duration(20 * time.Minute)},
	}
	st := state.RuntimeState{
		LastIPv4:    "42.112.57.151",
		LastIPv6:    "2405:4803::1",
		LastUpdated: modTime,
		ReconcileStatus: &state.ReconcileRuntimeInfo{
			LastCheck:  reconcileTime,
			LastResult: "ok",
			FixedCount: 1,
		},
		Records: map[string]state.RecordState{
			"wg.example.com|A":    {RecordID: "rid-a", Subdomain: "wg.example.com", Type: "A", IP: "42.112.57.151", Proxied: false, UpdatedAt: modTime},
			"wg.example.com|AAAA": {RecordID: "rid-aaaa", Subdomain: "wg.example.com", Type: "AAAA", IP: "2405:4803::1", Proxied: true, UpdatedAt: modTime},
		},
	}

	// Case 1: Live Cloudflare shows AAAA missing while A is proxied=false (despite stale cache saying AAAA proxied=true).
	api := &fakeStatusCFAPI{
		records: map[string][]cloudflare.DNSRecord{
			"wg.example.com|A": {
				{ID: "rid-a", Type: "A", Name: "wg.example.com", Content: "42.112.57.99", Proxied: false, ModifiedOn: modTime},
			},
		},
	}
	liveRep := fetchLiveDNSReport(context.Background(), cfg, api, st, "42.112.57.151", "2405:4803::1")
	var txt bytes.Buffer
	renderStatus(&txt, statusReport{
		OS:       "linux/arm64",
		Version:  "v0.1.16",
		Cfg:      cfg,
		State:    st,
		LiveIPv4: "42.112.57.151",
		LiveIPv6: "2405:4803::1",
		LiveDNS:  liveRep,
	})
	out := txt.String()
	for _, want := range []string{
		"DNS Records (live):",
		"drift=expected:42.112.57.151",
		"MISSING on Cloudflare expected=2405:4803::1",
		`result="ok" fixed=1`,
		"updated=" + modTime.Local().Format(time.RFC3339),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in status output:\n%s", want, out)
		}
	}

	var js bytes.Buffer
	if err := renderStatusJSON(&js, statusReport{
		OS: "linux/arm64", Version: "v0.1.16", Cfg: cfg, State: st, LiveDNS: liveRep,
	}); err != nil {
		t.Fatal(err)
	}
	var decoded statusJSON
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RecordsSource != "live" || len(decoded.LiveRecords) != 2 || decoded.ReconcileStatus == nil || decoded.ReconcileStatus.FixedCount != 1 {
		t.Fatalf("unexpected live JSON fields: %+v", decoded)
	}

	// Case 2: API failure falls back gracefully to cached state.
	fallbackRep := fetchLiveDNSReport(context.Background(), cfg, &fakeStatusCFAPI{err: errors.New("timeout")}, st, "42.112.57.151", "2405:4803::1")
	if fallbackRep.Source != "cache" || fallbackRep.Error != "timeout" || len(fallbackRep.Records) != 2 {
		t.Fatalf("unexpected fallback report: %+v", fallbackRep)
	}
}
