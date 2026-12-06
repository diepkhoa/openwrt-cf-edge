package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ubus"
)

type recordedNftCall struct {
	args  []string
	stdin string
}

type fakeNftRunner struct {
	mu          sync.Mutex
	tableActive bool
	calls       []recordedNftCall
	countersOut []byte
	applyErr    error
	failDestroy bool
}

func (f *fakeNftRunner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, recordedNftCall{
		args:  append([]string(nil), args...),
		stdin: stdin,
	})

	joined := strings.Join(args, " ")
	if strings.Contains(joined, "list table") {
		if !f.tableActive {
			return nil, errors.New("Error: No such file or directory")
		}
		if len(f.countersOut) > 0 {
			return f.countersOut, nil
		}
		return []byte(`{"nftables":[]}`), nil
	}
	if strings.Contains(joined, "delete table") {
		f.tableActive = false
		return nil, nil
	}
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	if f.failDestroy && strings.Contains(stdin, "destroy element") {
		return nil, errors.New("Error: No such file or directory")
	}
	if strings.Contains(stdin, "table inet ") {
		f.tableActive = true
	}
	return nil, nil
}

type fakeUbusClient struct {
	dev string
}

func (f fakeUbusClient) Status(context.Context, string) (ubus.InterfaceStatus, error) {
	return ubus.InterfaceStatus{Up: true, L3Device: f.dev}, nil
}
func (fakeUbusClient) Down(context.Context, string) error { return nil }
func (fakeUbusClient) Up(context.Context, string) error   { return nil }

type fakeConnCutter struct {
	mu  sync.Mutex
	ips []string
}

func (f *fakeConnCutter) CutSource(_ context.Context, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ips = append(f.ips, ip)
	return nil
}

func baseCrowdSecConfig(apiURL, mode string) *config.Config {
	return &config.Config{
		NodeName: "x96air",
		WAN: config.WANConfig{
			IfaceV4:       "wan",
			OverlayDevice: "wt0",
			LANDevice:     "eth1.20",
		},
		CrowdSec: config.CrowdSecConfig{
			Enabled:           true,
			Mode:              mode,
			APIURL:            apiURL,
			APIKey:            "secret-key",
			PollInterval:      config.Duration(10 * time.Second),
			TableName:         "cf_edge_crowdsec",
			Priority:          4,
			IncludeIPv6:       true,
			MinPrefixV4:       16,
			MinPrefixV6:       48,
			ExcludeCloudflare: true,
			WhitelistCIDRs:    []string{"203.0.113.50/32"},
			CutConnections:    true,
			UsageMetrics:      true,
			MetricsInterval:   config.Duration(15 * time.Minute),
		},
	}
}

func TestDecisionFilterSafetyAndBounds(t *testing.T) {
	f := NewDecisionFilter(true, 16, 48, true, []string{"203.0.113.99"})

	cases := []struct {
		name   string
		d      Decision
		wantOK bool
	}{
		{"valid v4 ip", Decision{Type: "ban", Scope: "Ip", Value: "45.156.131.7", Duration: "24h"}, true},
		{"valid v6 ip", Decision{Type: "ban", Scope: "Ip", Value: "2a03:b0c0:1:e0:0:2:11e3:3001", Duration: "24h"}, true},
		{"valid v4 range /24", Decision{Type: "ban", Scope: "Range", Value: "109.105.209.0/24", Duration: "24h"}, true},
		{"valid v6 range /64", Decision{Type: "ban", Scope: "Range", Value: "2001:db8:abcd::/64", Duration: "24h"}, true},
		{"reject netbird cgnat", Decision{Type: "ban", Scope: "Ip", Value: "100.123.14.49", Duration: "24h"}, false},
		{"reject netbird ula v6", Decision{Type: "ban", Scope: "Ip", Value: "fd88:e8c9:a7af::1", Duration: "24h"}, false},
		{"reject rfc1918", Decision{Type: "ban", Scope: "Ip", Value: "192.168.1.5", Duration: "24h"}, false},
		{"reject cloudflare v4", Decision{Type: "ban", Scope: "Ip", Value: "104.16.1.1", Duration: "24h"}, false},
		{"reject cloudflare overlapping range", Decision{Type: "ban", Scope: "Range", Value: "162.158.0.0/16", Duration: "24h"}, false},
		{"reject whitelist ip", Decision{Type: "ban", Scope: "Ip", Value: "203.0.113.99", Duration: "24h"}, false},
		{"reject whitelist overlap range", Decision{Type: "ban", Scope: "Range", Value: "203.0.113.0/24", Duration: "24h"}, false},
		{"reject too broad v4 range", Decision{Type: "ban", Scope: "Range", Value: "45.0.0.0/8", Duration: "24h"}, false},
		{"reject too broad v6 range", Decision{Type: "ban", Scope: "Range", Value: "2001:db8::/32", Duration: "24h"}, false},
		{"reject AS scope", Decision{Type: "ban", Scope: "AS", Value: "8075", Duration: "24h"}, false},
		{"reject captcha type", Decision{Type: "captcha", Scope: "Ip", Value: "198.51.100.1", Duration: "24h"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := f.ParseDecision(tc.d, false)
			if ok != tc.wantOK {
				t.Fatalf("ParseDecision(%+v) = %v, want %v", tc.d, ok, tc.wantOK)
			}
		})
	}
}

func TestManagerRangeOnlySyncAndNoopCache(t *testing.T) {
	var decisions []Decision
	decisions = []Decision{
		{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "109.105.208.0/24", Duration: "23h"},
		{ID: 2, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "109.105.209.0/24", Duration: "23h"},
		{ID: 3, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "2001:db8:abcd::/64", Duration: "23h"},
		{ID: 4, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "100.123.0.0/16", Duration: "23h"}, // blocked CGNAT
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "secret-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/decisions" && r.URL.Query().Get("scopes") == "Range" {
			_ = json.NewEncoder(w).Encode(decisions)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	nft := &fakeNftRunner{
		countersOut: []byte(`{"nftables":[{"rule":{"chain":"input","comment":"cs_ranges_v4","expr":[{"counter":{"packets":51,"bytes":3060}},{"drop":null}]}},{"rule":{"chain":"input","comment":"cs_ranges_v6","expr":[{"counter":{"packets":3,"bytes":240}},{"drop":null}]}}]}`),
	}
	cfg := baseCrowdSecConfig(srv.URL, "range_only")
	mgr := NewManager(cfg, "v0.2.0", nil, fakeUbusClient{dev: "pppoe-wan"}, nil, nft, nil, nil)

	ctx := context.Background()
	if err := mgr.SyncOnce(ctx); err != nil {
		t.Fatalf("first SyncOnce failed: %v", err)
	}

	snap := mgr.Snapshot(ctx)
	if !snap.LAPIUp || !snap.NftActive {
		t.Fatalf("expected LAPIUp and NftActive true: %+v", snap)
	}
	// Adjacent /24s merge into /23 cleanly.
	if snap.ActiveRangeV4 != 1 || snap.ActiveRangeV6 != 1 {
		t.Fatalf("got ActiveRangeV4=%d ActiveRangeV6=%d, want 1 and 1", snap.ActiveRangeV4, snap.ActiveRangeV6)
	}
	if snap.DroppedPackets != 54 || snap.DroppedBytes != 3300 {
		t.Fatalf("got drops (%d pkts, %d bytes), want (54, 3300)", snap.DroppedPackets, snap.DroppedBytes)
	}

	nft.mu.Lock()
	callsAfterFirst := len(nft.calls)
	var sawRangeApply bool
	for _, c := range nft.calls {
		if strings.Contains(c.stdin, "109.105.208.0/23") {
			if strings.Contains(c.stdin, "100.123") {
				t.Fatalf("safety net failed: CGNAT leaked into nft script:\n%s", c.stdin)
			}
			sawRangeApply = true
		}
	}
	nft.mu.Unlock()
	if !sawRangeApply {
		t.Fatal("expected range apply nft call")
	}

	// Second sync with unchanged decisions should not execute `flush set` again.
	if err := mgr.SyncOnce(ctx); err != nil {
		t.Fatalf("second SyncOnce failed: %v", err)
	}
	nft.mu.Lock()
	for _, c := range nft.calls[callsAfterFirst:] {
		if strings.Contains(c.stdin, "flush set") {
			nft.mu.Unlock()
			t.Fatalf("unexpected redundant flush set when ranges unchanged:\n%s", c.stdin)
		}
	}
	nft.mu.Unlock()
}

func TestManagerFullStreamCutConnAndUsageMetrics(t *testing.T) {
	var mu sync.Mutex
	streamCall := 0
	var gotUsage UsageMetricsPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/decisions/stream":
			streamCall++
			if streamCall == 1 {
				if r.URL.Query().Get("startup") != "true" {
					t.Errorf("first stream call missing startup=true")
				}
				_ = json.NewEncoder(w).Encode(StreamResponse{
					New: []Decision{
						{Origin: "CAPI", Type: "ban", Scope: "Ip", Value: "198.51.100.10", Duration: "48h"},
						{Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "2a03:b0c0:1:e0::1", Duration: "24h"},
						{Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "2001:db8:cafe::/64", Duration: "24h"},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(StreamResponse{
				New: []Decision{
					{Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "198.51.100.20", Duration: "24h"},
					{Origin: "CAPI", Type: "ban", Scope: "Ip", Value: "198.51.100.21", Duration: "24h"},
				},
				Deleted: []Decision{
					{Type: "ban", Scope: "Ip", Value: "198.51.100.10"},
				},
			})
		case "/v1/usage-metrics":
			raw, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(raw, &gotUsage); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	nft := &fakeNftRunner{
		countersOut: []byte(`{"nftables":[{"rule":{"chain":"input","comment":"cs_ips_v4","expr":[{"counter":{"packets":120,"bytes":7200}},{"drop":null}]}}]}`),
	}
	cutter := &fakeConnCutter{}
	cfg := baseCrowdSecConfig(srv.URL, "full")
	mgr := NewManager(cfg, "v0.2.0", nil, fakeUbusClient{dev: "pppoe-wan"}, nil, nft, cutter, nil)

	ctx := context.Background()
	if err := mgr.SyncOnce(ctx); err != nil {
		t.Fatalf("startup SyncOnce failed: %v", err)
	}
	// Startup must NOT run conntrack cutter on initial 20k dump.
	if len(cutter.ips) != 0 {
		t.Fatalf("startup should not cut connections, got %v", cutter.ips)
	}

	// Incremental delta poll: cuts only local crowdsec IP (198.51.100.20), NOT CAPI (198.51.100.21).
	if err := mgr.SyncOnce(ctx); err != nil {
		t.Fatalf("delta SyncOnce failed: %v", err)
	}
	if len(cutter.ips) != 1 || cutter.ips[0] != "198.51.100.20" {
		t.Fatalf("cutter IPs = %v, want [198.51.100.20]", cutter.ips)
	}

	snap := mgr.Snapshot(ctx)
	if snap.ActiveIPv4 != 2 || snap.ActiveIPv6 != 1 || snap.ActiveRangeV6 != 1 {
		t.Fatalf("unexpected counts after delta: %+v", snap)
	}

	if err := mgr.PushUsageMetricsOnce(ctx); err != nil {
		t.Fatalf("PushUsageMetricsOnce failed: %v", err)
	}
	mu.Lock()
	comps := gotUsage.RemediationComponents
	mu.Unlock()
	if len(comps) != 1 || comps[0].Name != "x96air-cf-edge" || len(comps[0].Metrics) != 1 {
		t.Fatalf("unexpected usage metrics payload: %+v", gotUsage)
	}
	if comps[0].OS.Name == "" || comps[0].OS.Version == "" {
		t.Fatalf("expected non-empty OS metadata in usage metrics, got %+v", comps[0].OS)
	}
	var sawDroppedPkts bool
	for _, it := range comps[0].Metrics[0].Items {
		if it.Name == "dropped" && it.Unit == "packet" && it.Value == 120 {
			sawDroppedPkts = true
		}
	}
	if !sawDroppedPkts {
		t.Fatalf("expected dropped=120 packet item, got %+v", comps[0].Metrics[0].Items)
	}
}

func TestParseOSRelease(t *testing.T) {
	kwrt := `
NAME="Kwrt"
VERSION="25.12-SNAPSHOT"
ID="kwrt"
VERSION_ID="25.12-snapshot"
`
	info := parseOSRelease(kwrt)
	if info.Name != "Kwrt" || info.Version != "25.12-snapshot" || info.Family == "" {
		t.Fatalf("unexpected Kwrt OSInfo: %+v", info)
	}

	empty := parseOSRelease("")
	if empty.Name == "" || empty.Version != "unknown" {
		t.Fatalf("unexpected fallback OSInfo: %+v", empty)
	}
}

func TestApplyIPDeltaFallbackWhenDestroyUnsupported(t *testing.T) {
	nft := &fakeNftRunner{tableActive: true, failDestroy: true}
	err := ApplyIPDelta(
		context.Background(),
		nft,
		"cf_edge_crowdsec",
		[]TimedIP{{Value: "198.51.100.1", Timeout: "3600s"}},
		nil,
		[]string{"198.51.100.2"},
		nil,
	)
	if err != nil {
		t.Fatalf("expected fallback delete to succeed, got %v", err)
	}
	nft.mu.Lock()
	defer nft.mu.Unlock()
	if len(nft.calls) != 3 {
		t.Fatalf("expected 3 calls (failed destroy+add, add retry, individual delete), got %d", len(nft.calls))
	}
	if !strings.Contains(nft.calls[2].stdin, "delete element inet cf_edge_crowdsec ips_v4 { 198.51.100.2 }") {
		t.Fatalf("unexpected fallback delete script: %q", nft.calls[2].stdin)
	}
}
