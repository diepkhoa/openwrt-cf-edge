package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseValidFullConfig(t *testing.T) {
	raw := `
node_name: "edge-x96"
wan:
  iface_v4: "wan"
  iface_v6: "wan6"
  overlay_iface: "wt0"
  lan_iface: "br-lan"
cloudflare:
  zone_id: "zone-123"
  api_token: "token-abc"
  records:
    - subdomain: "wg-x96.example.com."
      ipv4: true
      ipv6: true
      proxied: false
reconcile:
  enabled: true
  interval: "15m"
  resolvers: ["1.1.1.1", "8.8.8.8:53"]
pppoe_guard:
  enabled: true
  boot_grace: "60s"
  initial_wait: "30s"
  ping_targets: ["1.1.1.1"]
ddos_shield:
  enabled: true
  worker_url: "https://shield.example.com/"
  worker_token: "w-secret"
  wan_ingress_port: 8443
  check_interval: "5s"
  sustain_duration: "25s"
  conntrack_threshold: 6000
  junk_mbps_threshold: 350
  rx_pps_threshold: 85000
  max_redials_per_hour: 4
  status_poll_interval: "3m"
telegram:
  enabled: true
  bot_token: "bot-123"
  chat_id: "chat-456"
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse returned unexpected error: %v", err)
	}
	if cfg.NodeName != "edge-x96" {
		t.Fatalf("NodeName = %q, want edge-x96", cfg.NodeName)
	}
	if cfg.WAN.LANIface != "br-lan" {
		t.Fatalf("LANIface = %q, want br-lan", cfg.WAN.LANIface)
	}
	if cfg.Cloudflare.Records[0].Subdomain != "wg-x96.example.com" {
		t.Fatalf("Subdomain = %q, want trailing dot stripped", cfg.Cloudflare.Records[0].Subdomain)
	}
	if !cfg.NeedsIPv6() {
		t.Fatal("NeedsIPv6() = false, want true")
	}
	if cfg.Reconcile.Resolvers[0] != "1.1.1.1:53" {
		t.Fatalf("Resolver[0] = %q, want 1.1.1.1:53", cfg.Reconcile.Resolvers[0])
	}
	if cfg.DDoSShield.WorkerURL != "https://shield.example.com" {
		t.Fatalf("WorkerURL = %q, want trailing slash trimmed", cfg.DDoSShield.WorkerURL)
	}
	if cfg.DDoSShield.RXPPSThreshold != 85000 {
		t.Fatalf("RXPPSThreshold = %v, want 85000", cfg.DDoSShield.RXPPSThreshold)
	}
}

func TestParseDefaultsAndOptionalFields(t *testing.T) {
	raw := `
cloudflare:
  zone_id: "zone-123"
  api_token: "token-abc"
  records:
    - subdomain: "node.example.com"
      ipv4: true
      ipv6: false
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !cfg.Cloudflare.Enabled {
		t.Fatal("Cloudflare.Enabled should default to true")
	}
	if cfg.NodeName == "" {
		t.Fatal("NodeName should default to hostname or openwrt")
	}
	if cfg.WAN.IfaceV4 != "wan" {
		t.Fatalf("IfaceV4 = %q, want wan", cfg.WAN.IfaceV4)
	}
	if cfg.NeedsIPv6() {
		t.Fatal("NeedsIPv6() = true, want false")
	}
	if !cfg.Reconcile.Enabled || cfg.Reconcile.Interval.Std() != 10*time.Minute {
		t.Fatalf("unexpected reconcile defaults: %+v", cfg.Reconcile)
	}
	if cfg.DDoSShield.WANIngressPort != 443 || cfg.DDoSShield.RXPPSThreshold != 80000 {
		t.Fatalf("unexpected ddos defaults: %+v", cfg.DDoSShield)
	}
	if cfg.AutoUpdate.Enabled || cfg.AutoUpdate.Time != "03:30" || !cfg.AutoUpdate.Restart {
		t.Fatalf("unexpected auto_update defaults: %+v", cfg.AutoUpdate)
	}
	if cfg.EdgeFirewall.Enabled || cfg.EdgeFirewall.RefreshInterval.Std() != 7*24*time.Hour ||
		cfg.EdgeFirewall.CachePath != DefaultGeoIPCachePath || !cfg.EdgeFirewall.IncludeCloudflare ||
		!cfg.EdgeFirewall.RollbackOnCheckFail {
		t.Fatalf("unexpected edge_firewall defaults: %+v", cfg.EdgeFirewall)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
cloudflare:
  zone_id: "z"
  api_token: "t"
  records:
    - subdomain: "a.example.com"
      ipv4: true
reconcile:
  enabled: false
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Reconcile.Enabled {
		t.Fatal("Reconcile.Enabled = true, want false")
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "missing zone_id",
			yaml: "cloudflare:\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true",
			want: "zone_id",
		},
		{
			name: "duplicate subdomain",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\n    - subdomain: A.B.\n      ipv6: true",
			want: "duplicate",
		},
		{
			name: "record neither ipv4 nor ipv6",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b",
			want: "ipv4 or ipv6",
		},
		{
			name: "invalid duration",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nreconcile:\n  interval: bad",
			want: "invalid duration",
		},
		{
			name: "ddos missing overlay_iface",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nddos_shield:\n  enabled: true\n  worker_url: https://w.example.com\n  worker_token: tok",
			want: "overlay_iface",
		},
		{
			name: "ddos invalid worker_url",
			yaml: "wan:\n  overlay_iface: wt0\ncloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nddos_shield:\n  enabled: true\n  worker_url: ftp://bad\n  worker_token: tok",
			want: "worker_url",
		},
		{
			name: "telegram missing chat_id",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\ntelegram:\n  enabled: true\n  bot_token: b",
			want: "chat_id",
		},
		{
			name: "auto_update invalid time",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nauto_update:\n  enabled: true\n  time: \"25:99\"",
			want: "auto_update.time",
		},
		{
			name: "edge_firewall forbidden br-lan wan_devices",
			yaml: "wan:\n  lan_iface: br-lan\n  overlay_iface: wt0\ncloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nedge_firewall:\n  enabled: true\n  wan_devices: [\"br-lan\"]\n  rules:\n    - name: web\n      chain: input\n      proto: tcp\n      ports: [443]",
			want: "edge_firewall.wan_devices",
		},
		{
			name: "edge_firewall port 22 blocked by default",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nedge_firewall:\n  enabled: true\n  rules:\n    - name: ssh\n      chain: input\n      proto: tcp\n      ports: [22]",
			want: "port 22",
		},
		{
			name: "edge_firewall udp with max_conns_per_ip rejected",
			yaml: "cloudflare:\n  zone_id: z\n  api_token: t\n  records:\n    - subdomain: a.b\n      ipv4: true\nedge_firewall:\n  enabled: true\n  rules:\n    - name: rtc\n      chain: forward\n      proto: udp\n      ports: [50044]\n      max_conns_per_ip: 10",
			want: "only apply to tcp",
		},
		{
			name: "metrics rejects wildcard bind_device",
			yaml: "cloudflare:\n  enabled: false\nmetrics:\n  enabled: true\n  bind_device: \"0.0.0.0\"",
			want: "metrics.bind_device",
		},
		{
			name: "metrics defaults bind_device from overlay_device",
			yaml: "cloudflare:\n  enabled: false\nmetrics:\n  enabled: true",
			want: "metrics.bind_device",
		},
		{
			name: "mesh_watchdog requires overlay_device",
			yaml: "cloudflare:\n  enabled: false\nmesh_watchdog:\n  enabled: true\n  peers:\n    - name: a\n      ip: 100.123.0.1\n      site: s1\n    - name: b\n      ip: 100.123.0.2\n      site: s2",
			want: "overlay_device",
		},
		{
			name: "mesh_watchdog rejects duplicate peer IP",
			yaml: "wan:\n  overlay_device: wt0\ncloudflare:\n  enabled: false\nmesh_watchdog:\n  enabled: true\n  peers:\n    - name: a\n      ip: 100.123.0.1\n      site: s1\n    - name: b\n      ip: 100.123.0.1\n      site: s2",
			want: "duplicate mesh_watchdog peer IP",
		},
	}

	// Also verify normalizing single-digit hour and preserving restart=false.
	customAU := `
cloudflare:
  zone_id: z
  api_token: t
  records:
    - subdomain: a.b
      ipv4: true
auto_update:
  enabled: true
  time: "4:5"
  restart: false
`
	parsedAU, err := Parse([]byte(customAU))
	if err != nil {
		t.Fatalf("unexpected auto_update parse error: %v", err)
	}
	if !parsedAU.AutoUpdate.Enabled || parsedAU.AutoUpdate.Time != "04:05" || parsedAU.AutoUpdate.Restart {
		t.Fatalf("unexpected parsed auto_update: %+v", parsedAU.AutoUpdate)
	}

	// When cloudflare.enabled=false, zone/token/records are optional and reconcile cascades to false.
	noDDNS, err := Parse([]byte(`
cloudflare:
  enabled: false
reconcile:
  enabled: true
edge_firewall:
  enabled: true
  rules:
    - name: web
      chain: input
      proto: tcp
      ports: [443]
`))
	if err != nil {
		t.Fatalf("expected valid config with cloudflare.enabled=false, got: %v", err)
	}
	if noDDNS.Cloudflare.Enabled || noDDNS.Reconcile.Enabled || noDDNS.NeedsIPv6() {
		t.Fatalf("expected DDNS, Reconcile, and IPv6 DDNS disabled, got cf=%v rec=%v", noDDNS.Cloudflare.Enabled, noDDNS.Reconcile.Enabled)
	}

	// Verify preferred overlay_device/lan_device/wan_device_v4 sync cleanly with legacy aliases.
	newDevCfg, err := Parse([]byte(`
wan:
  iface_v4: "wan"
  wan_device_v4: "eth1.11"
  overlay_device: "wt0"
  lan_device: "br-lan.50"
cloudflare:
  enabled: false
`))
	if err != nil {
		t.Fatalf("expected valid device config, got: %v", err)
	}
	if newDevCfg.WAN.EffectiveOverlayDevice() != "wt0" || newDevCfg.WAN.OverlayIface != "wt0" ||
		newDevCfg.WAN.EffectiveLANDevice() != "br-lan.50" || newDevCfg.WAN.LANIface != "br-lan.50" ||
		newDevCfg.WAN.WANDeviceV4 != "eth1.11" {
		t.Fatalf("unexpected normalized WANConfig: %+v", newDevCfg.WAN)
	}

	// Verify proxy_first DDoS mode allows empty worker_url/worker_token and proxied_on_ip_change validates.
	proxyFirstCfg, err := Parse([]byte(`
wan:
  overlay_device: "wt0"
  lan_device: "eth1.20"
  extra_lan_devices: ["eth1.30", "eth1.20", "eth1.30"]
cloudflare:
  zone_id: z
  api_token: t
  records:
    - subdomain: edge.example.com
      ipv4: true
      proxied_on_ip_change: true
ddos_shield:
  enabled: true
  mode: "proxy_first"
  fw_drop_pps_threshold: 30000
`))
	if err != nil {
		t.Fatalf("expected valid proxy_first config, got: %v", err)
	}
	if proxyFirstCfg.DDoSShield.Mode != "proxy_first" || proxyFirstCfg.DDoSShield.FWDropPPSThreshold != 30000 {
		t.Fatalf("unexpected DDoSShield config: %+v", proxyFirstCfg.DDoSShield)
	}
	// Legacy/minimal config must leave all DDoS v2 opt-in features disabled/zero.
	if proxyFirstCfg.DDoSShield.SustainWindow.Std() != 0 ||
		proxyFirstCfg.DDoSShield.ConntrackHardThreshold != 0 ||
		proxyFirstCfg.DDoSShield.ConntrackRequireSignal ||
		proxyFirstCfg.DDoSShield.ConntrackMinJunkPPS != 0 ||
		proxyFirstCfg.DDoSShield.JunkPPSThreshold != 0 ||
		len(proxyFirstCfg.DDoSShield.FWDropTables) != 0 {
		t.Fatalf("omitted DDoS v2 options must default to disabled/zero, got: %+v", proxyFirstCfg.DDoSShield)
	}
	if eff := proxyFirstCfg.DDoSShield.EffectiveFWDropTables(); len(eff) != 1 || eff[0] != "inet cf_edge_fw" {
		t.Fatalf("EffectiveFWDropTables = %v, want [inet cf_edge_fw]", eff)
	}

	// Verify explicit DDoS v2 fields normalize and proxy_first allows junk_pps_threshold alone.
	v2Cfg, err := Parse([]byte(`
wan:
  overlay_device: wt0
cloudflare:
  enabled: false
ddos_shield:
  enabled: true
  mode: proxy_first
  check_interval: 5s
  sustain_duration: 25s
  sustain_window: 35s
  conntrack_threshold: 12000
  conntrack_hard_threshold: 40000
  conntrack_require_signal: true
  junk_pps_threshold: 25000
  fw_drop_tables: ["INET  cf_edge_fw", "ip crowdsec", "inet cf_edge_fw", "ip6 crowdsec6"]
`))
	if err != nil {
		t.Fatalf("expected valid DDoS v2 config, got: %v", err)
	}
	if v2Cfg.DDoSShield.SustainWindow.Std() != 35*time.Second ||
		v2Cfg.DDoSShield.ConntrackHardThreshold != 40000 ||
		!v2Cfg.DDoSShield.ConntrackRequireSignal ||
		v2Cfg.DDoSShield.ConntrackMinJunkPPS != 1000 ||
		v2Cfg.DDoSShield.JunkPPSThreshold != 25000 ||
		strings.Join(v2Cfg.DDoSShield.FWDropTables, ",") != "inet cf_edge_fw,ip crowdsec,ip6 crowdsec6" {
		t.Fatalf("unexpected DDoS v2 normalized config: %+v", v2Cfg.DDoSShield)
	}

	for _, badV2 := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "sustain_window smaller than sustain_duration",
			yaml: "wan:\n  overlay_device: wt0\ncloudflare:\n  enabled: false\nddos_shield:\n  enabled: true\n  mode: proxy_first\n  sustain_duration: 25s\n  sustain_window: 15s\n  junk_pps_threshold: 1000",
			want: "sustain_window must be >= sustain_duration",
		},
		{
			name: "sustain_window exceeds 4x sustain_duration",
			yaml: "wan:\n  overlay_device: wt0\ncloudflare:\n  enabled: false\nddos_shield:\n  enabled: true\n  mode: proxy_first\n  sustain_duration: 25s\n  sustain_window: 120s\n  junk_pps_threshold: 1000",
			want: "4 * sustain_duration",
		},
		{
			name: "conntrack_hard_threshold <= conntrack_threshold",
			yaml: "wan:\n  overlay_device: wt0\ncloudflare:\n  enabled: false\nddos_shield:\n  enabled: true\n  mode: proxy_first\n  conntrack_threshold: 12000\n  conntrack_hard_threshold: 12000",
			want: "conntrack_hard_threshold must be greater",
		},
		{
			name: "fw_drop_tables wrong token count",
			yaml: "cloudflare:\n  enabled: false\nddos_shield:\n  fw_drop_tables: [\"cf_edge_fw\"]",
			want: "<family> <table>",
		},
		{
			name: "fw_drop_tables invalid family",
			yaml: "cloudflare:\n  enabled: false\nddos_shield:\n  fw_drop_tables: [\"arp foo\"]",
			want: "inet, ip, or ip6",
		},
		{
			name: "fw_drop_tables invalid table chars",
			yaml: "cloudflare:\n  enabled: false\nddos_shield:\n  fw_drop_tables: [\"inet bad;table\"]",
			want: "invalid characters",
		},
		{
			name: "negative junk_pps_threshold",
			yaml: "cloudflare:\n  enabled: false\nddos_shield:\n  junk_pps_threshold: -5",
			want: "junk_pps_threshold must be non-negative",
		},
	} {
		t.Run(badV2.name, func(t *testing.T) {
			_, err := Parse([]byte(badV2.yaml))
			if err == nil || !strings.Contains(err.Error(), badV2.want) {
				t.Fatalf("Parse() err = %v, want substring %q", err, badV2.want)
			}
		})
	}
	if len(proxyFirstCfg.WAN.ExtraLANDevices) != 1 || proxyFirstCfg.WAN.ExtraLANDevices[0] != "eth1.30" {
		t.Fatalf("expected deduplicated extra_lan_devices=[eth1.30], got %v", proxyFirstCfg.WAN.ExtraLANDevices)
	}
	if _, err := Parse([]byte(`
wan:
  overlay_device: wt0
cloudflare:
  zone_id: z
  api_token: t
  records:
    - subdomain: edge.example.com
      ipv4: true
      proxied: true
      proxied_on_ip_change: true
`)); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected mutual exclusivity error for proxied + proxied_on_ip_change, got %v", err)
	}
	if _, err := Parse([]byte(`
wan:
  overlay_device: wt0
cloudflare:
  enabled: false
ddos_shield:
  enabled: true
  mode: "invalid_mode"
`)); err == nil || !strings.Contains(err.Error(), "ddos_shield.mode") {
		t.Fatalf("expected invalid ddos_shield.mode error, got %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseCrowdSecConfig(t *testing.T) {
	valid, err := Parse([]byte(`
wan:
  overlay_device: wt0
  lan_device: eth1.20
cloudflare:
  enabled: false
crowdsec:
  enabled: true
  mode: "range_only"
  api_url: "http://100.123.184.112:8082/"
  api_key: "cs-key-123"
  whitelist_cidrs: ["203.0.113.5"]
`))
	if err != nil {
		t.Fatalf("Parse valid crowdsec failed: %v", err)
	}
	if valid.CrowdSec.APIURL != "http://100.123.184.112:8082" {
		t.Fatalf("APIURL = %q, want trimmed slash", valid.CrowdSec.APIURL)
	}
	if valid.CrowdSec.PollInterval.Std() != 30*time.Second || valid.CrowdSec.Priority != 3 {
		t.Fatalf("unexpected range_only defaults: poll=%s prio=%d", valid.CrowdSec.PollInterval.Std(), valid.CrowdSec.Priority)
	}
	if valid.CrowdSec.WhitelistCIDRs[0] != "203.0.113.5/32" {
		t.Fatalf("normalized whitelist = %q, want 203.0.113.5/32", valid.CrowdSec.WhitelistCIDRs[0])
	}

	fullCfg, err := Parse([]byte(`
cloudflare:
  enabled: false
crowdsec:
  enabled: true
  mode: "full"
  api_url: "http://100.123.184.112:8082"
  api_key: "cs-key-123"
`))
	if err != nil {
		t.Fatalf("Parse full crowdsec failed: %v", err)
	}
	if fullCfg.CrowdSec.PollInterval.Std() != 10*time.Second || fullCfg.CrowdSec.Priority != 4 {
		t.Fatalf("unexpected full defaults: poll=%s prio=%d", fullCfg.CrowdSec.PollInterval.Std(), fullCfg.CrowdSec.Priority)
	}

	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{"invalid mode", "cloudflare:\n  enabled: false\ncrowdsec:\n  enabled: true\n  mode: bad\n  api_url: http://127.0.0.1:8082\n  api_key: k", "crowdsec.mode"},
		{"missing api_key", "cloudflare:\n  enabled: false\ncrowdsec:\n  enabled: true\n  api_url: http://127.0.0.1:8082", "crowdsec.api_key"},
		{"forbidden wan_dev", "wan:\n  overlay_device: wt0\ncloudflare:\n  enabled: false\ncrowdsec:\n  enabled: true\n  api_url: http://127.0.0.1:8082\n  api_key: k\n  wan_devices: [wt0]", "crowdsec.wan_devices"},
		{"broad min_prefix_v4", "cloudflare:\n  enabled: false\ncrowdsec:\n  enabled: true\n  api_url: http://127.0.0.1:8082\n  api_key: k\n  min_prefix_v4: 8", "min_prefix_v4"},
	}
	for _, bc := range badCases {
		t.Run(bc.name, func(t *testing.T) {
			if _, err := Parse([]byte(bc.yaml)); err == nil || !strings.Contains(err.Error(), bc.want) {
				t.Fatalf("Parse() err = %v, want substring %q", err, bc.want)
			}
		})
	}
}
