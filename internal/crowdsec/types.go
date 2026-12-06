package crowdsec

import "time"

// Decision represents a single CrowdSec LAPI remediation decision.
type Decision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
	Until    string `json:"until"`
}

// StreamResponse models the JSON payload returned by GET /v1/decisions/stream.
type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

// UsageMetricsPayload models POST /v1/usage-metrics for CrowdSec LAPI >= v1.6.
type UsageMetricsPayload struct {
	RemediationComponents []RemediationComponent `json:"remediation_components"`
}

// RemediationComponent describes one registered bouncer reporting usage metrics.
type RemediationComponent struct {
	Name                string          `json:"name"`
	Type                string          `json:"type"`
	Version             string          `json:"version"`
	OS                  OSInfo          `json:"os"`
	UTCStartupTimestamp int64           `json:"utc_startup_timestamp"`
	FeatureFlags        []string        `json:"feature_flags"`
	Metrics             []MetricsWindow `json:"metrics"`
}

// OSInfo reports platform metadata in usage-metrics.
type OSInfo struct {
	Name    string `json:"name"`
	Family  string `json:"family,omitempty"`
	Version string `json:"version,omitempty"`
}

// MetricsWindow groups metric items collected during a reporting interval.
type MetricsWindow struct {
	Meta  MetricsMeta  `json:"meta"`
	Items []MetricItem `json:"items"`
}

// MetricsMeta holds the UTC window bounds for a UsageMetrics report.
type MetricsMeta struct {
	WindowSizeSeconds int64 `json:"window_size_seconds"`
	UTCNowTimestamp   int64 `json:"utc_now_timestamp"`
}

// MetricItem reports a single named measurement to CrowdSec LAPI.
type MetricItem struct {
	Name   string            `json:"name"`
	Value  uint64            `json:"value"`
	Unit   string            `json:"unit"`
	Labels map[string]string `json:"labels,omitempty"`
}

// ScopeCounter records nftables packet and byte drop totals for one chain/scope/family tuple.
type ScopeCounter struct {
	Chain   string `json:"chain"`
	Scope   string `json:"scope"`
	Family  string `json:"family"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// RuntimeStatus summarizes current CrowdSec module state for `/metrics`, `cf-edge status`, and CLI output.
type RuntimeStatus struct {
	Enabled             bool           `json:"enabled"`
	Mode                string         `json:"mode,omitempty"`
	TableName           string         `json:"table_name,omitempty"`
	NftActive           bool           `json:"nft_active"`
	LAPIUp              bool           `json:"lapi_up"`
	WANDevices          []string       `json:"wan_devices,omitempty"`
	ActiveIPv4          int            `json:"active_ipv4"`
	ActiveIPv6          int            `json:"active_ipv6"`
	ActiveRangeV4       int            `json:"active_range_v4"`
	ActiveRangeV6       int            `json:"active_range_v6"`
	DroppedPackets      uint64         `json:"dropped_packets"`
	DroppedBytes        uint64         `json:"dropped_bytes"`
	ScopeCounters       []ScopeCounter `json:"scope_counters,omitempty"`
	SyncOKTotal         uint64         `json:"sync_ok_total"`
	SyncErrTotal        uint64         `json:"sync_err_total"`
	ConntrackCutsOK     uint64         `json:"conntrack_cuts_ok"`
	ConntrackCutsErr    uint64         `json:"conntrack_cuts_err"`
	UsageMetricsOK      uint64         `json:"usage_metrics_ok"`
	UsageMetricsErr     uint64         `json:"usage_metrics_err"`
	LastSyncAt          time.Time      `json:"last_sync_at,omitempty"`
	LastSyncDurationSec float64        `json:"last_sync_duration_sec,omitempty"`
	LastError           string         `json:"last_error,omitempty"`
}
