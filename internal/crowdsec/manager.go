package crowdsec

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/edgefw"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ubus"
)

type trackedDecision struct {
	Origin string
	IsV6   bool
	Expiry time.Time
}

// Manager coordinates CrowdSec LAPI polling/streaming, nftables enforcement,
// optional conntrack cutting, and LAPI usage-metrics reporting.
type Manager struct {
	cfg        *config.Config
	version    string
	client     Client
	ubusClient ubus.Client
	listener   *ubus.Listener
	nft        edgefw.NftRunner
	cutter     *DebouncedCutter
	filter     *DecisionFilter
	logger     *slog.Logger
	nowFn      func() time.Time
	startedAt  time.Time

	mu                sync.Mutex
	needStartupStream bool
	appliedWANDevs    []string
	lastRangeSig      string
	activeIPs         map[netip.Addr]trackedDecision
	activeRanges      map[netip.Prefix]trackedDecision
	mergedRangeV4     []string
	mergedRangeV6     []string

	status              RuntimeStatus
	lastMetricsPush     time.Time
	lastReportedPackets map[string]uint64 // key: scope|family
	lastReportedBytes   map[string]uint64 // key: scope|family
	countersRefreshedAt time.Time
	cachedScopeCounters []ScopeCounter
	cachedTableActive   bool
}

// NewManager constructs a CrowdSec Manager.
func NewManager(
	cfg *config.Config,
	version string,
	client Client,
	ubusClient ubus.Client,
	listener *ubus.Listener,
	nft edgefw.NftRunner,
	connCutter ConnCutter,
	logger *slog.Logger,
) *Manager {
	cs := cfg.CrowdSec
	if client == nil && cs.APIURL != "" {
		client = NewHTTPClient(cs.APIURL, cs.APIKey, version)
	}
	if nft == nil {
		nft = edgefw.ExecNftRunner{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	filter := NewDecisionFilter(cs.IncludeIPv6, cs.MinPrefixV4, cs.MinPrefixV6, cs.ExcludeCloudflare, cs.WhitelistCIDRs)
	now := time.Now().UTC()

	return &Manager{
		cfg:                 cfg,
		version:             version,
		client:              client,
		ubusClient:          ubusClient,
		listener:            listener,
		nft:                 nft,
		cutter:              NewDebouncedCutter(connCutter),
		filter:              filter,
		logger:              logger,
		nowFn:               func() time.Time { return time.Now().UTC() },
		startedAt:           now,
		needStartupStream:   true,
		activeIPs:           make(map[netip.Addr]trackedDecision),
		activeRanges:        make(map[netip.Prefix]trackedDecision),
		lastReportedPackets: make(map[string]uint64),
		lastReportedBytes:   make(map[string]uint64),
		status: RuntimeStatus{
			Enabled:   cs.Enabled,
			Mode:      cs.Mode,
			TableName: cs.TableName,
		},
	}
}

// SetListener attaches a ubus.Listener before launching Run in daemon mode.
func (m *Manager) SetListener(l *ubus.Listener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listener = l
}

// Run maintains `table inet <table_name>` across boot, WAN interface updates, LAPI syncs, and usage-metrics pushes.
func (m *Manager) Run(ctx context.Context) {
	if !m.cfg.CrowdSec.Enabled {
		return
	}

	m.mu.Lock()
	l := m.listener
	m.mu.Unlock()

	var events <-chan ubus.Event
	var unsub func()
	if l != nil {
		events, unsub = l.Subscribe(16)
		defer unsub()
	}

	m.initialSyncWithRetry(ctx)

	pollInterval := m.cfg.CrowdSec.PollInterval.Std()
	if pollInterval < 5*time.Second {
		pollInterval = 30 * time.Second
	}
	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()

	var metricsCh <-chan time.Time
	if m.cfg.CrowdSec.UsageMetrics {
		mInterval := m.cfg.CrowdSec.MetricsInterval.Std()
		if mInterval < time.Minute {
			mInterval = 15 * time.Minute
		}
		mTicker := time.NewTicker(mInterval)
		defer mTicker.Stop()
		metricsCh = mTicker.C
		m.mu.Lock()
		m.lastMetricsPush = m.nowFn()
		m.mu.Unlock()
	}

	for {
		select {
		case <-ctx.Done():
			// Preserve kernel nftables rules across graceful restarts / self-updates.
			return
		case ev := <-events:
			if (ev.Action == "ifup" || ev.Action == "ifupdate") &&
				(ev.Interface == m.cfg.WAN.IfaceV4 || (m.cfg.WAN.IfaceV6 != "" && ev.Interface == m.cfg.WAN.IfaceV6)) {
				m.logger.Info("refreshing crowdsec nft table on WAN event", "iface", ev.Interface, "action", ev.Action)
				syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				if err := m.ForceResync(syncCtx); err != nil {
					m.logger.Warn("crowdsec WAN event sync failed", "iface", ev.Interface, "err", err)
				}
				cancel()
			}
		case <-pollTicker.C:
			syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			if err := m.SyncOnce(syncCtx); err != nil {
				m.logger.Warn("crowdsec LAPI sync failed; keeping existing nftables state", "err", err)
			}
			cancel()
		case <-metricsCh:
			pushCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := m.PushUsageMetricsOnce(pushCtx); err != nil {
				m.logger.Warn("crowdsec usage-metrics push failed", "err", err)
			}
			cancel()
		}
	}
}

func (m *Manager) initialSyncWithRetry(ctx context.Context) {
	backoffs := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := m.SyncOnce(syncCtx)
		cancel()
		if err == nil {
			return
		}
		m.logger.Warn("initial crowdsec LAPI sync deferred", "attempt", attempt+1, "err", err)
		if attempt == len(backoffs) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoffs[attempt]):
		}
	}
}

// ForceResync marks state for a fresh startup pull and runs SyncOnce.
func (m *Manager) ForceResync(ctx context.Context) error {
	m.mu.Lock()
	m.needStartupStream = true
	m.lastRangeSig = ""
	m.appliedWANDevs = nil
	m.mu.Unlock()
	return m.SyncOnce(ctx)
}

// SyncOnce executes a single LAPI sync and atomic nftables update.
func (m *Manager) SyncOnce(ctx context.Context) error {
	start := m.nowFn()
	if m.client == nil {
		err := fmt.Errorf("crowdsec client is not configured")
		m.recordSyncFailure(start, err)
		return err
	}

	wanDevs, err := edgefw.ResolveWANDevices(ctx, m.cfg, m.ubusClient, m.cfg.CrowdSec.WANDevices)
	if err != nil {
		m.recordSyncFailure(start, err)
		return err
	}

	tableRebuilt, err := m.ensureTableReady(ctx, wanDevs)
	if err != nil {
		m.recordSyncFailure(start, err)
		return err
	}

	if m.cfg.CrowdSec.Mode == "full" {
		err = m.syncFull(ctx, start, wanDevs, tableRebuilt)
	} else {
		err = m.syncRangeOnly(ctx, start, wanDevs)
	}
	if err != nil {
		m.recordSyncFailure(start, err)
		return err
	}
	return nil
}

func (m *Manager) ensureTableReady(ctx context.Context, wanDevs []string) (bool, error) {
	tableName := m.cfg.CrowdSec.TableName
	m.mu.Lock()
	prevDevs := m.appliedWANDevs
	m.mu.Unlock()

	exists := TableExists(ctx, m.nft, tableName)
	devsChanged := !slices.Equal(prevDevs, wanDevs)
	if exists && !devsChanged {
		return false, nil
	}

	script, err := BuildTableScript(m.cfg.CrowdSec, wanDevs)
	if err != nil {
		return false, err
	}
	if _, err := m.nft.Run(ctx, script, "-f", "-"); err != nil {
		return false, fmt.Errorf("create table inet %s: %w", tableName, err)
	}

	m.mu.Lock()
	m.appliedWANDevs = append([]string(nil), wanDevs...)
	m.lastRangeSig = ""
	m.needStartupStream = true
	m.countersRefreshedAt = time.Time{}
	m.mu.Unlock()
	return true, nil
}

func (m *Manager) syncRangeOnly(ctx context.Context, started time.Time, wanDevs []string) error {
	decisions, err := m.client.FetchDecisions(ctx, "Range")
	if err != nil {
		return err
	}

	now := m.nowFn()
	nextRanges := make(map[netip.Prefix]trackedDecision, len(decisions))
	rawCIDRs := make([]string, 0, len(decisions))

	for _, d := range decisions {
		parsed, ok := m.filter.ParseDecision(d, false)
		if !ok || !parsed.IsRange {
			continue
		}
		rawCIDRs = append(rawCIDRs, parsed.Prefix.String())
		prev, exists := nextRanges[parsed.Prefix]
		exp := now.Add(parsed.TTL)
		if !exists || exp.After(prev.Expiry) {
			nextRanges[parsed.Prefix] = trackedDecision{
				Origin: parsed.Origin,
				IsV6:   parsed.IsV6,
				Expiry: exp,
			}
		}
	}

	v4CIDRs, v6CIDRs, _ := edgefw.SplitAndMergeCIDRs(rawCIDRs)
	if !m.cfg.CrowdSec.IncludeIPv6 {
		v6CIDRs = nil
	}

	if err := m.applyMergedRangesIfChanged(ctx, v4CIDRs, v6CIDRs); err != nil {
		return err
	}

	m.mu.Lock()
	m.activeIPs = make(map[netip.Addr]trackedDecision)
	m.activeRanges = nextRanges
	m.mergedRangeV4 = v4CIDRs
	m.mergedRangeV6 = v6CIDRs
	m.recordSyncSuccessLocked(started, wanDevs)
	m.mu.Unlock()
	return nil
}

func (m *Manager) syncFull(ctx context.Context, started time.Time, wanDevs []string, tableRebuilt bool) error {
	m.mu.Lock()
	startup := m.needStartupStream || tableRebuilt
	m.mu.Unlock()

	resp, err := m.client.FetchStream(ctx, startup, "")
	if err != nil {
		return err
	}

	now := m.nowFn()
	m.mu.Lock()
	if startup {
		m.activeIPs = make(map[netip.Addr]trackedDecision)
		m.activeRanges = make(map[netip.Prefix]trackedDecision)
	}
	nextIPs := make(map[netip.Addr]trackedDecision, len(m.activeIPs))
	for k, v := range m.activeIPs {
		if v.Expiry.After(now) {
			nextIPs[k] = v
		}
	}
	nextRanges := make(map[netip.Prefix]trackedDecision, len(m.activeRanges))
	for k, v := range m.activeRanges {
		if v.Expiry.After(now) {
			nextRanges[k] = v
		}
	}
	m.mu.Unlock()

	var delV4, delV6 []string
	delSetV4 := make(map[netip.Addr]struct{})
	delSetV6 := make(map[netip.Addr]struct{})
	rangesDirty := startup

	for _, d := range resp.Deleted {
		parsed, ok := m.filter.ParseDecision(d, true)
		if !ok {
			continue
		}
		if parsed.IsRange {
			if _, exists := nextRanges[parsed.Prefix]; exists {
				delete(nextRanges, parsed.Prefix)
				rangesDirty = true
			}
			continue
		}
		delete(nextIPs, parsed.Addr)
		if parsed.IsV6 {
			if _, dup := delSetV6[parsed.Addr]; !dup {
				delSetV6[parsed.Addr] = struct{}{}
				delV6 = append(delV6, parsed.Addr.String())
			}
		} else {
			if _, dup := delSetV4[parsed.Addr]; !dup {
				delSetV4[parsed.Addr] = struct{}{}
				delV4 = append(delV4, parsed.Addr.String())
			}
		}
	}

	var addV4, addV6 []TimedIP
	var newlyAddedLocal []ParsedDecision
	for _, d := range resp.New {
		parsed, ok := m.filter.ParseDecision(d, false)
		if !ok {
			continue
		}
		exp := now.Add(parsed.TTL)
		if parsed.IsRange {
			prev, exists := nextRanges[parsed.Prefix]
			if !exists || exp.After(prev.Expiry) {
				nextRanges[parsed.Prefix] = trackedDecision{Origin: parsed.Origin, IsV6: parsed.IsV6, Expiry: exp}
			}
			rangesDirty = true
			continue
		}
		if !startup && m.cfg.CrowdSec.CutConnections {
			if _, alreadyTracked := nextIPs[parsed.Addr]; !alreadyTracked {
				newlyAddedLocal = append(newlyAddedLocal, parsed)
			}
		}
		nextIPs[parsed.Addr] = trackedDecision{Origin: parsed.Origin, IsV6: parsed.IsV6, Expiry: exp}
		// Ensure deleted slice doesn't delete an IP that is re-added in the same stream window.
		if parsed.IsV6 {
			delete(delSetV6, parsed.Addr)
			addV6 = append(addV6, TimedIP{Value: parsed.Addr.String(), Timeout: FormatNftTimeout(parsed.TTL)})
		} else {
			delete(delSetV4, parsed.Addr)
			addV4 = append(addV4, TimedIP{Value: parsed.Addr.String(), Timeout: FormatNftTimeout(parsed.TTL)})
		}
	}

	delV4 = filterMapKeys(delV4, delSetV4)
	delV6 = filterMapKeys(delV6, delSetV6)

	if err := ApplyIPDelta(ctx, m.nft, m.cfg.CrowdSec.TableName, addV4, addV6, delV4, delV6); err != nil {
		return err
	}

	// Recompute merged ranges if any range added/deleted/expired.
	rawCIDRs := make([]string, 0, len(nextRanges))
	for p := range nextRanges {
		rawCIDRs = append(rawCIDRs, p.String())
	}
	var v4CIDRs, v6CIDRs []string
	if rangesDirty || len(nextRanges) != len(m.activeRanges) {
		v4CIDRs, v6CIDRs, _ = edgefw.SplitAndMergeCIDRs(rawCIDRs)
		if !m.cfg.CrowdSec.IncludeIPv6 {
			v6CIDRs = nil
		}
		if err := m.applyMergedRangesIfChanged(ctx, v4CIDRs, v6CIDRs); err != nil {
			return err
		}
	} else {
		m.mu.Lock()
		v4CIDRs = append([]string(nil), m.mergedRangeV4...)
		v6CIDRs = append([]string(nil), m.mergedRangeV6...)
		m.mu.Unlock()
	}

	var cutsOK, cutsErr uint64
	if m.cfg.CrowdSec.CutConnections && len(newlyAddedLocal) > 0 {
		cutsOK, cutsErr = m.cutter.CutLocalBans(ctx, newlyAddedLocal)
	}

	m.mu.Lock()
	m.needStartupStream = false
	m.activeIPs = nextIPs
	m.activeRanges = nextRanges
	m.mergedRangeV4 = v4CIDRs
	m.mergedRangeV6 = v6CIDRs
	m.status.ConntrackCutsOK += cutsOK
	m.status.ConntrackCutsErr += cutsErr
	m.recordSyncSuccessLocked(started, wanDevs)
	m.mu.Unlock()
	return nil
}

func filterMapKeys(ordered []string, keep map[netip.Addr]struct{}) []string {
	if len(ordered) == 0 || len(keep) == 0 {
		return nil
	}
	out := make([]string, 0, len(keep))
	for _, raw := range ordered {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if _, ok := keep[ip]; ok {
			out = append(out, raw)
		}
	}
	return out
}

func (m *Manager) applyMergedRangesIfChanged(ctx context.Context, v4CIDRs, v6CIDRs []string) error {
	sig := "v4=" + strings.Join(v4CIDRs, ",") + ";v6=" + strings.Join(v6CIDRs, ",")
	m.mu.Lock()
	prevSig := m.lastRangeSig
	m.mu.Unlock()
	if sig == prevSig {
		return nil
	}

	script := ApplyRangesScript(m.cfg.CrowdSec.TableName, v4CIDRs, v6CIDRs, m.cfg.CrowdSec.IncludeIPv6)
	if _, err := m.nft.Run(ctx, script, "-f", "-"); err != nil {
		return fmt.Errorf("apply crowdsec ranges: %w", err)
	}

	m.mu.Lock()
	m.lastRangeSig = sig
	m.countersRefreshedAt = time.Time{}
	m.mu.Unlock()
	return nil
}

func (m *Manager) recordSyncSuccessLocked(started time.Time, wanDevs []string) {
	now := m.nowFn()
	var v4IP, v6IP int
	for _, td := range m.activeIPs {
		if td.IsV6 {
			v6IP++
		} else {
			v4IP++
		}
	}
	m.status.LAPIUp = true
	m.status.NftActive = true
	m.status.WANDevices = append([]string(nil), wanDevs...)
	m.status.ActiveIPv4 = v4IP
	m.status.ActiveIPv6 = v6IP
	m.status.ActiveRangeV4 = len(m.mergedRangeV4)
	m.status.ActiveRangeV6 = len(m.mergedRangeV6)
	m.status.SyncOKTotal++
	m.status.LastSyncAt = now
	m.status.LastSyncDurationSec = now.Sub(started).Seconds()
	m.status.LastError = ""
}

func (m *Manager) recordSyncFailure(started time.Time, err error) {
	now := m.nowFn()
	m.mu.Lock()
	m.status.LAPIUp = false
	m.status.SyncErrTotal++
	m.status.LastSyncDurationSec = now.Sub(started).Seconds()
	m.status.LastError = err.Error()
	m.mu.Unlock()
}

// PushUsageMetricsOnce computes drop counter deltas and posts usage-metrics to CrowdSec LAPI.
func (m *Manager) PushUsageMetricsOnce(ctx context.Context) error {
	if !m.cfg.CrowdSec.Enabled || !m.cfg.CrowdSec.UsageMetrics || m.client == nil {
		return nil
	}
	snap := m.Snapshot(ctx)
	now := m.nowFn()

	m.mu.Lock()
	prevPush := m.lastMetricsPush
	if prevPush.IsZero() {
		prevPush = m.startedAt
	}
	winSec := int64(now.Sub(prevPush).Seconds())
	if winSec < 1 {
		winSec = 1
	}

	// Sum input + forward counters per scope|family.
	curPackets := make(map[string]uint64)
	curBytes := make(map[string]uint64)
	for _, sc := range snap.ScopeCounters {
		key := sc.Scope + "|" + sc.Family
		curPackets[key] += sc.Packets
		curBytes[key] += sc.Bytes
	}

	var items []MetricItem
	// Add active_decisions by origin|family so `cscli metrics show bouncers` shows live enforcement counts.
	originCounts := m.countActiveByOriginFamilyLocked()
	keys := make([]string, 0, len(originCounts))
	for k := range originCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 2)
		origin, family := parts[0], parts[1]
		items = append(items, MetricItem{
			Name:  "active_decisions",
			Value: uint64(originCounts[k]),
			Unit:  "ip",
			Labels: map[string]string{
				"origin":  origin,
				"ip_type": family,
			},
		})
	}

	// Add delta dropped packets & bytes since last push.
	dropKeys := make([]string, 0, len(curPackets))
	for k := range curPackets {
		dropKeys = append(dropKeys, k)
	}
	sort.Strings(dropKeys)
	for _, k := range dropKeys {
		parts := strings.SplitN(k, "|", 2)
		scope, family := parts[0], parts[1]

		dp := deltaCounter(curPackets[k], m.lastReportedPackets[k])
		db := deltaCounter(curBytes[k], m.lastReportedBytes[k])
		m.lastReportedPackets[k] = curPackets[k]
		m.lastReportedBytes[k] = curBytes[k]

		originLabel := "crowdsec"
		if scope == "ip" && m.cfg.CrowdSec.Mode == "full" {
			originLabel = "crowdsec"
		}
		items = append(items,
			MetricItem{
				Name:   "dropped",
				Value:  dp,
				Unit:   "packet",
				Labels: map[string]string{"origin": originLabel, "ip_type": family},
			},
			MetricItem{
				Name:   "dropped",
				Value:  db,
				Unit:   "byte",
				Labels: map[string]string{"origin": originLabel, "ip_type": family},
			},
		)
	}
	m.mu.Unlock()

	bouncerName := m.cfg.NodeName + "-cf-edge"
	if m.cfg.CrowdSec.Mode == "range_only" {
		bouncerName += "-range"
	}
	payload := UsageMetricsPayload{
		RemediationComponents: []RemediationComponent{
			{
				Name:                bouncerName,
				Type:                "cf-edge-nftables-bouncer",
				Version:             m.version,
				OS:                  detectOSInfo(),
				UTCStartupTimestamp: m.startedAt.Unix(),
				FeatureFlags:        m.featureFlags(),
				Metrics: []MetricsWindow{
					{
						Meta: MetricsMeta{
							WindowSizeSeconds: winSec,
							UTCNowTimestamp:   now.Unix(),
						},
						Items: items,
					},
				},
			},
		},
	}

	if err := m.client.PushUsageMetrics(ctx, payload); err != nil {
		m.mu.Lock()
		m.status.UsageMetricsErr++
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	m.lastMetricsPush = now
	m.status.UsageMetricsOK++
	m.mu.Unlock()
	return nil
}

func (m *Manager) countActiveByOriginFamilyLocked() map[string]int {
	out := make(map[string]int)
	for _, td := range m.activeIPs {
		fam := "ipv4"
		if td.IsV6 {
			fam = "ipv6"
		}
		out[td.Origin+"|"+fam]++
	}
	for _, td := range m.activeRanges {
		fam := "ipv4"
		if td.IsV6 {
			fam = "ipv6"
		}
		out[td.Origin+"|"+fam]++
	}
	return out
}

func (m *Manager) featureFlags() []string {
	flags := []string{"mode:" + m.cfg.CrowdSec.Mode}
	if m.cfg.CrowdSec.IncludeIPv6 {
		flags = append(flags, "ipv6")
	}
	if m.cfg.CrowdSec.CutConnections {
		flags = append(flags, "cut_connections")
	}
	return flags
}

func deltaCounter(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur // counter reset (table recreated)
}

func detectOSInfo() OSInfo {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		if info := parseOSRelease(string(data)); info.Name != "" && info.Version != "" {
			return info
		}
	}
	info := OSInfo{Name: runtime.GOOS, Family: runtime.GOARCH}
	if rel, rerr := os.ReadFile("/proc/sys/kernel/osrelease"); rerr == nil {
		info.Version = strings.TrimSpace(string(rel))
	}
	if info.Version == "" {
		info.Version = "unknown"
	}
	return info
}

func parseOSRelease(content string) OSInfo {
	kv := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	name := kv["NAME"]
	if name == "" {
		name = kv["ID"]
	}
	if name == "" {
		name = runtime.GOOS
	}
	ver := kv["VERSION_ID"]
	if ver == "" {
		ver = kv["VERSION"]
	}
	if ver == "" {
		ver = "unknown"
	}
	return OSInfo{
		Name:    name,
		Family:  runtime.GOOS,
		Version: ver,
	}
}

// Remove deletes `table inet <table_name>` from nftables cleanly.
func (m *Manager) Remove(ctx context.Context) error {
	tableName := m.cfg.CrowdSec.TableName
	if tableName == "" {
		tableName = "cf_edge_crowdsec"
	}
	if !TableExists(ctx, m.nft, tableName) {
		m.mu.Lock()
		m.status.NftActive = false
		m.mu.Unlock()
		return nil
	}
	if _, err := m.nft.Run(ctx, "", "delete", "table", "inet", tableName); err != nil {
		return err
	}
	m.mu.Lock()
	m.status.NftActive = false
	m.lastRangeSig = ""
	m.appliedWANDevs = nil
	m.countersRefreshedAt = time.Time{}
	m.mu.Unlock()
	return nil
}

// Snapshot returns a thread-safe view of CrowdSec enforcement status and drop counters (cached up to 5s).
func (m *Manager) Snapshot(ctx context.Context) RuntimeStatus {
	m.mu.Lock()
	st := m.status
	cacheFresh := !m.countersRefreshedAt.IsZero() && time.Since(m.countersRefreshedAt) < 5*time.Second
	cachedActive := m.cachedTableActive
	cachedCounters := slices.Clone(m.cachedScopeCounters)
	tableName := m.cfg.CrowdSec.TableName
	m.mu.Unlock()

	if !cacheFresh && ctx != nil {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		active, parsed, err := ReadTableCounters(callCtx, m.nft, tableName)
		cancel()

		cachedActive = active
		if err == nil {
			cachedCounters = parsed
		} else if !active {
			cachedCounters = nil
		}

		m.mu.Lock()
		m.countersRefreshedAt = time.Now()
		m.cachedTableActive = cachedActive
		m.cachedScopeCounters = slices.Clone(cachedCounters)
		m.status.NftActive = cachedActive
		m.mu.Unlock()
	}

	st.NftActive = cachedActive
	st.ScopeCounters = cachedCounters
	var totalPkts, totalBytes uint64
	for _, sc := range cachedCounters {
		totalPkts += sc.Packets
		totalBytes += sc.Bytes
	}
	st.DroppedPackets = totalPkts
	st.DroppedBytes = totalBytes
	return st
}

// InspectStatus reads live kernel nftables set counts and rule counters directly.
// Intended for short-lived CLI commands (`cf-edge status`, `cf-edge crowdsec status`).
func (m *Manager) InspectStatus(ctx context.Context) RuntimeStatus {
	st := RuntimeStatus{
		Enabled:   m.cfg.CrowdSec.Enabled,
		Mode:      m.cfg.CrowdSec.Mode,
		TableName: m.cfg.CrowdSec.TableName,
	}
	callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	active, ip4, ip6, r4, r6, counters, err := InspectLiveTable(callCtx, m.nft, st.TableName)
	st.NftActive = active
	st.ActiveIPv4 = ip4
	st.ActiveIPv6 = ip6
	st.ActiveRangeV4 = r4
	st.ActiveRangeV6 = r6
	st.ScopeCounters = counters
	if err != nil && active {
		st.LastError = err.Error()
	}
	for _, sc := range counters {
		st.DroppedPackets += sc.Packets
		st.DroppedBytes += sc.Bytes
	}
	return st
}
