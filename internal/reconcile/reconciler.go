package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/cloudflare"
	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ipwatch"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

const defaultStartupDelay = 15 * time.Second

// DiscoverFunc resolves the router's current public WAN IPv4/IPv6 snapshot.
type DiscoverFunc func(ctx context.Context) (ipwatch.Snapshot, error)

// SyncFunc forces a Cloudflare DDNS synchronization with specific options.
type SyncFunc func(ctx context.Context, snap ipwatch.Snapshot, opts cloudflare.SyncOptions) error

type reconcileTarget struct {
	Subdomain  string
	RecordType string
}

// Reconciler periodically verifies non-proxied DNS records against external resolvers.
type Reconciler struct {
	cfg            *config.Config
	store          *state.Store
	resolver       Resolver
	cfIPs          *CFProxyCatalog
	cfAPI          cloudflare.API
	discoverFn     DiscoverFunc
	syncFn         SyncFunc
	shieldLockPath string
	startupDelay   time.Duration
	logger         *slog.Logger
}

// Option customizes a Reconciler instance.
type Option func(*Reconciler)

// WithStartupDelay overrides the 15s initial delay (used in unit tests).
func WithStartupDelay(d time.Duration) Option {
	return func(r *Reconciler) {
		r.startupDelay = d
	}
}

// WithCloudflareAPI enables origin-IP inspection via Cloudflare REST API when DNS resolves to a Cloudflare Proxy IP.
func WithCloudflareAPI(api cloudflare.API) Option {
	return func(r *Reconciler) {
		r.cfAPI = api
	}
}

// NewReconciler constructs a periodic DNS Reconciler.
func NewReconciler(
	cfg *config.Config,
	store *state.Store,
	resolver Resolver,
	cfIPs *CFProxyCatalog,
	discoverFn DiscoverFunc,
	syncFn SyncFunc,
	shieldLockPath string,
	logger *slog.Logger,
	opts ...Option,
) *Reconciler {
	if logger == nil {
		logger = slog.Default()
	}
	if shieldLockPath == "" {
		shieldLockPath = state.DefaultShieldLockPath
	}
	r := &Reconciler{
		cfg:            cfg,
		store:          store,
		resolver:       resolver,
		cfIPs:          cfIPs,
		discoverFn:     discoverFn,
		syncFn:         syncFn,
		shieldLockPath: shieldLockPath,
		startupDelay:   defaultStartupDelay,
		logger:         logger,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Run waits for the initial startup delay, then reconciles DNS every reconcile.interval.
func (r *Reconciler) Run(ctx context.Context) {
	if !r.cfg.Cloudflare.Enabled || !r.cfg.Reconcile.Enabled {
		return
	}

	if r.startupDelay > 0 {
		timer := time.NewTimer(r.startupDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	r.runTick(ctx)

	ticker := time.NewTicker(r.cfg.Reconcile.Interval.Std())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runTick(ctx)
		}
	}
}

func (r *Reconciler) runTick(ctx context.Context) {
	if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
		r.logger.Warn("DNS reconcile tick encountered errors", "err", err)
	}
}

// ReconcileOnce inspects each configured non-static-proxied record (A and AAAA independently)
// and forces an IP-only sync (preserving Cloudflare's proxied flag) for missing or drifted records.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	if state.IsShielded(r.shieldLockPath) {
		r.logger.Debug("shield lock active, skipping DNS reconcile")
		return nil
	}

	st := r.store.Get()
	cacheUpdates := make(map[string]state.RecordState)
	var dirtyTargets []reconcileTarget
	hadNetErr := false

	for _, rec := range r.cfg.Cloudflare.Records {
		if rec.Proxied {
			continue
		}
		checks := []struct {
			enabled  bool
			recType  string
			fallback string
		}{
			{enabled: rec.IPv4, recType: "A", fallback: st.LastIPv4},
			{enabled: rec.IPv6, recType: "AAAA", fallback: st.LastIPv6},
		}
		for _, chk := range checks {
			if !chk.enabled {
				continue
			}
			expected := expectedRecordIP(st, rec.Subdomain, chk.recType, chk.fallback)
			dirty, netErr := r.checkRecordMismatch(ctx, st, rec.Subdomain, chk.recType, expected, cacheUpdates)
			if netErr {
				hadNetErr = true
			}
			if dirty {
				dirtyTargets = append(dirtyTargets, reconcileTarget{
					Subdomain:  rec.Subdomain,
					RecordType: chk.recType,
				})
			}
		}
	}

	r.applyPassiveCacheUpdates(cacheUpdates)

	if len(dirtyTargets) == 0 {
		result := "ok"
		if hadNetErr {
			result = "net_error"
		}
		r.persistReconcileStatus(result, 0)
		return nil
	}

	snap, err := r.discoverFn(ctx)
	if err != nil {
		r.persistReconcileStatus("error: "+err.Error(), 0)
		return err
	}
	if state.IsShielded(r.shieldLockPath) {
		return nil
	}

	var fixedLabels []string
	var lastErr error
	for _, target := range dirtyTargets {
		r.logger.Info("reconcile triggering IP-only force update", "subdomain", target.Subdomain, "type", target.RecordType)
		if syncErr := r.syncFn(ctx, snap, cloudflare.SyncOptions{
			Force:         true,
			PreserveProxy: true,
			Subdomains:    []string{target.Subdomain},
			RecordTypes:   []string{target.RecordType},
		}); syncErr != nil {
			lastErr = syncErr
		} else {
			fixedLabels = append(fixedLabels, fmt.Sprintf("%s (%s)", target.Subdomain, target.RecordType))
		}
	}

	result := "ok"
	if lastErr != nil {
		result = "error: " + lastErr.Error()
	} else if len(fixedLabels) > 0 {
		result = "fixed: " + strings.Join(fixedLabels, ", ")
	}
	r.persistReconcileStatus(result, len(fixedLabels))
	return lastErr
}

func expectedRecordIP(st state.RuntimeState, subdomain, recordType, fallback string) string {
	if entry, ok := st.Records[state.RecordKey(subdomain, recordType)]; ok && entry.IP != "" {
		return entry.IP
	}
	return fallback
}

func (r *Reconciler) applyPassiveCacheUpdates(updates map[string]state.RecordState) {
	if len(updates) == 0 || r.store == nil {
		return
	}
	if err := r.store.Update(func(cur *state.RuntimeState) error {
		if cur.Records == nil {
			cur.Records = make(map[string]state.RecordState)
		}
		for k, v := range updates {
			cur.Records[k] = v
		}
		return nil
	}); err != nil {
		r.logger.Warn("failed to persist passive reconcile cache updates", "err", err)
	}
}

func (r *Reconciler) persistReconcileStatus(result string, fixedNow int) {
	if r.store == nil {
		return
	}
	now := time.Now().UTC()
	if err := r.store.Update(func(cur *state.RuntimeState) error {
		prevCount := 0
		if cur.ReconcileStatus != nil {
			prevCount = cur.ReconcileStatus.FixedCount
		}
		cur.ReconcileStatus = &state.ReconcileRuntimeInfo{
			LastCheck:  now,
			LastResult: result,
			FixedCount: prevCount + fixedNow,
		}
		return nil
	}); err != nil {
		r.logger.Warn("failed to persist reconcile status", "err", err)
	}
}
