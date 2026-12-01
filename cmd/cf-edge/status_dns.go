package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/cloudflare"
	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

const liveDNSProbeTimeout = 4 * time.Second

type liveRecordView struct {
	Subdomain           string    `json:"subdomain"`
	Type                string    `json:"type"`
	Status              string    `json:"status"` // "ok", "drifted", "missing", "cached"
	RecordID            string    `json:"record_id,omitempty"`
	IP                  string    `json:"ip,omitempty"`
	ExpectedIP          string    `json:"expected_ip,omitempty"`
	Proxied             bool      `json:"proxied"`
	AutoProxyOnIPChange bool      `json:"auto_proxy_on_ip_change,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
	DuplicateCount      int       `json:"duplicate_count,omitempty"`
}

type liveDNSReport struct {
	Source  string           `json:"source"` // "live" or "cache"
	Error   string           `json:"error,omitempty"`
	Records []liveRecordView `json:"records,omitempty"`
}

func fetchLiveDNSReport(
	ctx context.Context,
	cfg *config.Config,
	api cloudflare.API,
	st state.RuntimeState,
	liveIPv4, liveIPv6 string,
) *liveDNSReport {
	if cfg == nil || !cfg.Cloudflare.Enabled {
		return nil
	}
	if api == nil {
		return buildCachedDNSReport(cfg, st, "")
	}

	probeCtx, cancel := context.WithTimeout(ctx, liveDNSProbeTimeout)
	defer cancel()

	var views []liveRecordView
	for _, rec := range cfg.Cloudflare.Records {
		families := []struct {
			enabled bool
			recType string
			liveIP  string
			cached  string
		}{
			{enabled: rec.IPv4, recType: "A", liveIP: liveIPv4, cached: st.LastIPv4},
			{enabled: rec.IPv6, recType: "AAAA", liveIP: liveIPv6, cached: st.LastIPv6},
		}
		for _, fam := range families {
			if !fam.enabled {
				continue
			}
			listed, err := api.ListRecords(probeCtx, cfg.Cloudflare.ZoneID, fam.recType, rec.Subdomain)
			if err != nil {
				return buildCachedDNSReport(cfg, st, err.Error())
			}

			key := state.RecordKey(rec.Subdomain, fam.recType)
			cachedRec := st.Records[key]
			expectedIP := strings.TrimSpace(fam.liveIP)
			if expectedIP == "" {
				expectedIP = cachedRec.IP
			}
			if expectedIP == "" {
				expectedIP = fam.cached
			}

			if len(listed) == 0 {
				views = append(views, liveRecordView{
					Subdomain:           rec.Subdomain,
					Type:                fam.recType,
					Status:              "missing",
					ExpectedIP:          expectedIP,
					AutoProxyOnIPChange: rec.ProxiedOnIPChange,
				})
				continue
			}

			first := listed[0]
			updatedAt := cachedRec.UpdatedAt
			if !first.ModifiedOn.IsZero() {
				updatedAt = first.ModifiedOn
			}
			status := "ok"
			if len(listed) > 1 || (expectedIP != "" && !equalIPString(first.Content, expectedIP)) {
				status = "drifted"
			}
			dupCount := 0
			if len(listed) > 1 {
				dupCount = len(listed)
			}
			views = append(views, liveRecordView{
				Subdomain:           rec.Subdomain,
				Type:                fam.recType,
				Status:              status,
				RecordID:            first.ID,
				IP:                  first.Content,
				ExpectedIP:          expectedIP,
				Proxied:             first.Proxied,
				AutoProxyOnIPChange: rec.ProxiedOnIPChange,
				UpdatedAt:           updatedAt,
				DuplicateCount:      dupCount,
			})
		}
	}

	return &liveDNSReport{
		Source:  "live",
		Records: views,
	}
}

func buildCachedDNSReport(cfg *config.Config, st state.RuntimeState, errMsg string) *liveDNSReport {
	keys := make([]string, 0, len(st.Records))
	for k := range st.Records {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	views := make([]liveRecordView, 0, len(keys))
	for _, k := range keys {
		rec := st.Records[k]
		views = append(views, liveRecordView{
			Subdomain:           rec.Subdomain,
			Type:                rec.Type,
			Status:              "cached",
			RecordID:            rec.RecordID,
			IP:                  rec.IP,
			Proxied:             rec.Proxied,
			AutoProxyOnIPChange: hasProxiedOnIPChange(cfg, rec.Subdomain),
			UpdatedAt:           rec.UpdatedAt,
		})
	}
	return &liveDNSReport{
		Source:  "cache",
		Error:   errMsg,
		Records: views,
	}
}

func formatReconcileStatus(cfg *config.Config, st state.RuntimeState) string {
	if !cfg.Cloudflare.Enabled || !cfg.Reconcile.Enabled {
		return "false"
	}
	base := fmt.Sprintf("true (interval=%s)", cfg.Reconcile.Interval.Std())
	if st.ReconcileStatus != nil && !st.ReconcileStatus.LastCheck.IsZero() {
		return fmt.Sprintf("%s [last_check=%s result=%q fixed=%d]",
			base,
			st.ReconcileStatus.LastCheck.Local().Format(time.RFC3339),
			st.ReconcileStatus.LastResult,
			st.ReconcileStatus.FixedCount,
		)
	}
	return base
}

func renderDNSRecordsSection(w io.Writer, rep statusReport) {
	if !rep.Cfg.Cloudflare.Enabled {
		return
	}
	dnsRep := rep.LiveDNS
	if dnsRep == nil {
		if len(rep.State.Records) == 0 {
			return
		}
		dnsRep = buildCachedDNSReport(rep.Cfg, rep.State, "")
	}
	if len(dnsRep.Records) == 0 {
		return
	}

	switch {
	case dnsRep.Source == "live":
		fmt.Fprintln(w, "DNS Records (live):")
	case dnsRep.Error != "":
		fmt.Fprintf(w, "DNS Records (cached; live check unavailable: %s):\n", dnsRep.Error)
	default:
		fmt.Fprintln(w, "DNS Records:")
	}

	for _, rec := range dnsRep.Records {
		if rec.Status == "missing" {
			extra := ""
			if rec.AutoProxyOnIPChange {
				extra = " auto_proxy_on_ip_change=true"
			}
			fmt.Fprintf(w, "  - %-32s %-4s %-39s (MISSING on Cloudflare expected=%s%s)\n",
				rec.Subdomain, rec.Type, "-", valueOrDash(rec.ExpectedIP), extra)
			continue
		}

		var extras []string
		if !rec.UpdatedAt.IsZero() {
			extras = append(extras, "updated="+rec.UpdatedAt.Local().Format(time.RFC3339))
		}
		if rec.Status == "drifted" && rec.ExpectedIP != "" {
			extras = append(extras, "drift=expected:"+rec.ExpectedIP)
		}
		if rec.DuplicateCount > 1 {
			extras = append(extras, fmt.Sprintf("dup=%d", rec.DuplicateCount))
		}
		if rec.AutoProxyOnIPChange {
			extras = append(extras, "auto_proxy_on_ip_change=true")
		}
		extraSuffix := ""
		if len(extras) > 0 {
			extraSuffix = " " + strings.Join(extras, " ")
		}
		fmt.Fprintf(w, "  - %-32s %-4s %-39s (id=%s proxied=%v%s)\n",
			rec.Subdomain, rec.Type, rec.IP, rec.RecordID, rec.Proxied, extraSuffix)
	}
}

func equalIPString(a, b string) bool {
	pa, errA := netip.ParseAddr(strings.TrimSpace(a))
	pb, errB := netip.ParseAddr(strings.TrimSpace(b))
	if errA == nil && errB == nil {
		return pa == pb
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}
