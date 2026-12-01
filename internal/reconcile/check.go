package reconcile

import (
	"context"
	"net/netip"

	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

func (r *Reconciler) checkRecordMismatch(
	ctx context.Context,
	st state.RuntimeState,
	subdomain, recordType, expectedIP string,
	cacheUpdates map[string]state.RecordState,
) (dirty bool, netErr bool) {
	res := r.resolver.Query(ctx, subdomain, recordType)
	switch res.Outcome {
	case OutcomeNetError:
		r.logger.Debug("reconcile DNS query classified as NET_ERROR, skipping", "subdomain", subdomain, "type", recordType, "err", res.Err)
		return false, true
	case OutcomeNXDOMAIN, OutcomeNODATA:
		r.logger.Info("reconcile detected missing DNS record", "subdomain", subdomain, "type", recordType, "outcome", res.Outcome)
		return true, false
	case OutcomeOK:
		for _, ip := range res.IPs {
			if r.cfIPs != nil && r.cfIPs.IsProxyIP(ctx, ip) {
				return r.verifyProxiedOrigin(ctx, st, subdomain, recordType, expectedIP, cacheUpdates)
			}
		}
		if expectedIP == "" {
			return false, false
		}
		expectedAddr, err := netip.ParseAddr(expectedIP)
		if err != nil {
			return false, false
		}
		if len(res.IPs) != 1 || res.IPs[0] != expectedAddr {
			r.logger.Info("reconcile detected DNS IP drift", "subdomain", subdomain, "type", recordType, "dns", res.IPs, "expected", expectedIP)
			return true, false
		}
		key := state.RecordKey(subdomain, recordType)
		if entry, ok := st.Records[key]; ok && entry.Proxied {
			entry.Proxied = false
			cacheUpdates[key] = entry
			r.logger.Info("reconcile passively refreshed cached proxied=false from public DNS", "subdomain", subdomain, "type", recordType)
		}
		return false, false
	default:
		return false, false
	}
}

func (r *Reconciler) verifyProxiedOrigin(
	ctx context.Context,
	st state.RuntimeState,
	subdomain, recordType, expectedIP string,
	cacheUpdates map[string]state.RecordState,
) (dirty bool, netErr bool) {
	if r.cfAPI == nil {
		r.logger.Debug("reconcile observed Cloudflare Proxy IP, preserving", "subdomain", subdomain, "type", recordType)
		return false, false
	}
	listed, err := r.cfAPI.ListRecords(ctx, r.cfg.Cloudflare.ZoneID, recordType, subdomain)
	if err != nil {
		r.logger.Warn("reconcile Cloudflare origin check failed while proxied", "subdomain", subdomain, "type", recordType, "err", err)
		return false, true
	}
	if len(listed) == 0 {
		r.logger.Info("reconcile detected missing origin record behind proxy", "subdomain", subdomain, "type", recordType)
		return true, false
	}

	first := listed[0]
	key := state.RecordKey(subdomain, recordType)
	cached := st.Records[key]
	updatedAt := cached.UpdatedAt
	if !first.ModifiedOn.IsZero() && (updatedAt.IsZero() || first.Proxied != cached.Proxied || first.ID != cached.RecordID || first.Content != cached.IP) {
		updatedAt = first.ModifiedOn.UTC()
	}
	next := state.RecordState{
		RecordID:  first.ID,
		Subdomain: subdomain,
		Type:      recordType,
		IP:        first.Content,
		Proxied:   first.Proxied,
		UpdatedAt: updatedAt,
	}
	if cached.RecordID != next.RecordID || cached.IP != next.IP || cached.Proxied != next.Proxied || !cached.UpdatedAt.Equal(next.UpdatedAt) {
		cacheUpdates[key] = next
	}

	if len(listed) > 1 {
		r.logger.Info("reconcile detected duplicate records behind proxy", "subdomain", subdomain, "type", recordType, "count", len(listed))
		return true, false
	}
	if expectedIP == "" {
		return false, false
	}
	expectedAddr, err := netip.ParseAddr(expectedIP)
	if err != nil {
		return false, false
	}
	contentAddr, cerr := netip.ParseAddr(first.Content)
	if cerr != nil || contentAddr != expectedAddr {
		r.logger.Info("reconcile detected origin IP drift behind proxy", "subdomain", subdomain, "type", recordType, "cf_ip", first.Content, "expected", expectedIP)
		return true, false
	}
	return false, false
}
