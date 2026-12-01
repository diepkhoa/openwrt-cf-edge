package cloudflare

import (
	"context"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

func (u *Updater) syncTask(ctx context.Context, st *state.RuntimeState, task syncTask, opts SyncOptions) (changed bool, dirty bool, err error) {
	key := state.RecordKey(task.Record.Subdomain, task.Type)
	cached := st.Records[key]
	recordID := cached.RecordID

	if !opts.Force && !opts.ForceProxy && recordID != "" && cached.IP == task.TargetIP &&
		(opts.PreserveProxy || task.Record.ProxiedOnIPChange || cached.Proxied == task.Record.Proxied) {
		return false, false, nil
	}

	var keepRec *DNSRecord
	shouldInspectRemote := recordID == "" || opts.Force || opts.PreserveProxy || opts.ForceProxy
	if shouldInspectRemote {
		listed, listErr := retryValue(ctx, u.apiRetries, u.apiRetryDelay, func(callCtx context.Context) ([]DNSRecord, error) {
			return u.api.ListRecords(callCtx, u.cfg.Cloudflare.ZoneID, task.Type, task.Record.Subdomain)
		})
		if listErr != nil {
			return false, false, listErr
		}

		var matched *DNSRecord
		var staleIDs []string
		matched, keepRec, staleIDs = classifyRecords(listed, task.TargetIP)
		for _, delID := range staleIDs {
			if delErr := u.withAPIRetryNoVal(ctx, func(callCtx context.Context) error {
				return u.api.DeleteRecord(callCtx, u.cfg.Cloudflare.ZoneID, delID)
			}); delErr != nil {
				u.logger.Warn("failed to delete duplicate/stale DNS record", "id", delID, "err", delErr)
			}
		}

		if matched != nil {
			recordID = matched.ID
			keepRec = matched
			updatedAt := preserveMatchedTimestamp(cached, *matched)
			nextRec := state.RecordState{
				RecordID:  matched.ID,
				Subdomain: task.Record.Subdomain,
				Type:      task.Type,
				IP:        task.TargetIP,
				Proxied:   matched.Proxied,
				UpdatedAt: updatedAt,
			}
			if recordStateDiffers(cached, nextRec) {
				st.Records[key] = nextRec
				dirty = true
			}
			if opts.PreserveProxy || (task.Record.ProxiedOnIPChange && !opts.ForceProxy) || matched.Proxied == task.Record.Proxied {
				return len(staleIDs) > 0, dirty, nil
			}
		} else if keepRec != nil {
			recordID = keepRec.ID
		} else {
			recordID = ""
		}
	}

	desiredProxied, desiredTTL := u.resolveDesiredProxyAndTTL(ctx, cached, recordID != "", keepRec, task, opts)
	desired := DNSRecord{
		Type:    task.Type,
		Name:    task.Record.Subdomain,
		Content: task.TargetIP,
		TTL:     desiredTTL,
		Proxied: desiredProxied,
	}

	if recordID != "" {
		updated, putErr := retryValue(ctx, u.apiRetries, u.apiRetryDelay, func(callCtx context.Context) (DNSRecord, error) {
			return u.api.UpdateRecord(callCtx, u.cfg.Cloudflare.ZoneID, recordID, desired)
		})
		if putErr == nil {
			st.Records[key] = state.RecordState{
				RecordID:  updated.ID,
				Subdomain: task.Record.Subdomain,
				Type:      task.Type,
				IP:        task.TargetIP,
				Proxied:   desiredProxied,
				UpdatedAt: time.Now().UTC(),
			}
			return true, true, nil
		}
		if !IsNotFoundError(putErr) {
			return false, dirty, putErr
		}
		u.logger.Info("cached record_id missing on Cloudflare, recreating via POST", "subdomain", task.Record.Subdomain, "old_id", recordID)
		delete(st.Records, key)
		dirty = true
	}

	created, postErr := retryValue(ctx, u.apiRetries, u.apiRetryDelay, func(callCtx context.Context) (DNSRecord, error) {
		return u.api.CreateRecord(callCtx, u.cfg.Cloudflare.ZoneID, desired)
	})
	if postErr != nil {
		return false, dirty, postErr
	}
	st.Records[key] = state.RecordState{
		RecordID:  created.ID,
		Subdomain: task.Record.Subdomain,
		Type:      task.Type,
		IP:        task.TargetIP,
		Proxied:   desiredProxied,
		UpdatedAt: time.Now().UTC(),
	}
	return true, true, nil
}

func (u *Updater) resolveDesiredProxyAndTTL(
	ctx context.Context,
	cached state.RecordState,
	hasExistingRecord bool,
	keepRec *DNSRecord,
	task syncTask,
	opts SyncOptions,
) (bool, int) {
	if opts.PreserveProxy {
		if keepRec != nil {
			return keepRec.Proxied, ttlForRecord(keepRec.Proxied, keepRec.TTL)
		}
		if hasExistingRecord {
			return cached.Proxied, ttlForRecord(cached.Proxied, 0)
		}
		proxied := u.resolveMissingRecordProxied(ctx, task)
		return proxied, ttlForRecord(proxied, 0)
	}

	if !hasExistingRecord {
		if opts.ForceProxy && task.Record.ProxiedOnIPChange {
			return true, 1
		}
		proxied := u.resolveMissingRecordProxied(ctx, task)
		return proxied, ttlForRecord(proxied, 0)
	}

	wanIPChanged := (cached.IP != "" && cached.IP != task.TargetIP) ||
		(cached.IP == "" && keepRec != nil && keepRec.Content != task.TargetIP)

	if opts.Force && !opts.ForceProxy && !wanIPChanged {
		if keepRec != nil {
			return keepRec.Proxied, ttlForRecord(keepRec.Proxied, keepRec.TTL)
		}
		return cached.Proxied, ttlForRecord(cached.Proxied, 0)
	}

	desiredProxied := task.Record.Proxied
	if task.Record.ProxiedOnIPChange && (opts.ForceProxy || wanIPChanged) {
		desiredProxied = true
	}
	return desiredProxied, ttlForRecord(desiredProxied, 0)
}

func (u *Updater) resolveMissingRecordProxied(ctx context.Context, task syncTask) bool {
	siblingType := ""
	if task.Type == "AAAA" && task.Record.IPv4 {
		siblingType = "A"
	} else if task.Type == "A" && task.Record.IPv6 {
		siblingType = "AAAA"
	}
	if siblingType != "" {
		siblings, err := retryValue(ctx, u.apiRetries, u.apiRetryDelay, func(callCtx context.Context) ([]DNSRecord, error) {
			return u.api.ListRecords(callCtx, u.cfg.Cloudflare.ZoneID, siblingType, task.Record.Subdomain)
		})
		if err == nil && len(siblings) > 0 {
			for _, sib := range siblings {
				if sib.Proxied {
					return true
				}
			}
			return false
		}
	}
	return task.Record.Proxied
}

func ttlForRecord(proxied bool, existingTTL int) int {
	if proxied {
		return 1
	}
	if existingTTL > 1 {
		return existingTTL
	}
	return defaultTTL
}

func preserveMatchedTimestamp(cached state.RecordState, matched DNSRecord) time.Time {
	if !matched.ModifiedOn.IsZero() && (cached.UpdatedAt.IsZero() || matched.Proxied != cached.Proxied || matched.ID != cached.RecordID || matched.Content != cached.IP) {
		return matched.ModifiedOn.UTC()
	}
	return cached.UpdatedAt
}

func recordStateDiffers(a, b state.RecordState) bool {
	return a.RecordID != b.RecordID ||
		a.Subdomain != b.Subdomain ||
		a.Type != b.Type ||
		a.IP != b.IP ||
		a.Proxied != b.Proxied ||
		!a.UpdatedAt.Equal(b.UpdatedAt)
}

func classifyRecords(records []DNSRecord, targetIP string) (matched *DNSRecord, keepRec *DNSRecord, deleteIDs []string) {
	for i := range records {
		if records[i].Content == targetIP && matched == nil {
			matched = &records[i]
			continue
		}
		if matched == nil && keepRec == nil {
			keepRec = &records[i]
			continue
		}
		deleteIDs = append(deleteIDs, records[i].ID)
	}
	if matched != nil && keepRec != nil {
		deleteIDs = append(deleteIDs, keepRec.ID)
		keepRec = nil
	}
	return matched, keepRec, deleteIDs
}
