package cloudflare

import (
	"context"
	"strings"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/ipwatch"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

func (u *Updater) withAPIRetryNoVal(ctx context.Context, fn func(context.Context) error) error {
	_, err := retryValue(ctx, u.apiRetries, u.apiRetryDelay, func(c context.Context) (struct{}, error) {
		return struct{}{}, fn(c)
	})
	return err
}

func retryValue[T any](ctx context.Context, maxRetries int, delay time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		val, err := fn(ctx)
		if err == nil {
			return val, nil
		}
		lastErr = err
		if !IsRetryableError(err) || attempt == maxRetries {
			return zero, err
		}
		if delay > 0 {
			if sleepErr := sleepCtx(ctx, delay); sleepErr != nil {
				return zero, sleepErr
			}
		}
	}
	return zero, lastErr
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (u *Updater) buildTasks(snap ipwatch.Snapshot, filterSubdomains, filterTypes []string) []syncTask {
	subFilter := makeStringSet(filterSubdomains, true)
	typeFilter := makeStringSet(filterTypes, false)

	var tasks []syncTask
	for _, rec := range u.cfg.Cloudflare.Records {
		if subFilter != nil {
			if _, ok := subFilter[strings.ToLower(rec.Subdomain)]; !ok {
				continue
			}
		}
		if rec.IPv4 && snap.IPv4 != "" && typeAllowed(typeFilter, "A") {
			tasks = append(tasks, syncTask{Record: rec, Type: "A", TargetIP: snap.IPv4})
		}
		if rec.IPv6 && snap.IPv6 != "" && typeAllowed(typeFilter, "AAAA") {
			tasks = append(tasks, syncTask{Record: rec, Type: "AAAA", TargetIP: snap.IPv6})
		}
	}
	return tasks
}

func makeStringSet(items []string, lower bool) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, raw := range items {
		val := strings.TrimSpace(raw)
		if val == "" {
			continue
		}
		if lower {
			val = strings.ToLower(val)
		} else {
			val = strings.ToUpper(val)
		}
		set[val] = struct{}{}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func typeAllowed(typeFilter map[string]struct{}, recType string) bool {
	if typeFilter == nil {
		return true
	}
	_, ok := typeFilter[strings.ToUpper(recType)]
	return ok
}

func (u *Updater) allTasksSynced(st state.RuntimeState, tasks []syncTask, opts SyncOptions) bool {
	for _, task := range tasks {
		entry, ok := st.Records[state.RecordKey(task.Record.Subdomain, task.Type)]
		if !ok || entry.RecordID == "" || entry.IP != task.TargetIP {
			return false
		}
		if !opts.PreserveProxy && !task.Record.ProxiedOnIPChange && entry.Proxied != task.Record.Proxied {
			return false
		}
	}
	return true
}

func (u *Updater) persistState(next state.RuntimeState, updateLastSync bool) error {
	return u.store.Update(func(cur *state.RuntimeState) error {
		if next.LastIPv4 != "" {
			cur.LastIPv4 = next.LastIPv4
		}
		if next.LastIPv6 != "" {
			cur.LastIPv6 = next.LastIPv6
		}
		if updateLastSync && !next.LastUpdated.IsZero() {
			cur.LastUpdated = next.LastUpdated
		}
		for k, v := range next.Records {
			cur.Records[k] = v
		}
		return nil
	})
}
