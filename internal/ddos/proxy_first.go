package ddos

import (
	"context"
	"fmt"

	"github.com/diepkhoa/openwrt-cf-edge/internal/notify"
)

// TriggerProxyFirstRedial handles a DDoS breach in proxy_first mode by redialing WAN
// (subject to max_redials_per_hour), letting ipwatch/sync push the new IP with proxied=true,
// and notifying Telegram without writing shield.lock or cf_edge_shield nft rules.
func (m *ShieldManager) TriggerProxyFirstRedial(ctx context.Context, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	allowed, count := m.consumeRedialQuota()
	if !allowed {
		detail := fmt.Sprintf("hourly limit %d/%d reached; redial skipped", count, m.cfg.DDoSShield.MaxRedialsPerHour)
		m.logger.Warn("proxy_first max_redials_per_hour exceeded; skipping redial", "reason", reason, "count", count)
		if m.notifier != nil && m.shouldSendRateLimitNotice() {
			msg := notify.FormatProxyFirstAction(m.cfg.NodeName, reason, "", detail, true)
			if err := m.notifier.Send(ctx, msg); err != nil {
				m.logger.Warn("telegram proxy_first quota alert failed", "err", err)
			}
		}
		return nil
	}

	m.logger.Warn("proxy_first DDoS breach sustained, redialing WAN for clean IP", "reason", reason, "redial_hour_count", count)
	redialNote := m.performRedial(ctx)
	m.invalidateWANDevices()

	newIP := ""
	if m.discoverIPv4Fn != nil {
		if ip, err := m.discoverIPv4Fn(ctx); err == nil {
			newIP = ip
		}
	}

	syncNote := ""
	if m.syncForceFn != nil {
		if err := m.syncForceFn(ctx); err != nil {
			syncNote = "; ddns sync error: " + err.Error()
			m.logger.Warn("proxy_first post-redial DDNS sync failed", "err", err)
		} else {
			syncNote = "; DDNS synced"
		}
	}

	if m.notifier != nil {
		detail := fmt.Sprintf("%s (quota %d/%d/h)%s", redialNote, count, m.cfg.DDoSShield.MaxRedialsPerHour, syncNote)
		msg := notify.FormatProxyFirstAction(m.cfg.NodeName, reason, newIP, detail, false)
		if err := m.notifier.Send(ctx, msg); err != nil {
			m.logger.Warn("telegram proxy_first redial alert failed", "err", err)
		}
	}
	return nil
}
