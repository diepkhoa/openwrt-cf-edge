package ddos

import (
	"context"
	"fmt"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
)

// Run supervises DDoS detection and persistent shield recovery across reboots.
func (m *ShieldManager) Run(ctx context.Context) {
	if !m.cfg.DDoSShield.Enabled && !state.IsShielded(m.shieldLockPath) {
		return
	}

	if state.IsShielded(m.shieldLockPath) {
		m.logger.Warn("persistent shield.lock detected at startup, re-applying firewall block")
		m.ensureFirewall(ctx)
	}

	tickDur := m.cfg.DDoSShield.CheckInterval.Std()
	if tickDur <= 0 {
		tickDur = 5 * time.Second
	}
	win := newBreachWindow(tickDur, m.cfg.DDoSShield.SustainDuration.Std(), m.cfg.DDoSShield.SustainWindow.Std())

	var (
		prevSample RawCounters
		lastPollAt time.Time
	)

	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m.cfg.DDoSShield.Mode != "proxy_first" && state.IsShielded(m.shieldLockPath) {
				prevSample = RawCounters{}
				win.Reset()
				m.handleShieldedTick(ctx, &lastPollAt)
				continue
			}

			if !m.cfg.DDoSShield.Enabled {
				continue
			}
			lastPollAt = time.Time{}

			wanL3Devs := m.resolveWANL3Devices(ctx)
			if len(wanL3Devs) == 0 {
				prevSample = RawCounters{}
				win.Reset()
				continue
			}

			cur, err := m.readSamples(wanL3Devs)
			if err != nil {
				m.logger.Debug("failed reading ddos metrics", "err", err)
				m.invalidateWANDevices()
				prevSample = RawCounters{}
				win.Reset()
				continue
			}

			rates := ComputeRates(prevSample, cur)
			// FWDropPPS can never exceed WAN RXPPS, so skip querying nftables during normal traffic.
			if m.shouldQueryFWDrops(rates, cur) {
				if dropPkts, ok, dropErr := m.dropReader.ReadDropPackets(ctx); dropErr == nil && ok {
					cur.FWDropPackets = dropPkts
					cur.HasFWDrops = true
					rates = ComputeRates(prevSample, cur)
				}
			}
			prevSample = cur

			prevHits := win.Hits()
			reason := m.evaluateBreach(ctx, wanL3Devs[0], rates)
			triggered, hits, size, lastReason := win.Record(reason != "", reason)
			if reason != "" && prevHits == 0 && !triggered {
				m.logger.Warn("DDoS threshold breached, tracking sustain window",
					"mode", m.effectiveMode(), "hits", hits, "required", win.Required(), "window", size, "reason", reason)
			}
			if !triggered {
				continue
			}

			win.Reset()
			prevSample = RawCounters{}
			actionReason := lastReason
			if size > win.Required() {
				actionReason = fmt.Sprintf("%s (hits=%d/%d)", lastReason, hits, size)
			}
			if m.effectiveMode() == "proxy_first" {
				if err := m.TriggerProxyFirstRedial(ctx, actionReason); err != nil {
					m.logger.Error("TriggerProxyFirstRedial failed", "err", err)
				}
				continue
			}
			if err := m.EnterShield(ctx, actionReason, EnterOptions{}); err != nil {
				m.logger.Error("EnterShield failed", "err", err)
			} else {
				lastPollAt = m.nowFn()
			}
		}
	}
}

func (m *ShieldManager) readSamples(wanL3Devs []string) (RawCounters, error) {
	ov := m.cfg.WAN.EffectiveOverlayDevice()
	lan := m.cfg.WAN.EffectiveLANDevice()
	if multi, ok := m.reader.(MultiWANSampleReader); ok {
		return multi.ReadMulti(wanL3Devs, ov, lan)
	}
	return m.reader.Read(wanL3Devs[0], ov, lan)
}

func (m *ShieldManager) shouldQueryFWDrops(rates RateSnapshot, cur RawCounters) bool {
	if m.dropReader == nil || !rates.Valid {
		return false
	}
	ds := m.cfg.DDoSShield
	if ds.FWDropPPSThreshold > 0 && rates.RXPPS > ds.FWDropPPSThreshold {
		return true
	}
	if ds.ConntrackRequireSignal && ds.ConntrackThreshold > 0 && cur.Conntrack > ds.ConntrackThreshold {
		minPPS := m.conntrackCorroborationPPS()
		return rates.JunkPPS < minPPS && rates.RXPPS >= minPPS
	}
	return false
}

func (m *ShieldManager) handleShieldedTick(ctx context.Context, lastPollAt *time.Time) {
	m.ensureFirewall(ctx)

	pollInterval := m.cfg.DDoSShield.StatusPollInterval.Std()
	if pollInterval <= 0 {
		pollInterval = 2 * time.Minute
	}
	if m.worker == nil || m.cfg.DDoSShield.WorkerURL == "" {
		return
	}
	if !lastPollAt.IsZero() && m.nowFn().Sub(*lastPollAt) < pollInterval {
		return
	}

	*lastPollAt = m.nowFn()
	action, err := m.worker.PollStatus(ctx)
	if err != nil {
		m.logger.Warn("worker /edge/status poll failed", "err", err)
		return
	}
	if action == "resume" {
		m.logger.Info("worker instructed action=resume, exiting shield mode")
		if exitErr := m.ExitShield(ctx, true); exitErr != nil {
			m.logger.Error("exit shield failed", "err", exitErr)
		}
	}
}

func (m *ShieldManager) effectiveMode() string {
	if m.cfg.DDoSShield.Mode == "proxy_first" {
		return "proxy_first"
	}
	return "shield"
}

func (m *ShieldManager) conntrackCorroborationPPS() float64 {
	if m.cfg.DDoSShield.ConntrackMinJunkPPS > 0 {
		return m.cfg.DDoSShield.ConntrackMinJunkPPS
	}
	return 1000
}

func (m *ShieldManager) evaluateBreach(ctx context.Context, wanL3 string, rates RateSnapshot) string {
	ds := m.cfg.DDoSShield
	pingChecked := false
	pingFailed := false
	checkPingLoss := func() bool {
		if !pingChecked {
			pingFailed = m.allPingsFail(ctx, wanL3)
			pingChecked = true
		}
		return pingFailed
	}

	if ds.ConntrackHardThreshold > 0 && rates.Conntrack > ds.ConntrackHardThreshold {
		return fmt.Sprintf("conntrack_hard=%d > %d", rates.Conntrack, ds.ConntrackHardThreshold)
	}
	if ds.ConntrackThreshold > 0 && rates.Conntrack > ds.ConntrackThreshold {
		if !ds.ConntrackRequireSignal {
			return fmt.Sprintf("conntrack=%d > %d", rates.Conntrack, ds.ConntrackThreshold)
		}
		minPPS := m.conntrackCorroborationPPS()
		if rates.Valid && rates.JunkPPS >= minPPS {
			return fmt.Sprintf("conntrack=%d > %d + junk_pps=%.0f", rates.Conntrack, ds.ConntrackThreshold, rates.JunkPPS)
		}
		if rates.Valid && rates.HasFWDrops && rates.FWDropPPS >= minPPS {
			return fmt.Sprintf("conntrack=%d > %d + fw_drop_pps=%.0f", rates.Conntrack, ds.ConntrackThreshold, rates.FWDropPPS)
		}
		if checkPingLoss() {
			return fmt.Sprintf("conntrack=%d > %d + ping_loss", rates.Conntrack, ds.ConntrackThreshold)
		}
	}
	if rates.Valid && ds.FWDropPPSThreshold > 0 && rates.HasFWDrops && rates.FWDropPPS > ds.FWDropPPSThreshold {
		if ds.RXPPSThreshold > 0 && rates.RXPPS > ds.RXPPSThreshold {
			return fmt.Sprintf("fw_drop_pps=%.0f > %.0f rx_pps=%.0f > %.0f", rates.FWDropPPS, ds.FWDropPPSThreshold, rates.RXPPS, ds.RXPPSThreshold)
		}
		if checkPingLoss() {
			return fmt.Sprintf("fw_drop_pps=%.0f > %.0f + ping_loss", rates.FWDropPPS, ds.FWDropPPSThreshold)
		}
	}
	if rates.Valid && ds.JunkPPSThreshold > 0 && rates.JunkPPS > ds.JunkPPSThreshold {
		if ds.RXPPSThreshold > 0 && rates.RXPPS > ds.RXPPSThreshold {
			return fmt.Sprintf("junk_pps=%.0f > %.0f rx_pps=%.0f > %.0f", rates.JunkPPS, ds.JunkPPSThreshold, rates.RXPPS, ds.RXPPSThreshold)
		}
		if checkPingLoss() {
			return fmt.Sprintf("junk_pps=%.0f > %.0f + ping_loss", rates.JunkPPS, ds.JunkPPSThreshold)
		}
	}
	if !rates.Valid || ds.JunkMbpsThreshold <= 0 || rates.JunkMbps <= ds.JunkMbpsThreshold {
		return ""
	}
	if ds.RXPPSThreshold > 0 && rates.RXPPS > ds.RXPPSThreshold {
		return fmt.Sprintf("junk=%.1fMbps rx_pps=%.0f > %.0f", rates.JunkMbps, rates.RXPPS, ds.RXPPSThreshold)
	}
	if checkPingLoss() {
		return fmt.Sprintf("junk=%.1fMbps + ping_loss", rates.JunkMbps)
	}
	return ""
}

func (m *ShieldManager) allPingsFail(ctx context.Context, wanL3 string) bool {
	if m.pinger == nil {
		return false
	}
	targets := m.cfg.PPPoEGuard.PingTargets
	if len(targets) == 0 {
		targets = []string{"1.1.1.1", "8.8.8.8"}
	}
	for _, target := range targets {
		if err := m.pinger.Ping(ctx, target, wanL3, defaultPingTimeout); err == nil {
			return false
		}
	}
	return true
}

