package ddos

import (
	"context"
	"time"
)

func (m *ShieldManager) ensureFirewall(ctx context.Context) {
	active, _ := m.firewall.IsActive(ctx)
	if active {
		return
	}
	if err := m.firewall.ApplyShield(ctx, m.resolveWANDevices(ctx), m.cfg.DDoSShield.WANIngressPort); err != nil {
		m.logger.Warn("failed ensuring nft shield rule", "err", err)
	}
}

func (m *ShieldManager) invalidateWANDevices() {
	m.wanDevsMu.Lock()
	m.cachedWANDevs = nil
	m.cachedWANL3Devs = nil
	m.cachedWANDevsAt = time.Time{}
	m.wanDevsMu.Unlock()
}

func (m *ShieldManager) resolveWANDevices(ctx context.Context) []string {
	_, fwDevs := m.resolveWANState(ctx)
	return fwDevs
}

func (m *ShieldManager) resolveWANL3Devices(ctx context.Context) []string {
	l3Devs, _ := m.resolveWANState(ctx)
	return l3Devs
}

func (m *ShieldManager) resolveWANState(ctx context.Context) (l3Devs, fwDevs []string) {
	now := m.nowFn()
	m.wanDevsMu.Lock()
	if len(m.cachedWANL3Devs) > 0 && !m.cachedWANDevsAt.IsZero() && now.Sub(m.cachedWANDevsAt) < defaultWANDevsCacheTTL {
		l3Copy := append([]string(nil), m.cachedWANL3Devs...)
		fwCopy := append([]string(nil), m.cachedWANDevs...)
		m.wanDevsMu.Unlock()
		return l3Copy, fwCopy
	}
	m.wanDevsMu.Unlock()

	ovDev := m.cfg.WAN.EffectiveOverlayDevice()
	lanDev := m.cfg.WAN.EffectiveLANDevice()
	isAllowed := func(dev string) bool {
		return dev != "" && dev != ovDev && dev != lanDev && dev != "lo"
	}

	var l3Raw, fwRaw []string
	if isAllowed(m.cfg.WAN.WANDeviceV4) {
		l3Raw = append(l3Raw, m.cfg.WAN.WANDeviceV4)
		fwRaw = append(fwRaw, m.cfg.WAN.WANDeviceV4)
	}
	ubusResolved := false
	if m.ubus != nil {
		for _, iface := range []string{m.cfg.WAN.IfaceV4, m.cfg.WAN.IfaceV6} {
			if iface == "" {
				continue
			}
			st, err := m.ubus.Status(ctx, iface)
			if err != nil {
				continue
			}
			if dev := st.EffectiveL3Device(); isAllowed(dev) {
				ubusResolved = true
				l3Raw = append(l3Raw, dev)
				fwRaw = append(fwRaw, dev)
			}
			if isAllowed(st.Device) {
				fwRaw = append(fwRaw, st.Device)
			}
		}
	}
	if len(l3Raw) == 0 {
		fallback := "pppoe-" + m.cfg.WAN.IfaceV4
		l3Raw = append(l3Raw, fallback)
		fwRaw = append(fwRaw, fallback)
	}

	l3Devs = uniqueNonEmpty(l3Raw)
	fwDevs = normalizeIfaces(fwRaw)
	if len(fwDevs) == 0 {
		fwDevs = append([]string(nil), l3Devs...)
	}

	if ubusResolved || m.ubus == nil {
		m.wanDevsMu.Lock()
		m.cachedWANL3Devs = append([]string(nil), l3Devs...)
		m.cachedWANDevs = append([]string(nil), fwDevs...)
		m.cachedWANDevsAt = m.nowFn()
		m.wanDevsMu.Unlock()
	}
	return l3Devs, fwDevs
}
