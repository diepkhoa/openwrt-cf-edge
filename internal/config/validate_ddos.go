package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func defaultDDoSShieldConfig() DDoSShieldConfig {
	return DDoSShieldConfig{
		Enabled:            false,
		Mode:               "shield",
		WANIngressPort:     443,
		CheckInterval:      Duration(5 * time.Second),
		SustainDuration:    Duration(25 * time.Second),
		ConntrackThreshold: 5000,
		JunkMbpsThreshold:  300,
		RXPPSThreshold:     80000,
		MaxRedialsPerHour:  3,
		StatusPollInterval: Duration(2 * time.Minute),
	}
}

func (c *Config) validateDDoSShield() error {
	c.DDoSShield.Mode = strings.ToLower(strings.TrimSpace(c.DDoSShield.Mode))
	if c.DDoSShield.Mode == "" {
		c.DDoSShield.Mode = "shield"
	}
	switch c.DDoSShield.Mode {
	case "shield", "proxy_first":
	default:
		return fmt.Errorf("ddos_shield.mode %q must be \"shield\" or \"proxy_first\"", c.DDoSShield.Mode)
	}
	if c.DDoSShield.FWDropPPSThreshold < 0 {
		return errors.New("ddos_shield.fw_drop_pps_threshold must be non-negative")
	}
	if c.DDoSShield.JunkPPSThreshold < 0 {
		return errors.New("ddos_shield.junk_pps_threshold must be non-negative")
	}
	if c.DDoSShield.SustainWindow.Std() < 0 {
		return errors.New("ddos_shield.sustain_window must be non-negative")
	}
	if c.DDoSShield.ConntrackHardThreshold < 0 {
		return errors.New("ddos_shield.conntrack_hard_threshold must be non-negative")
	}
	if c.DDoSShield.ConntrackMinJunkPPS < 0 {
		return errors.New("ddos_shield.conntrack_min_junk_pps must be non-negative")
	}
	normalizedTables, err := normalizeFWDropTables(c.DDoSShield.FWDropTables)
	if err != nil {
		return err
	}
	c.DDoSShield.FWDropTables = normalizedTables

	if c.DDoSShield.WANIngressPort == 0 && !c.DDoSShield.Enabled {
		c.DDoSShield.WANIngressPort = 443
	}
	if c.DDoSShield.WANIngressPort < 1 || c.DDoSShield.WANIngressPort > 65535 {
		return errors.New("ddos_shield.wan_ingress_port must be between 1 and 65535")
	}
	c.DDoSShield.WorkerURL = strings.TrimRight(strings.TrimSpace(c.DDoSShield.WorkerURL), "/")
	c.DDoSShield.WorkerToken = strings.TrimSpace(c.DDoSShield.WorkerToken)

	if !c.DDoSShield.Enabled {
		return nil
	}
	if c.WAN.EffectiveOverlayDevice() == "" {
		return errors.New("wan.overlay_device (or overlay_iface) must not be empty when ddos_shield is enabled")
	}
	if c.DDoSShield.WorkerURL != "" {
		u, err := url.ParseRequestURI(c.DDoSShield.WorkerURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("ddos_shield.worker_url %q is not a valid http/https URL", c.DDoSShield.WorkerURL)
		}
	}
	if c.DDoSShield.Mode == "shield" {
		if c.DDoSShield.WorkerURL == "" {
			return errors.New("ddos_shield.worker_url must not be empty when ddos_shield is enabled")
		}
		if c.DDoSShield.WorkerToken == "" {
			return errors.New("ddos_shield.worker_token must not be empty when ddos_shield is enabled")
		}
		if c.DDoSShield.StatusPollInterval.Std() <= 0 {
			return errors.New("ddos_shield check_interval, sustain_duration, and status_poll_interval must be positive")
		}
		if c.DDoSShield.ConntrackThreshold <= 0 || c.DDoSShield.JunkMbpsThreshold <= 0 || c.DDoSShield.RXPPSThreshold <= 0 {
			return errors.New("ddos_shield thresholds must be positive")
		}
	} else {
		if c.DDoSShield.ConntrackThreshold < 0 || c.DDoSShield.JunkMbpsThreshold < 0 || c.DDoSShield.RXPPSThreshold < 0 {
			return errors.New("ddos_shield thresholds must be non-negative")
		}
		if c.DDoSShield.ConntrackThreshold == 0 &&
			c.DDoSShield.ConntrackHardThreshold == 0 &&
			c.DDoSShield.FWDropPPSThreshold == 0 &&
			c.DDoSShield.JunkPPSThreshold == 0 &&
			c.DDoSShield.JunkMbpsThreshold == 0 {
			return errors.New("ddos_shield in proxy_first mode requires at least one positive trigger threshold")
		}
	}
	if c.DDoSShield.CheckInterval.Std() <= 0 || c.DDoSShield.SustainDuration.Std() <= 0 {
		return errors.New("ddos_shield check_interval, sustain_duration, and status_poll_interval must be positive")
	}
	if c.DDoSShield.SustainWindow.Std() > 0 {
		if c.DDoSShield.SustainWindow.Std() < c.DDoSShield.SustainDuration.Std() {
			return errors.New("ddos_shield.sustain_window must be >= sustain_duration")
		}
		if c.DDoSShield.SustainWindow.Std() > 4*c.DDoSShield.SustainDuration.Std() {
			return errors.New("ddos_shield.sustain_window must be <= 4 * sustain_duration")
		}
	}
	if c.DDoSShield.ConntrackHardThreshold > 0 && c.DDoSShield.ConntrackThreshold > 0 &&
		c.DDoSShield.ConntrackHardThreshold <= c.DDoSShield.ConntrackThreshold {
		return errors.New("ddos_shield.conntrack_hard_threshold must be greater than conntrack_threshold")
	}
	if c.DDoSShield.ConntrackRequireSignal && c.DDoSShield.ConntrackMinJunkPPS == 0 {
		c.DDoSShield.ConntrackMinJunkPPS = 1000
	}
	if c.DDoSShield.MaxRedialsPerHour <= 0 {
		return errors.New("ddos_shield.max_redials_per_hour must be positive")
	}
	return nil
}

func normalizeFWDropTables(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, entry := range raw {
		fields := strings.Fields(entry)
		if len(fields) != 2 {
			return nil, fmt.Errorf("ddos_shield.fw_drop_tables[%d] %q must be \"<family> <table>\"", i, entry)
		}
		family := strings.ToLower(fields[0])
		switch family {
		case "inet", "ip", "ip6":
		default:
			return nil, fmt.Errorf("ddos_shield.fw_drop_tables[%d] family %q must be inet, ip, or ip6", i, fields[0])
		}
		table := fields[1]
		if !isSafeNftIdentifier(table) {
			return nil, fmt.Errorf("ddos_shield.fw_drop_tables[%d] table %q contains invalid characters", i, table)
		}
		canonical := family + " " + table
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func isSafeNftIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !isValid {
			return false
		}
	}
	return true
}
