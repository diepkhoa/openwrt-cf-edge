package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const DefaultCrowdSecTableName = "cf_edge_crowdsec"

var tableNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_]*$`)

func defaultCrowdSecConfig() CrowdSecConfig {
	return CrowdSecConfig{
		Enabled:           false,
		Mode:              "range_only",
		TableName:         DefaultCrowdSecTableName,
		IncludeIPv6:       true,
		MinPrefixV4:       16,
		MinPrefixV6:       48,
		ExcludeCloudflare: true,
		CutConnections:    false,
		UsageMetrics:      true,
		MetricsInterval:   Duration(15 * time.Minute),
	}
}

func (c *Config) validateCrowdSec() error {
	cs := &c.CrowdSec
	cs.Mode = strings.ToLower(strings.TrimSpace(cs.Mode))
	if cs.Mode == "" {
		cs.Mode = "range_only"
	}
	if cs.Mode != "range_only" && cs.Mode != "full" {
		return fmt.Errorf("crowdsec.mode %q must be \"range_only\" or \"full\"", cs.Mode)
	}

	cs.TableName = strings.TrimSpace(cs.TableName)
	if cs.TableName == "" {
		cs.TableName = DefaultCrowdSecTableName
	}
	if !tableNameRe.MatchString(cs.TableName) || len(cs.TableName) > 32 {
		return fmt.Errorf("crowdsec.table_name %q must match ^[a-zA-Z0-9][a-zA-Z0-9_]*$ (max 32 chars)", cs.TableName)
	}

	if cs.PollInterval.Std() == 0 {
		if cs.Mode == "full" {
			cs.PollInterval = Duration(10 * time.Second)
		} else {
			cs.PollInterval = Duration(30 * time.Second)
		}
	}
	if cs.PollInterval.Std() < 5*time.Second {
		return errors.New("crowdsec.poll_interval must be >= 5s")
	}

	if cs.Priority == 0 {
		if cs.Mode == "full" {
			cs.Priority = 4
		} else {
			cs.Priority = 3
		}
	}
	if cs.Priority < -50 || cs.Priority > 50 {
		return errors.New("crowdsec.priority must be between -50 and 50")
	}

	if cs.MinPrefixV4 == 0 {
		cs.MinPrefixV4 = 16
	}
	if cs.MinPrefixV4 < 16 || cs.MinPrefixV4 > 32 {
		return errors.New("crowdsec.min_prefix_v4 must be between 16 and 32")
	}
	if cs.MinPrefixV6 == 0 {
		cs.MinPrefixV6 = 48
	}
	if cs.MinPrefixV6 < 48 || cs.MinPrefixV6 > 128 {
		return errors.New("crowdsec.min_prefix_v6 must be between 48 and 128")
	}

	if cs.MetricsInterval.Std() == 0 {
		cs.MetricsInterval = Duration(15 * time.Minute)
	}
	if cs.MetricsInterval.Std() < time.Minute {
		return errors.New("crowdsec.metrics_interval must be >= 1m")
	}

	for i, raw := range cs.WhitelistCIDRs {
		s := strings.TrimSpace(raw)
		if !strings.Contains(s, "/") {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("crowdsec.whitelist_cidrs[%d] (%q): %w", i, raw, err)
			}
			cs.WhitelistCIDRs[i] = netip.PrefixFrom(ip, ip.BitLen()).String()
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("crowdsec.whitelist_cidrs[%d] (%q): %w", i, raw, err)
		}
		cs.WhitelistCIDRs[i] = p.Masked().String()
	}

	for i, dev := range cs.WANDevices {
		trimmed := strings.TrimSpace(dev)
		if trimmed == "" {
			return fmt.Errorf("crowdsec.wan_devices[%d] must not be empty", i)
		}
		if IsForbiddenWANDevice(trimmed, c.WAN.EffectiveLANDevice(), c.WAN.EffectiveOverlayDevice()) {
			return fmt.Errorf("crowdsec.wan_devices[%d] (%q) cannot reference loopback, LAN, bridge, or overlay interface", i, trimmed)
		}
		cs.WANDevices[i] = trimmed
	}

	cs.APIURL = strings.TrimRight(strings.TrimSpace(cs.APIURL), "/")
	cs.APIKey = strings.TrimSpace(cs.APIKey)
	if !cs.Enabled {
		return nil
	}
	if cs.APIURL == "" {
		return errors.New("crowdsec.api_url must not be empty when crowdsec is enabled")
	}
	u, err := url.Parse(cs.APIURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("crowdsec.api_url %q must be a valid http:// or https:// URL", cs.APIURL)
	}
	if cs.APIKey == "" {
		return errors.New("crowdsec.api_key must not be empty when crowdsec is enabled")
	}
	return nil
}
