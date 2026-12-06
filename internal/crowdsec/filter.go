package crowdsec

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/reconcile"
)

const (
	minBanTTL = 5 * time.Second
	maxBanTTL = 8760 * time.Hour // 365 days safety cap
)

var reservedSafetyPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10", // CGNAT / NetBird overlay
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"224.0.0.0/4", // Multicast + reserved
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"fc00::/7",  // ULA (includes NetBird fd88::/64)
	"fe80::/10", // Link-local
	"ff00::/8",  // Multicast
})

// ParsedDecision is a validated, normalized IP or Range decision safe to enforce in nftables.
type ParsedDecision struct {
	IsRange bool
	IsV6    bool
	Addr    netip.Addr
	Prefix  netip.Prefix
	TTL     time.Duration
	Origin  string
}

// DecisionFilter validates CrowdSec decisions against safety, prefix bounds, and whitelists.
type DecisionFilter struct {
	includeIPv6       bool
	minPrefixV4       int
	minPrefixV6       int
	excludeCloudflare bool
	protected         []netip.Prefix
}

// NewDecisionFilter builds a safety filter for incoming CrowdSec LAPI decisions.
func NewDecisionFilter(includeIPv6 bool, minPrefixV4, minPrefixV6 int, excludeCloudflare bool, whitelistCIDRs []string) *DecisionFilter {
	if minPrefixV4 <= 0 {
		minPrefixV4 = 16
	}
	if minPrefixV6 <= 0 {
		minPrefixV6 = 48
	}

	protected := make([]netip.Prefix, 0, len(reservedSafetyPrefixes)+len(whitelistCIDRs)+24)
	protected = append(protected, reservedSafetyPrefixes...)
	if excludeCloudflare {
		v4CF, v6CF := reconcile.StaticCloudflareCIDRs()
		protected = append(protected, mustParsePrefixes(v4CF)...)
		protected = append(protected, mustParsePrefixes(v6CF)...)
	}
	for _, raw := range whitelistCIDRs {
		if p, err := normalizeCIDROrIP(raw); err == nil {
			protected = append(protected, p)
		}
	}

	return &DecisionFilter{
		includeIPv6:       includeIPv6,
		minPrefixV4:       minPrefixV4,
		minPrefixV6:       minPrefixV6,
		excludeCloudflare: excludeCloudflare,
		protected:         protected,
	}
}

// ParseDecision validates a decision and returns its normalized representation.
// If isDelete is true, TTL validation is skipped so removals succeed cleanly.
func (f *DecisionFilter) ParseDecision(d Decision, isDelete bool) (ParsedDecision, bool) {
	if d.Type != "" && !strings.EqualFold(strings.TrimSpace(d.Type), "ban") {
		return ParsedDecision{}, false
	}

	var ttl time.Duration
	if !isDelete {
		parsedTTL, ok := ParseCrowdSecDuration(d.Duration)
		if !ok {
			if d.Until != "" {
				if untilAt, err := time.Parse(time.RFC3339, strings.TrimSpace(d.Until)); err == nil {
					parsedTTL = time.Until(untilAt)
					ok = parsedTTL > 0
				}
			}
		}
		if !ok || parsedTTL <= 0 {
			return ParsedDecision{}, false
		}
		if parsedTTL < minBanTTL {
			parsedTTL = minBanTTL
		} else if parsedTTL > maxBanTTL {
			parsedTTL = maxBanTTL
		}
		ttl = parsedTTL
	}

	scope := strings.ToLower(strings.TrimSpace(d.Scope))
	val := strings.TrimSpace(d.Value)
	origin := normalizeOrigin(d.Origin)

	switch scope {
	case "ip":
		p, err := normalizeCIDROrIP(val)
		if err != nil {
			return ParsedDecision{}, false
		}
		addr := p.Addr()
		if addr.Is4In6() {
			addr = netip.AddrFrom4(addr.As4())
			p = netip.PrefixFrom(addr, 32)
		}
		isV6 := addr.Is6()
		if isV6 && !f.includeIPv6 {
			return ParsedDecision{}, false
		}
		if (isV6 && p.Bits() != 128) || (!isV6 && p.Bits() != 32) {
			return ParsedDecision{}, false
		}
		if f.isProtected(p) {
			return ParsedDecision{}, false
		}
		return ParsedDecision{
			IsRange: false,
			IsV6:    isV6,
			Addr:    addr,
			Prefix:  p,
			TTL:     ttl,
			Origin:  origin,
		}, true

	case "range":
		p, err := netip.ParsePrefix(val)
		if err != nil {
			return ParsedDecision{}, false
		}
		p = p.Masked()
		addr := p.Addr()
		if addr.Is4In6() {
			addr = netip.AddrFrom4(addr.As4())
			p = netip.PrefixFrom(addr, p.Bits()-96)
		}
		isV6 := addr.Is6()
		if isV6 && !f.includeIPv6 {
			return ParsedDecision{}, false
		}
		if isV6 {
			if p.Bits() < f.minPrefixV6 || p.Bits() > 128 {
				return ParsedDecision{}, false
			}
		} else {
			if p.Bits() < f.minPrefixV4 || p.Bits() > 32 {
				return ParsedDecision{}, false
			}
		}
		if f.isProtected(p) {
			return ParsedDecision{}, false
		}
		return ParsedDecision{
			IsRange: true,
			IsV6:    isV6,
			Addr:    addr,
			Prefix:  p,
			TTL:     ttl,
			Origin:  origin,
		}, true

	default:
		return ParsedDecision{}, false
	}
}

func (f *DecisionFilter) isProtected(p netip.Prefix) bool {
	for _, prot := range f.protected {
		if p.Overlaps(prot) {
			return true
		}
	}
	return false
}

// ParseCrowdSecDuration parses Go duration strings returned by CrowdSec LAPI (e.g. "23h59m59s").
func ParseCrowdSecDuration(raw string) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, d > 0
	}
	return 0, false
}

// FormatNftTimeout renders a Go duration cleanly for nftables element timeout syntax.
func FormatNftTimeout(d time.Duration) string {
	secs := int64(d.Round(time.Second) / time.Second)
	if secs < 5 {
		secs = 5
	}
	return fmt.Sprintf("%ds", secs)
}

func normalizeOrigin(origin string) string {
	o := strings.TrimSpace(origin)
	if o == "" {
		return "crowdsec"
	}
	return o
}

func normalizeCIDROrIP(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func mustParsePrefixes(raws []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raws))
	for _, r := range raws {
		if p, err := normalizeCIDROrIP(r); err == nil {
			out = append(out, p)
		}
	}
	return out
}
