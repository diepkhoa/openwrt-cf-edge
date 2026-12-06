package crowdsec

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/edgefw"
)

const (
	nftElementBatchSize = 2000

	setIPsV4    = "ips_v4"
	setIPsV6    = "ips_v6"
	setRangesV4 = "ranges_v4"
	setRangesV6 = "ranges_v6"
)

// TimedIP represents a single IP element with a timeout for nftables insertion.
type TimedIP struct {
	Value   string
	Timeout string
}

// TableExists returns true when `table inet <tableName>` currently exists in the kernel.
func TableExists(ctx context.Context, nft edgefw.NftRunner, tableName string) bool {
	_, err := nft.Run(ctx, "", "-t", "list", "table", "inet", tableName)
	return err == nil
}

// BuildTableScript builds a fresh atomic nftables table creation script (with delete-if-exists header).
func BuildTableScript(cfg config.CrowdSecConfig, wanDevs []string) (string, error) {
	if len(wanDevs) == 0 {
		return "", fmt.Errorf("cannot build crowdsec nft table without WAN devices")
	}
	tableName := cfg.TableName
	isFull := cfg.Mode == "full"

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", tableName)
	fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	fmt.Fprintf(&b, "table inet %s {\n", tableName)

	if isFull {
		b.WriteString("  set ips_v4 {\n    type ipv4_addr\n    flags timeout\n  }\n")
		if cfg.IncludeIPv6 {
			b.WriteString("  set ips_v6 {\n    type ipv6_addr\n    flags timeout\n  }\n")
		}
	}
	b.WriteString("  set ranges_v4 {\n    type ipv4_addr\n    flags interval\n    auto-merge\n  }\n")
	if cfg.IncludeIPv6 {
		b.WriteString("  set ranges_v6 {\n    type ipv6_addr\n    flags interval\n    auto-merge\n  }\n")
	}

	wanSet := formatQuotedSet(wanDevs)
	writeCrowdSecChain(&b, "input", cfg.Priority, wanSet, isFull, cfg.IncludeIPv6)
	writeCrowdSecChain(&b, "forward", cfg.Priority, wanSet, isFull, cfg.IncludeIPv6)

	b.WriteString("}\n")
	return b.String(), nil
}

func writeCrowdSecChain(b *strings.Builder, hook string, priority int, wanSet string, isFull, includeV6 bool) {
	fmt.Fprintf(b, "  chain %s {\n", hook)
	fmt.Fprintf(b, "    type filter hook %s priority filter + %d; policy accept;\n", hook, priority)
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(b, "    iifname != %s accept\n", wanSet)
	if isFull {
		fmt.Fprintf(b, "    ip saddr @%s counter drop comment \"cs_ips_v4\"\n", setIPsV4)
		if includeV6 {
			fmt.Fprintf(b, "    ip6 saddr @%s counter drop comment \"cs_ips_v6\"\n", setIPsV6)
		}
	}
	fmt.Fprintf(b, "    ip saddr @%s counter drop comment \"cs_ranges_v4\"\n", setRangesV4)
	if includeV6 {
		fmt.Fprintf(b, "    ip6 saddr @%s counter drop comment \"cs_ranges_v6\"\n", setRangesV6)
	}
	b.WriteString("  }\n")
}

func formatQuotedSet(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = `"` + s + `"`
	}
	return "{ " + strings.Join(quoted, ", ") + " }"
}

// ApplyRangesScript builds an atomic flush+populate nft script for ranges_v4 and ranges_v6.
func ApplyRangesScript(tableName string, v4CIDRs, v6CIDRs []string, includeV6 bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, setRangesV4)
	if len(v4CIDRs) > 0 {
		writeBatchedElements(&b, "add", tableName, setRangesV4, v4CIDRs)
	}
	if includeV6 {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, setRangesV6)
		if len(v6CIDRs) > 0 {
			writeBatchedElements(&b, "add", tableName, setRangesV6, v6CIDRs)
		}
	}
	return b.String()
}

// ApplyIPDelta applies single-IP additions and removals in bounded nftables batches.
func ApplyIPDelta(
	ctx context.Context,
	nft edgefw.NftRunner,
	tableName string,
	addV4, addV6 []TimedIP,
	delV4, delV6 []string,
) error {
	if len(addV4) == 0 && len(addV6) == 0 && len(delV4) == 0 && len(delV6) == 0 {
		return nil
	}

	var b strings.Builder
	if len(delV4) > 0 {
		writeBatchedElements(&b, "destroy", tableName, setIPsV4, delV4)
	}
	if len(delV6) > 0 {
		writeBatchedElements(&b, "destroy", tableName, setIPsV6, delV6)
	}
	if len(addV4) > 0 {
		writeBatchedTimedElements(&b, tableName, setIPsV4, addV4)
	}
	if len(addV6) > 0 {
		writeBatchedTimedElements(&b, tableName, setIPsV6, addV6)
	}

	script := b.String()
	if _, err := nft.Run(ctx, script, "-f", "-"); err != nil {
		// If destroy failed (e.g. older nft/kernel), apply adds first and best-effort deletes individually.
		if len(delV4) > 0 || len(delV6) > 0 {
			var addOnly strings.Builder
			if len(addV4) > 0 {
				writeBatchedTimedElements(&addOnly, tableName, setIPsV4, addV4)
			}
			if len(addV6) > 0 {
				writeBatchedTimedElements(&addOnly, tableName, setIPsV6, addV6)
			}
			if addOnly.Len() > 0 {
				if _, addErr := nft.Run(ctx, addOnly.String(), "-f", "-"); addErr != nil {
					return addErr
				}
			}
			bestEffortDeleteElements(ctx, nft, tableName, setIPsV4, delV4)
			bestEffortDeleteElements(ctx, nft, tableName, setIPsV6, delV6)
			return nil
		}
		return err
	}
	return nil
}

func bestEffortDeleteElements(ctx context.Context, nft edgefw.NftRunner, tableName, setName string, elems []string) {
	for _, el := range elems {
		stmt := fmt.Sprintf("delete element inet %s %s { %s }\n", tableName, setName, el)
		_, _ = nft.Run(ctx, stmt, "-f", "-")
	}
}

func writeBatchedElements(b *strings.Builder, verb, tableName, setName string, elems []string) {
	for i := 0; i < len(elems); i += nftElementBatchSize {
		end := i + nftElementBatchSize
		if end > len(elems) {
			end = len(elems)
		}
		fmt.Fprintf(b, "%s element inet %s %s { %s }\n", verb, tableName, setName, strings.Join(elems[i:end], ", "))
	}
}

func writeBatchedTimedElements(b *strings.Builder, tableName, setName string, elems []TimedIP) {
	for i := 0; i < len(elems); i += nftElementBatchSize {
		end := i + nftElementBatchSize
		if end > len(elems) {
			end = len(elems)
		}
		chunk := elems[i:end]
		parts := make([]string, len(chunk))
		for j, el := range chunk {
			parts[j] = el.Value + " timeout " + el.Timeout
		}
		fmt.Fprintf(b, "add element inet %s %s { %s }\n", tableName, setName, strings.Join(parts, ", "))
	}
}

type csNFTJSON struct {
	Nftables []struct {
		Rule *csNFTRule `json:"rule"`
		Set  *csNFTSet  `json:"set"`
	} `json:"nftables"`
}

type csNFTSet struct {
	Name string `json:"name"`
	Elem []any  `json:"elem"`
}

type csNFTRule struct {
	Chain   string           `json:"chain"`
	Comment string           `json:"comment"`
	Expr    []map[string]any `json:"expr"`
}

// ReadTableCounters queries `nft -j -t list table inet <tableName>` and returns drop counters per chain/scope/family.
func ReadTableCounters(ctx context.Context, nft edgefw.NftRunner, tableName string) (bool, []ScopeCounter, error) {
	out, err := nft.Run(ctx, "", "-j", "-t", "list", "table", "inet", tableName)
	if err != nil {
		return false, nil, err
	}
	counters, err := ParseCrowdSecCounters(out)
	if err != nil {
		return true, nil, err
	}
	return true, counters, nil
}

// InspectLiveTable queries full `nft -j list table inet <tableName>` (including set elements)
// for one-shot CLI status inspection without adding overhead to daemon metrics scrapes.
func InspectLiveTable(ctx context.Context, nft edgefw.NftRunner, tableName string) (active bool, ipV4, ipV6, rangeV4, rangeV6 int, counters []ScopeCounter, err error) {
	out, err := nft.Run(ctx, "", "-j", "list", "table", "inet", tableName)
	if err != nil {
		return false, 0, 0, 0, 0, nil, err
	}
	var parsed csNFTJSON
	if jErr := json.Unmarshal(out, &parsed); jErr != nil {
		return true, 0, 0, 0, 0, nil, fmt.Errorf("decode crowdsec live nft json: %w", jErr)
	}
	for _, entry := range parsed.Nftables {
		if entry.Set != nil {
			n := len(entry.Set.Elem)
			switch entry.Set.Name {
			case setIPsV4:
				ipV4 = n
			case setIPsV6:
				ipV6 = n
			case setRangesV4:
				rangeV4 = n
			case setRangesV6:
				rangeV6 = n
			}
		}
		if entry.Rule != nil {
			scope, family, ok := scopeFamilyFromRule(entry.Rule.Comment)
			if !ok {
				continue
			}
			pkts, bytes, hasCounter := extractInlineCounter(entry.Rule.Expr)
			if !hasCounter {
				continue
			}
			counters = append(counters, ScopeCounter{
				Chain:   entry.Rule.Chain,
				Scope:   scope,
				Family:  family,
				Packets: pkts,
				Bytes:   bytes,
			})
		}
	}
	return true, ipV4, ipV6, rangeV4, rangeV6, counters, nil
}

// ParseCrowdSecCounters parses `nft -j -t list table inet <tableName>` JSON output.
func ParseCrowdSecCounters(data []byte) ([]ScopeCounter, error) {
	var parsed csNFTJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("decode crowdsec nft json: %w", err)
	}

	var out []ScopeCounter
	for _, entry := range parsed.Nftables {
		if entry.Rule == nil {
			continue
		}
		scope, family, ok := scopeFamilyFromRule(entry.Rule.Comment)
		if !ok {
			continue
		}
		pkts, bytes, hasCounter := extractInlineCounter(entry.Rule.Expr)
		if !hasCounter {
			continue
		}
		out = append(out, ScopeCounter{
			Chain:   entry.Rule.Chain,
			Scope:   scope,
			Family:  family,
			Packets: pkts,
			Bytes:   bytes,
		})
	}
	return out, nil
}

func scopeFamilyFromRule(comment string) (scope, family string, ok bool) {
	switch strings.TrimSpace(comment) {
	case "cs_ips_v4":
		return "ip", "ipv4", true
	case "cs_ips_v6":
		return "ip", "ipv6", true
	case "cs_ranges_v4":
		return "range", "ipv4", true
	case "cs_ranges_v6":
		return "range", "ipv6", true
	default:
		return "", "", false
	}
}

func extractInlineCounter(exprs []map[string]any) (packets, bytes uint64, ok bool) {
	for _, e := range exprs {
		raw, exists := e["counter"]
		if !exists {
			continue
		}
		m, isMap := raw.(map[string]any)
		if !isMap {
			continue
		}
		p, okP := asUint64(m["packets"])
		b, okB := asUint64(m["bytes"])
		if okP && okB {
			return p, b, true
		}
	}
	return 0, 0, false
}

func asUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case float64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case uint64:
		return n, true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case json.Number:
		u, err := n.Int64()
		if err != nil || u < 0 {
			return 0, false
		}
		return uint64(u), true
	default:
		return 0, false
	}
}
