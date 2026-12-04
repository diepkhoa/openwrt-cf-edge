package ddos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// DropCounterReader reads cumulative dropped packet counters from edge firewall rules.
type DropCounterReader interface {
	ReadDropPackets(ctx context.Context) (uint64, bool, error)
}

// NftDropReader queries `nft -j -t list table <family> <table>` and sums all drop rule packet counters.
type NftDropReader struct {
	runner NftRunner // nil executes `nft` directly with separate stdout/stderr buffers
	tables []string  // defaults to ["inet cf_edge_fw"]
}

// NewNftDropReader builds a multi-table drop counter reader. When tables is empty, it reads ["inet cf_edge_fw"].
func NewNftDropReader(runner NftRunner, tables []string) NftDropReader {
	cleaned := uniqueNonEmpty(tables)
	if len(cleaned) == 0 {
		cleaned = []string{"inet cf_edge_fw"}
	}
	return NftDropReader{
		runner: runner,
		tables: cleaned,
	}
}

type fwNFTJSON struct {
	Nftables []struct {
		Rule    *fwNFTRule       `json:"rule"`
		Counter *fwNFTCounterObj `json:"counter"`
	} `json:"nftables"`
}

type fwNFTCounterObj struct {
	Name    string `json:"name"`
	Packets any    `json:"packets"`
}

type fwNFTRule struct {
	Expr []map[string]any `json:"expr"`
}

// ReadDropPackets returns the cumulative packet count dropped across the configured nftables tables.
func (r NftDropReader) ReadDropPackets(ctx context.Context) (uint64, bool, error) {
	tables := r.tables
	if len(tables) == 0 {
		tables = []string{"inet cf_edge_fw"}
	}

	var total uint64
	foundAny := false
	anyTableOK := false
	var firstErr error

	for _, target := range tables {
		fields := strings.Fields(target)
		if len(fields) != 2 {
			if firstErr == nil {
				firstErr = fmt.Errorf("invalid nft drop table spec %q", target)
			}
			continue
		}
		out, err := r.listTableJSON(ctx, fields[0], fields[1])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		pkts, ok, err := ParseFWDropPackets(out)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		anyTableOK = true
		if ok {
			total += pkts
			foundAny = true
		}
	}

	if !anyTableOK && firstErr != nil {
		return 0, false, firstErr
	}
	return total, foundAny, nil
}

func (r NftDropReader) listTableJSON(ctx context.Context, family, table string) ([]byte, error) {
	args := []string{"-j", "-t", "list", "table", family, table}
	if r.runner != nil {
		return r.runner.Run(ctx, "", args...)
	}
	cmd := exec.CommandContext(ctx, "nft", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nft list table %s %s: %w (%s)", family, table, err, stderr.String())
	}
	return stdout.Bytes(), nil
}

// ParseFWDropPackets parses `nft -j -t list table ...` JSON and sums packet counters of drop rules.
// Both inline counters and top-level named counters are supported, and shared named counters referenced
// across multiple chains (e.g. CrowdSec input + forward chains) are counted only once per table.
func ParseFWDropPackets(data []byte) (uint64, bool, error) {
	var parsed fwNFTJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return 0, false, fmt.Errorf("decode nft json: %w", err)
	}

	namedCounters := make(map[string]uint64)
	for _, entry := range parsed.Nftables {
		if entry.Counter == nil || entry.Counter.Name == "" {
			continue
		}
		if pkts, ok := asUint64(entry.Counter.Packets); ok {
			namedCounters[entry.Counter.Name] = pkts
		}
	}

	var total uint64
	foundAny := false
	referencedNamed := make(map[string]struct{})
	for _, entry := range parsed.Nftables {
		if entry.Rule == nil {
			continue
		}
		pkts, hasInline, counterName, isDrop := extractDropRuleCounter(entry.Rule.Expr)
		if !isDrop {
			continue
		}
		if hasInline {
			total += pkts
			foundAny = true
		} else if counterName != "" {
			referencedNamed[counterName] = struct{}{}
		}
	}
	for name := range referencedNamed {
		if pkts, ok := namedCounters[name]; ok {
			total += pkts
			foundAny = true
		}
	}
	return total, foundAny, nil
}

func extractDropRuleCounter(exprs []map[string]any) (pkts uint64, hasInline bool, counterName string, isDrop bool) {
	for _, e := range exprs {
		if _, ok := e["drop"]; ok {
			isDrop = true
		}
		if raw, ok := e["counter"]; ok {
			switch val := raw.(type) {
			case string:
				if val != "" {
					counterName = val
				}
			case map[string]any:
				if p, okP := asUint64(val["packets"]); okP {
					pkts = p
					hasInline = true
				}
			}
		}
	}
	return pkts, hasInline, counterName, isDrop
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
