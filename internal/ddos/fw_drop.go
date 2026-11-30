package ddos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
)

// DropCounterReader reads cumulative dropped packet counters from edge firewall rules.
type DropCounterReader interface {
	ReadDropPackets(ctx context.Context) (uint64, bool, error)
}

// NftDropReader queries `nft -j -t list table inet cf_edge_fw` and sums all drop rule packet counters.
type NftDropReader struct {
	runner NftRunner // nil executes `nft` directly with separate stdout/stderr buffers
}

type fwNFTJSON struct {
	Nftables []struct {
		Rule *fwNFTRule `json:"rule"`
	} `json:"nftables"`
}

type fwNFTRule struct {
	Expr []map[string]any `json:"expr"`
}

// ReadDropPackets returns the cumulative packet count dropped by table inet cf_edge_fw.
func (r NftDropReader) ReadDropPackets(ctx context.Context) (uint64, bool, error) {
	args := []string{"-j", "-t", "list", "table", "inet", "cf_edge_fw"}
	var out []byte
	if r.runner != nil {
		var err error
		out, err = r.runner.Run(ctx, "", args...)
		if err != nil {
			return 0, false, err
		}
	} else {
		cmd := exec.CommandContext(ctx, "nft", args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return 0, false, fmt.Errorf("nft list table cf_edge_fw: %w (%s)", err, stderr.String())
		}
		out = stdout.Bytes()
	}
	total, ok, err := ParseFWDropPackets(out)
	return total, ok, err
}

// ParseFWDropPackets parses `nft -j -t list table inet cf_edge_fw` JSON and sums packet counters of drop rules.
func ParseFWDropPackets(data []byte) (uint64, bool, error) {
	var parsed fwNFTJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return 0, false, fmt.Errorf("decode cf_edge_fw nft json: %w", err)
	}

	var total uint64
	foundAny := false
	for _, entry := range parsed.Nftables {
		if entry.Rule == nil {
			continue
		}
		pkts, hasCounter, isDrop := extractDropRulePackets(entry.Rule.Expr)
		if hasCounter && isDrop {
			total += pkts
			foundAny = true
		}
	}
	return total, foundAny, nil
}

func extractDropRulePackets(exprs []map[string]any) (pkts uint64, hasCounter, isDrop bool) {
	for _, e := range exprs {
		if _, ok := e["drop"]; ok {
			isDrop = true
		}
		if raw, ok := e["counter"]; ok {
			if m, isMap := raw.(map[string]any); isMap {
				if p, okP := asUint64(m["packets"]); okP {
					pkts = p
					hasCounter = true
				}
			}
		}
	}
	return pkts, hasCounter, isDrop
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
