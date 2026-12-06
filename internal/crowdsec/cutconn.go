package crowdsec

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	cutDebounceWindow = 5 * time.Second
	maxCutsPerBatch   = 32
)

// ConnCutter terminates live kernel conntrack entries for newly banned source IPs.
type ConnCutter interface {
	CutSource(ctx context.Context, ip string) error
}

// ExecConnCutter invokes the system `conntrack` utility.
type ExecConnCutter struct{}

// CutSource runs `conntrack -D -s <ip>`. Exit status 1 ("0 flow entries have been deleted")
// is treated as non-fatal no-op when output confirms zero matching flows.
func (ExecConnCutter) CutSource(ctx context.Context, ip string) error {
	cmd := exec.CommandContext(ctx, "conntrack", "-D", "-s", ip)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.ToLower(strings.TrimSpace(string(out)))
		if strings.Contains(msg, "0 flow entries") {
			return nil
		}
		return fmt.Errorf("conntrack -D -s %s: %w (%s)", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DebouncedCutter rate-limits and deduplicates `conntrack -D` invocations per source IP.
type DebouncedCutter struct {
	cutter ConnCutter
	mu     sync.Mutex
	seen   map[string]time.Time
}

// NewDebouncedCutter creates a DebouncedCutter wrapping cutter (defaults to ExecConnCutter).
func NewDebouncedCutter(cutter ConnCutter) *DebouncedCutter {
	if cutter == nil {
		cutter = ExecConnCutter{}
	}
	return &DebouncedCutter{
		cutter: cutter,
		seen:   make(map[string]time.Time),
	}
}

// CutLocalBans terminates existing connections for newly added local-origin (`crowdsec` / `cscli`) IPs.
func (d *DebouncedCutter) CutLocalBans(ctx context.Context, decisions []ParsedDecision) (okCount, errCount uint64) {
	var targets []string
	now := time.Now()

	d.mu.Lock()
	if len(d.seen) > 1024 {
		for k, ts := range d.seen {
			if now.Sub(ts) > 2*cutDebounceWindow {
				delete(d.seen, k)
			}
		}
	}
	for _, dec := range decisions {
		if dec.IsRange || !isLocalCutOrigin(dec.Origin) {
			continue
		}
		ip := dec.Addr.String()
		if last, exists := d.seen[ip]; exists && now.Sub(last) < cutDebounceWindow {
			continue
		}
		d.seen[ip] = now
		targets = append(targets, ip)
		if len(targets) >= maxCutsPerBatch {
			break
		}
	}
	d.mu.Unlock()

	for _, ip := range targets {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := d.cutter.CutSource(callCtx, ip)
		cancel()
		if err != nil {
			errCount++
		} else {
			okCount++
		}
	}
	return okCount, errCount
}

func isLocalCutOrigin(origin string) bool {
	o := strings.ToLower(strings.TrimSpace(origin))
	return o == "crowdsec" || o == "cscli"
}
