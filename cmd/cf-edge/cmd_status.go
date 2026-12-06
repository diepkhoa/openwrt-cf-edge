package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/diepkhoa/openwrt-cf-edge/internal/config"
	"github.com/diepkhoa/openwrt-cf-edge/internal/crowdsec"
	"github.com/diepkhoa/openwrt-cf-edge/internal/edgefw"
	"github.com/diepkhoa/openwrt-cf-edge/internal/state"
	"github.com/diepkhoa/openwrt-cf-edge/internal/ubus"
)

type statusReport struct {
	OS           string
	Platform     string
	HasUbus      bool
	Version      string
	Cfg          *config.Config
	StateFile    string
	State        state.RuntimeState
	LiveIPv4     string
	LiveL3Dev    string
	LiveIPv4Err  error
	LiveIPv6     string
	LiveIPv6Err  error
	Lock         state.ShieldLock
	Shielded     bool
	LockErr      error
	NftActive      bool
	EdgeFWStatus   edgefw.RuntimeStatus
	CrowdSecStatus crowdsec.RuntimeStatus
	LiveDNS        *liveDNSReport
	UbusStatus   ubus.InterfaceStatus
	UbusErr      error
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to config.yaml")
	jsonOut := fs.Bool("json", false, "output status as JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}

	logger := newLogger(os.Stderr, slog.LevelWarn, false)
	deps, err := buildDeps(*cfgPath, logger)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rep := statusReport{
		OS:        runtime.GOOS + "/" + runtime.GOARCH,
		Platform:  deps.env.String(),
		HasUbus:   deps.env.HasUbus,
		Version:   version,
		Cfg:       deps.cfg,
		StateFile: deps.store.Path(),
		State:     deps.store.Get(),
	}
	rep.LiveIPv4, rep.LiveL3Dev, rep.LiveIPv4Err = deps.discoverer.DiscoverIPv4(ctx)
	if deps.cfg.NeedsIPv6() {
		rep.LiveIPv6, rep.LiveIPv6Err = deps.discoverer.DiscoverIPv6(ctx)
	}
	rep.Lock, rep.Shielded, rep.LockErr = state.ReadShieldLock(state.DefaultShieldLockPath)
	rep.NftActive, _ = deps.firewall.IsActive(ctx)
	rep.EdgeFWStatus = deps.edgeFW.Status(ctx)
	if deps.cfg.CrowdSec.Enabled || crowdsec.TableExists(ctx, edgefw.ExecNftRunner{}, deps.cfg.CrowdSec.TableName) {
		rep.CrowdSecStatus = deps.crowdsecMgr.InspectStatus(ctx)
	}
	if deps.ubusClient != nil {
		rep.UbusStatus, rep.UbusErr = deps.ubusClient.Status(ctx, deps.cfg.WAN.IfaceV4)
	}
	if deps.cfg.Cloudflare.Enabled {
		rep.LiveDNS = fetchLiveDNSReport(ctx, deps.cfg, deps.cfAPI, rep.State, rep.LiveIPv4, rep.LiveIPv6)
	}

	if *jsonOut {
		return renderStatusJSON(os.Stdout, rep)
	}
	renderStatus(os.Stdout, rep)
	return nil
}

func renderStatus(w io.Writer, rep statusReport) {
	st := rep.State
	cfg := rep.Cfg

	fmt.Fprintf(w, "OS:            %s\n", rep.OS)
	if rep.Platform != "" {
		fmt.Fprintf(w, "Platform:      %s\n", rep.Platform)
	}
	fmt.Fprintf(w, "Version:       %s\n", rep.Version)
	fmt.Fprintf(w, "Node:          %s\n", cfg.NodeName)
	fmt.Fprintf(w, "State File:    %s\n", rep.StateFile)
	if cfg.Cloudflare.Enabled {
		fmt.Fprintf(w, "Cached IPv4:   %s\n", valueOrDash(st.LastIPv4))
		fmt.Fprintf(w, "Cached IPv6:   %s\n", valueOrDash(st.LastIPv6))
		if !st.LastUpdated.IsZero() {
			fmt.Fprintf(w, "Last Sync:     %s\n", st.LastUpdated.Local().Format(time.RFC3339))
		}
	}

	if rep.LiveIPv4Err == nil {
		fmt.Fprintf(w, "Live WAN IPv4: %s (dev=%s)\n", rep.LiveIPv4, valueOrDash(rep.LiveL3Dev))
	} else {
		fmt.Fprintf(w, "Live WAN IPv4: unavailable (%v)\n", rep.LiveIPv4Err)
	}
	if cfg.Cloudflare.Enabled {
		if cfg.NeedsIPv6() {
			if rep.LiveIPv6Err == nil {
				fmt.Fprintf(w, "Live WAN IPv6: %s\n", rep.LiveIPv6)
			} else {
				fmt.Fprintf(w, "Live WAN IPv6: unavailable (%v)\n", rep.LiveIPv6Err)
			}
		} else {
			fmt.Fprintln(w, "Live WAN IPv6: false (disabled)")
		}
		fmt.Fprintf(w, "DDNS:          true (records=%d)\n", len(cfg.Cloudflare.Records))
		fmt.Fprintf(w, "IPv6 DDNS:     %v\n", cfg.NeedsIPv6())
	} else {
		fmt.Fprintln(w, "DDNS:          false")
	}

	fmt.Fprintf(w, "Reconcile:     %s\n", formatReconcileStatus(cfg, st))

	fmt.Fprintf(w, "PPPoE Guard:   %s\n", formatPPPoEGuardStatus(cfg.PPPoEGuard.Enabled, st.PPPoEStatus))
	fmt.Fprintf(w, "DDoS Shield:   %s\n", formatDDoSShieldStatus(cfg.DDoSShield, rep.Shielded, rep.Lock, rep.LockErr, rep.NftActive))
	fmt.Fprintf(w, "Edge Firewall: %s\n", formatEdgeFirewallStatus(cfg.EdgeFirewall.Enabled, rep.EdgeFWStatus))
	fmt.Fprintf(w, "CrowdSec:      %s\n", formatCrowdSecStatus(cfg.CrowdSec, rep.CrowdSecStatus))
	if cfg.Metrics.Enabled {
		fmt.Fprintf(w, "Metrics:       true (%s:%d)\n", cfg.Metrics.BindDevice, cfg.Metrics.Port)
	} else {
		fmt.Fprintln(w, "Metrics:       false")
	}
	if cfg.MeshWatchdog.Enabled {
		fmt.Fprintf(w, "Mesh Watchdog: true (peers=%d interval=%s)\n", len(cfg.MeshWatchdog.Peers), cfg.MeshWatchdog.CheckInterval.Std())
	} else {
		fmt.Fprintln(w, "Mesh Watchdog: false")
	}

	if cfg.AutoUpdate.Enabled {
		fmt.Fprintf(w, "Auto-Update:   true (time=%s, restart=%v)\n", cfg.AutoUpdate.Time, cfg.AutoUpdate.Restart)
	} else {
		fmt.Fprintln(w, "Auto-Update:   false")
	}
	fmt.Fprintf(w, "Telegram:      %v\n", cfg.Telegram.Enabled)

	if rep.HasUbus {
		if rep.UbusErr != nil {
			fmt.Fprintf(w, "PPPoE (%s):   unavailable (%v)\n", cfg.WAN.IfaceV4, rep.UbusErr)
		} else {
			var errCodes []string
			for _, e := range rep.UbusStatus.Errors {
				errCodes = append(errCodes, e.Code)
			}
			errSummary := "none"
			if len(errCodes) > 0 {
				errSummary = strings.Join(errCodes, ",")
			}
			fmt.Fprintf(w, "PPPoE (%s):   up=%v pending=%v dev=%s uptime=%ds errors=%s\n",
				cfg.WAN.IfaceV4, rep.UbusStatus.Up, rep.UbusStatus.Pending, valueOrDash(rep.UbusStatus.EffectiveL3Device()), rep.UbusStatus.Uptime, errSummary)
		}
	} else if rep.Platform != "" {
		fmt.Fprintln(w, "PPPoE:         unavailable (requires OpenWrt ubus)")
	}

	renderDNSRecordsSection(w, rep)
}

func formatPPPoEGuardStatus(enabled bool, info *state.PPPoERuntimeInfo) string {
	if !enabled {
		return "false"
	}
	if info != nil {
		return fmt.Sprintf("true (state=%s redials=%d last_action=%s)", info.State, info.RedialCount, valueOrDash(info.LastAction))
	}
	return "true (idle)"
}

func hasProxiedOnIPChange(cfg *config.Config, subdomain string) bool {
	for _, r := range cfg.Cloudflare.Records {
		if strings.EqualFold(r.Subdomain, subdomain) {
			return r.ProxiedOnIPChange
		}
	}
	return false
}

func formatDDoSShieldStatus(cfg config.DDoSShieldConfig, shielded bool, lock state.ShieldLock, lockErr error, nftActive bool) string {
	if shielded {
		return fmt.Sprintf("%v (ACTIVE reason=%q manual=%v port=%d since=%s nft=%v)",
			cfg.Enabled, lock.Reason, lock.Manual, lock.WANIngressPort, lock.EnteredAt.Local().Format(time.RFC3339), nftActive)
	}
	if lockErr != nil {
		return fmt.Sprintf("%v (lock_err=%v, nft=%v)", cfg.Enabled, lockErr, nftActive)
	}
	if cfg.Enabled && cfg.Mode == "proxy_first" {
		return fmt.Sprintf("true (mode=proxy_first, fw_drop_pps=%.0f, nft=%v)", cfg.FWDropPPSThreshold, nftActive)
	}
	return fmt.Sprintf("%v (shield=inactive, nft=%v)", cfg.Enabled, nftActive)
}

func formatEdgeFirewallStatus(enabled bool, st edgefw.RuntimeStatus) string {
	if !enabled && !st.NftActive {
		return "false"
	}
	return fmt.Sprintf("%v (nft=%v rules=%d geoip_v4=%d geoip_v6=%d)",
		enabled, st.NftActive, st.RuleCount, st.GeoIPv4Count, st.GeoIPv6Count)
}

func formatCrowdSecStatus(cfg config.CrowdSecConfig, st crowdsec.RuntimeStatus) string {
	if !cfg.Enabled && !st.NftActive {
		return "false"
	}
	if cfg.Mode == "full" {
		return fmt.Sprintf("%v (mode=full nft=%v table=%s ip_v4=%d ip_v6=%d range_v4=%d range_v6=%d drops=%d)",
			cfg.Enabled, st.NftActive, valueOrDash(st.TableName), st.ActiveIPv4, st.ActiveIPv6, st.ActiveRangeV4, st.ActiveRangeV6, st.DroppedPackets)
	}
	return fmt.Sprintf("%v (mode=%s nft=%v table=%s range_v4=%d range_v6=%d drops=%d)",
		cfg.Enabled, valueOrDash(cfg.Mode), st.NftActive, valueOrDash(st.TableName), st.ActiveRangeV4, st.ActiveRangeV6, st.DroppedPackets)
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
