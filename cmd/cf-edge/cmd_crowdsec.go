package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"
)

func runCrowdSec(args []string) error {
	fs := flag.NewFlagSet("crowdsec", flag.ContinueOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to config.yaml")
	jsonOut := fs.Bool("json", false, "output status as JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("usage: cf-edge crowdsec [-c config.yaml] <sync | remove | status [--json]>")
	}

	outLog := os.Stdout
	if *jsonOut {
		outLog = os.Stderr
	}
	logger := newLogger(outLog, slog.LevelInfo, false)
	deps, err := buildDeps(*cfgPath, logger)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch rest[0] {
	case "sync":
		if !deps.cfg.CrowdSec.Enabled {
			return fmt.Errorf("crowdsec is disabled in %s", *cfgPath)
		}
		if err := deps.crowdsecMgr.SyncOnce(ctx); err != nil {
			return err
		}
		st := deps.crowdsecMgr.Snapshot(ctx)
		fmt.Printf("CrowdSec SYNCED (mode=%s table=inet %s ip_v4=%d ip_v6=%d range_v4=%d range_v6=%d)\n",
			st.Mode, st.TableName, st.ActiveIPv4, st.ActiveIPv6, st.ActiveRangeV4, st.ActiveRangeV6)
		return nil

	case "remove":
		if err := deps.crowdsecMgr.Remove(ctx); err != nil {
			return err
		}
		fmt.Printf("CrowdSec table REMOVED (table=inet %s)\n", deps.cfg.CrowdSec.TableName)
		return nil

	case "status":
		st := deps.crowdsecMgr.InspectStatus(ctx)
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Println("CrowdSec: " + formatCrowdSecStatus(deps.cfg.CrowdSec, st))
		return nil

	default:
		return fmt.Errorf("unknown crowdsec action %q (expected sync|remove|status)", rest[0])
	}
}
