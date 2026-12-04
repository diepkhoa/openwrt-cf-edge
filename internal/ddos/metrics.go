package ddos

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const conntrackCountPath = "/proc/sys/net/netfilter/nf_conntrack_count"

// RawCounters holds raw procfs/sysfs counters sampled at a point in time.
type RawCounters struct {
	Timestamp        time.Time
	Conntrack        int64
	WANRxBytes       uint64
	WANRxPackets     uint64
	OverlayTxBytes   uint64
	OverlayTxPackets uint64
	LANTxBytes       uint64
	LANTxPackets     uint64
	FWDropPackets    uint64
	HasFWDrops       bool
}

// SampleReader reads kernel network and conntrack counters.
type SampleReader interface {
	Read(wanL3, overlayIface, lanIface string) (RawCounters, error)
}

// MultiWANSampleReader optionally reads and sums counters across multiple WAN L3 devices (e.g. separate v4/v6).
type MultiWANSampleReader interface {
	ReadMulti(wanL3Devs []string, overlayIface, lanIface string) (RawCounters, error)
}

// ProcSysReader reads counters directly from /proc and /sys on Linux.
type ProcSysReader struct {
	procRoot        string
	sysRoot         string
	extraLANDevices []string
}

// NewProcSysReader constructs a reader rooted at /proc and /sys.
func NewProcSysReader(extraLANDevices ...string) *ProcSysReader {
	var extras []string
	for _, dev := range extraLANDevices {
		if d := strings.TrimSpace(dev); d != "" {
			extras = append(extras, d)
		}
	}
	return &ProcSysReader{
		procRoot:        "/proc",
		sysRoot:         "/sys",
		extraLANDevices: extras,
	}
}

// Read collects conntrack, WAN RX bytes/packets, Overlay TX bytes/packets, and optional LAN TX bytes/packets.
func (r *ProcSysReader) Read(wanL3, overlayIface, lanIface string) (RawCounters, error) {
	return r.ReadMulti([]string{wanL3}, overlayIface, lanIface)
}

// ReadMulti collects conntrack, summed WAN RX bytes/packets across distinct wanL3Devs,
// and Overlay + LAN + extraLAN TX bytes/packets. Failures reading secondary WAN devices are ignored.
func (r *ProcSysReader) ReadMulti(wanL3Devs []string, overlayIface, lanIface string) (RawCounters, error) {
	var out RawCounters
	out.Timestamp = time.Now()

	ctPath := filepath.Join(r.procRoot, "sys", "net", "netfilter", "nf_conntrack_count")
	if r.procRoot == "/proc" {
		ctPath = conntrackCountPath
	}
	if ct, err := readInt64File(ctPath); err == nil {
		out.Conntrack = ct
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	}

	devs := uniqueNonEmpty(wanL3Devs)
	if len(devs) == 0 {
		return out, errors.New("empty wan L3 device")
	}
	wanSet := make(map[string]struct{}, len(devs))
	for i, dev := range devs {
		wanSet[dev] = struct{}{}
		rxBytes, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", dev, "statistics", "rx_bytes"))
		if err != nil {
			if i == 0 {
				return out, fmt.Errorf("read wan rx_bytes: %w", err)
			}
			continue
		}
		rxPkts, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", dev, "statistics", "rx_packets"))
		if err != nil {
			if i == 0 {
				return out, fmt.Errorf("read wan rx_packets: %w", err)
			}
			continue
		}
		out.WANRxBytes += rxBytes
		out.WANRxPackets += rxPkts
	}

	if overlayIface != "" {
		if txOverlay, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", overlayIface, "statistics", "tx_bytes")); err == nil {
			out.OverlayTxBytes = txOverlay
		}
		if txOverlayPkts, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", overlayIface, "statistics", "tx_packets")); err == nil {
			out.OverlayTxPackets = txOverlayPkts
		}
	}
	if lanIface != "" {
		if txLAN, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", lanIface, "statistics", "tx_bytes")); err == nil {
			out.LANTxBytes = txLAN
		}
		if txLANPkts, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", lanIface, "statistics", "tx_packets")); err == nil {
			out.LANTxPackets = txLANPkts
		}
	}
	for _, extra := range r.extraLANDevices {
		if _, isWAN := wanSet[extra]; isWAN || extra == "" || extra == lanIface || extra == overlayIface {
			continue
		}
		if txExtra, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", extra, "statistics", "tx_bytes")); err == nil {
			out.LANTxBytes += txExtra
		}
		if txExtraPkts, err := readUint64File(filepath.Join(r.sysRoot, "class", "net", extra, "statistics", "tx_packets")); err == nil {
			out.LANTxPackets += txExtraPkts
		}
	}
	return out, nil
}

func uniqueNonEmpty(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// RateSnapshot contains derived traffic rates between two consecutive RawCounters samples.
type RateSnapshot struct {
	Valid         bool
	Conntrack     int64
	RXWANMbps     float64
	TXOverlayMbps float64
	TXLANMbps     float64
	JunkMbps      float64
	RXPPS         float64
	OverlayTXPPS  float64
	LANTXPPS      float64
	JunkPPS       float64
	FWDropPPS     float64
	HasFWDrops    bool
}

// ComputeRates computes traffic rates between prev and cur, guarding against counter resets.
func ComputeRates(prev, cur RawCounters) RateSnapshot {
	snap := RateSnapshot{Conntrack: cur.Conntrack}
	dt := cur.Timestamp.Sub(prev.Timestamp).Seconds()
	if dt <= 0 || prev.Timestamp.IsZero() {
		return snap
	}
	if cur.WANRxBytes < prev.WANRxBytes || cur.WANRxPackets < prev.WANRxPackets {
		// Interface counter reset (e.g., PPPoE device recreated).
		return snap
	}

	var dOverlay, dOverlayPkts uint64
	if cur.OverlayTxBytes >= prev.OverlayTxBytes {
		dOverlay = cur.OverlayTxBytes - prev.OverlayTxBytes
	}
	if cur.OverlayTxPackets >= prev.OverlayTxPackets {
		dOverlayPkts = cur.OverlayTxPackets - prev.OverlayTxPackets
	}
	var dLAN, dLANPkts uint64
	if cur.LANTxBytes >= prev.LANTxBytes {
		dLAN = cur.LANTxBytes - prev.LANTxBytes
	}
	if cur.LANTxPackets >= prev.LANTxPackets {
		dLANPkts = cur.LANTxPackets - prev.LANTxPackets
	}

	dWanBytes := cur.WANRxBytes - prev.WANRxBytes
	dWanPkts := cur.WANRxPackets - prev.WANRxPackets

	snap.Valid = true
	snap.RXWANMbps = float64(dWanBytes*8) / dt / 1_000_000.0
	snap.TXOverlayMbps = float64(dOverlay*8) / dt / 1_000_000.0
	snap.TXLANMbps = float64(dLAN*8) / dt / 1_000_000.0
	snap.JunkMbps = snap.RXWANMbps - snap.TXOverlayMbps - snap.TXLANMbps
	if snap.JunkMbps < 0 {
		snap.JunkMbps = 0
	}
	snap.RXPPS = float64(dWanPkts) / dt
	snap.OverlayTXPPS = float64(dOverlayPkts) / dt
	snap.LANTXPPS = float64(dLANPkts) / dt
	snap.JunkPPS = snap.RXPPS - snap.OverlayTXPPS - snap.LANTXPPS
	if snap.JunkPPS < 0 {
		snap.JunkPPS = 0
	}
	if prev.HasFWDrops && cur.HasFWDrops && cur.FWDropPackets >= prev.FWDropPackets {
		snap.HasFWDrops = true
		snap.FWDropPPS = float64(cur.FWDropPackets-prev.FWDropPackets) / dt
	}
	return snap
}

func readUint64File(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

func readInt64File(path string) (int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
}
