package metrics

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ThermalSample stores a single thermal zone reading in degrees Celsius.
type ThermalSample struct {
	Zone    string
	Type    string
	Celsius float64
}

// SystemStats holds lightweight procfs/sysfs health and bidirectional interface counters.
type SystemStats struct {
	UptimeSec        float64
	HasUptime        bool
	Load1            float64
	Load5            float64
	Load15           float64
	HasLoad          bool
	MemTotalBytes    uint64
	MemAvailBytes    uint64
	MemUsedBytes     uint64
	SwapTotalBytes   uint64
	SwapUsedBytes    uint64
	HasMemory        bool
	ConntrackMax     int64
	HasConntrackMax  bool
	Thermals         []ThermalSample
	WANTxBytes       uint64
	WANTxPackets     uint64
	HasWANTx         bool
	OverlayRxBytes   uint64
	OverlayRxPackets uint64
	HasOverlayRx     bool
}

// SystemReader reads router OS health and bidirectional interface counters directly from procfs/sysfs.
type SystemReader struct {
	procRoot string
	sysRoot  string
}

// NewSystemReader builds a SystemReader rooted at /proc and /sys.
func NewSystemReader() *SystemReader {
	return &SystemReader{
		procRoot: "/proc",
		sysRoot:  "/sys",
	}
}

// NewSystemReaderAt builds a SystemReader with custom roots (used in unit tests).
func NewSystemReaderAt(procRoot, sysRoot string) *SystemReader {
	return &SystemReader{
		procRoot: procRoot,
		sysRoot:  sysRoot,
	}
}

// Read gathers uptime, CPU load, memory, conntrack_max, thermal zones, WAN TX, and overlay RX counters.
func (r *SystemReader) Read(wanDev, overlayDev string) SystemStats {
	var out SystemStats

	if raw, err := os.ReadFile(filepath.Join(r.procRoot, "uptime")); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if up, errP := strconv.ParseFloat(fields[0], 64); errP == nil && up >= 0 {
				out.UptimeSec = up
				out.HasUptime = true
			}
		}
	}

	if raw, err := os.ReadFile(filepath.Join(r.procRoot, "loadavg")); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			l1, e1 := strconv.ParseFloat(fields[0], 64)
			l5, e2 := strconv.ParseFloat(fields[1], 64)
			l15, e3 := strconv.ParseFloat(fields[2], 64)
			if e1 == nil && e2 == nil && e3 == nil {
				out.Load1, out.Load5, out.Load15 = l1, l5, l15
				out.HasLoad = true
			}
		}
	}

	if mem, ok := r.readMeminfo(); ok {
		out.MemTotalBytes = mem.total
		out.MemAvailBytes = mem.avail
		out.MemUsedBytes = mem.used
		out.SwapTotalBytes = mem.swapTotal
		out.SwapUsedBytes = mem.swapUsed
		out.HasMemory = true
	}

	if raw, err := os.ReadFile(filepath.Join(r.procRoot, "sys", "net", "netfilter", "nf_conntrack_max")); err == nil {
		if maxVal, errP := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); errP == nil && maxVal > 0 {
			out.ConntrackMax = maxVal
			out.HasConntrackMax = true
		}
	}

	out.Thermals = r.readThermals()

	if wanDev != "" {
		txB, e1 := readSysUint64(filepath.Join(r.sysRoot, "class", "net", wanDev, "statistics", "tx_bytes"))
		txP, e2 := readSysUint64(filepath.Join(r.sysRoot, "class", "net", wanDev, "statistics", "tx_packets"))
		if e1 == nil && e2 == nil {
			out.WANTxBytes = txB
			out.WANTxPackets = txP
			out.HasWANTx = true
		}
	}

	if overlayDev != "" {
		rxB, e1 := readSysUint64(filepath.Join(r.sysRoot, "class", "net", overlayDev, "statistics", "rx_bytes"))
		rxP, e2 := readSysUint64(filepath.Join(r.sysRoot, "class", "net", overlayDev, "statistics", "rx_packets"))
		if e1 == nil && e2 == nil {
			out.OverlayRxBytes = rxB
			out.OverlayRxPackets = rxP
			out.HasOverlayRx = true
		}
	}

	return out
}

type memBreakdown struct {
	total, avail, used, swapTotal, swapUsed uint64
}

func (r *SystemReader) readMeminfo() (memBreakdown, bool) {
	f, err := os.Open(filepath.Join(r.procRoot, "meminfo"))
	if err != nil {
		return memBreakdown{}, false
	}
	defer f.Close()

	vals := make(map[string]uint64, 8)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err == nil {
			vals[key] = kb * 1024
		}
	}

	total, okTotal := vals["MemTotal"]
	if !okTotal || total == 0 {
		return memBreakdown{}, false
	}
	avail, okAvail := vals["MemAvailable"]
	if !okAvail {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	if avail > total {
		avail = total
	}
	swapTotal := vals["SwapTotal"]
	swapFree := vals["SwapFree"]
	var swapUsed uint64
	if swapTotal >= swapFree {
		swapUsed = swapTotal - swapFree
	}
	return memBreakdown{
		total:     total,
		avail:     avail,
		used:      total - avail,
		swapTotal: swapTotal,
		swapUsed:  swapUsed,
	}, true
}

func (r *SystemReader) readThermals() []ThermalSample {
	matches, err := filepath.Glob(filepath.Join(r.sysRoot, "class", "thermal", "thermal_zone*"))
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)
	out := make([]ThermalSample, 0, len(matches))
	for _, dir := range matches {
		rawTemp, err := os.ReadFile(filepath.Join(dir, "temp"))
		if err != nil {
			continue
		}
		milli, err := strconv.ParseFloat(strings.TrimSpace(string(rawTemp)), 64)
		if err != nil {
			continue
		}
		zone := filepath.Base(dir)
		zType := zone
		if rawType, err := os.ReadFile(filepath.Join(dir, "type")); err == nil {
			if trimmed := strings.TrimSpace(string(rawType)); trimmed != "" {
				zType = trimmed
			}
		}
		celsius := milli
		if milli > 1000 || milli < -1000 {
			celsius = milli / 1000.0
		}
		out = append(out, ThermalSample{
			Zone:    zone,
			Type:    zType,
			Celsius: celsius,
		})
	}
	return out
}

func readSysUint64(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}
