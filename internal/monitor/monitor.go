package monitor

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Snapshot struct {
	CollectedAt time.Time       `json:"collected_at"`
	OS          string          `json:"os"`
	Arch        string          `json:"arch"`
	Load1       float64         `json:"load_1"`
	Load5       float64         `json:"load_5"`
	Load15      float64         `json:"load_15"`
	MemTotalKB  uint64          `json:"mem_total_kb"`
	MemAvailKB  uint64          `json:"mem_available_kb"`
	Services    map[string]bool `json:"services"`
}

// Collect reads Linux /proc metrics directly with zero shell invocations.
func Collect() Snapshot {
	snap := Snapshot{
		CollectedAt: time.Now().UTC(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Services:    map[string]bool{},
	}

	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			snap.Load1, _ = strconv.ParseFloat(fields[0], 64)
			snap.Load5, _ = strconv.ParseFloat(fields[1], 64)
			snap.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				snap.MemTotalKB = val
			case "MemAvailable:":
				snap.MemAvailKB = val
			}
		}
	}

	return snap
}
