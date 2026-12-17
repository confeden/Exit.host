//go:build linux

package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"exit.host/pilot/gateway"
)

// Values come from the service's own cgroup and descriptor table. No
// system-wide utilization, destination or socket details are recorded.
func memoryUse(dir string) (int64, bool) {
	if dir == "" {
		return 0, false
	}
	read := func(name string) (int64, error) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return 0, err
		}
		return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	maximum, err := read("memory.max")
	if err != nil || maximum <= 0 {
		return 0, false
	}
	current, err := read("memory.current")
	if err != nil || current < 0 {
		return 0, false
	}
	return int64(100 * min(1.0, float64(current)/float64(maximum))), true
}

func serviceGroup() string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if name, ok := strings.CutPrefix(line, "0::/"); ok {
				return filepath.Join("/sys/fs/cgroup", filepath.Clean("/"+name))
			}
		}
	}
	return ""
}

func monitorResources(ctx context.Context, c *gateway.Community) {
	group := serviceGroup()
	var descriptors syscall.Rlimit
	fdOK := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &descriptors) == nil && descriptors.Cur > 0
	var lastMemory, lastFD int64
	var missing, high bool
	sample := func() {
		memory, ok := memoryUse(group)
		if ok && group != "" {
			lastMemory = memory
		}
		files, err := os.ReadDir("/proc/self/fd")
		if fdOK && err == nil {
			lastFD = int64(uint64(len(files)) * 100 / descriptors.Cur)
		}
		incomplete := !ok || group == "" || err != nil || !fdOK
		if incomplete != missing {
			log.Printf("Resource sampling incomplete: %t", incomplete)
			missing = incomplete
		}
		use := max(lastMemory, lastFD)
		c.SetResourceUse(use)
		if (use >= 80) != high {
			high = use >= 80
			log.Printf("Resource pressure: %t", high)
		}
	}
	sample()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
}
