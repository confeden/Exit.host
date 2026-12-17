//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryUse(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		current, limit string
		percent        int64
		valid          bool
	}{
		{"304\n", "380\n", 80, true}, {"19", "380", 5, true}, {"400", "380", 100, true},
		{"unknown", "380", 0, false}, {"200", "max", 0, false}, {"-1", "380", 0, false}, {"0", "0", 0, false},
	} {
		for name, value := range map[string]string{"memory.current": tc.current, "memory.max": tc.limit} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if use, ok := memoryUse(dir); ok != tc.valid || use != tc.percent {
			t.Errorf("%+v => %d %v", tc, use, ok)
		}
	}
}
