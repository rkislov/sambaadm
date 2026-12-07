package service

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolveTimeCommand(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "installed-tool")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		installed string
		checks    []string
	}{
		{dfsrForkTool, dfsrForkTool, []string{dfsrForkTool}},
		{dfsrSystemTool, dfsrSystemTool, []string{dfsrSystemTool}},
		{dfsrForkTool, "", []string{dfsrForkTool}},
		{"systemctl", "/usr/bin/systemctl", []string{"/usr/sbin/systemctl", "/usr/bin/systemctl"}},
		{"/tmp/samba-tool-dfsr", "", nil},
		{"../../../tmp/samba-tool-dfsr", "", nil},
		{"/usr/bin/../bin/samba-tool-dfsr", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checked []string
			got := resolveTimeCommand(tc.name, func(path string) (os.FileInfo, error) {
				checked = append(checked, path)
				if path == tc.installed {
					return os.Stat(target)
				}
				return nil, os.ErrNotExist
			})
			if got != tc.installed || !reflect.DeepEqual(checked, tc.checks) {
				t.Fatalf("resolved %q, checked %v; want %q, checked %v", got, checked, tc.installed, tc.checks)
			}
		})
	}
}
