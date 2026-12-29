package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkstationManagedHome(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	req := HomeRequest{"alice", "join", strings.Repeat("a", 32)}
	change := func(want bool) {
		t.Helper()
		if _, e := homeChange(dir, req, uid, gid); (e == nil) != want {
			t.Fatalf("%v %v", req, e)
		}
	}
	change(true)
	change(false)
	if e := os.WriteFile(filepath.Join(dir, "alice", "data"), []byte("preserved"), 0600); e != nil {
		t.Fatal(e)
	}
	req.Action = "offboard"
	change(true)
	change(false)
	if data, e := os.ReadFile(filepath.Join(dir, ".archive", "alice-"+req.ID, "data")); e != nil || string(data) != "preserved" {
		t.Fatal(e)
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(dir, "alice")); e != nil {
		t.Fatal(e)
	}
	change(false)
	req.Action = "join"
	change(false)
	req.Login = "../test"
	change(false)
	if _, _, e := homeIdentity("alice:x:1111:1111::/:/bin/bash", "TEST\\alice"); e == nil {
		t.Fatal("unqualified login")
	}
}
