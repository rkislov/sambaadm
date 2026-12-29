package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkstationPolicies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rule")
	_, write, e := usbPolicy(path, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = write(); e != nil {
		t.Fatal(e)
	}
	if _, _, e = usbPolicy(path, true); e == nil {
		t.Fatal("already installed")
	}
	_, del, e := usbPolicy(path, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = del(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = usbPolicy(path, false); e == nil {
		t.Fatal("foreign rule")
	}
	const users = "root:x:0:0::/:/bin/sh\nalice:x:1001:1001::/:/bin/bash"
	for _, tc := range []struct {
		name, members string
		add, ok       bool
	}{
		{"root", "bob", true, false}, {"alice", "bob", true, true}, {"alice", "alice", false, false}, {"alice", "alice,bob", false, true}, {"other", "alice", true, false}, {"-d", "bob", true, false},
	} {
		_, _, e = wheelPlan(t.Context(), []string{"alice", "root", "-d"}, tc.name, tc.add, users, "wheel:x:10:"+tc.members)
		if (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
	}
}
