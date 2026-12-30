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

func TestWorkstationUSBExceptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rule")
	for _, v := range []string{"abcd", "ffff:11x1", "ffff:1111,", "ffff:1111\\n"} {
		if usbRules(v) != "" {
			t.Fatal(v)
		}
	}
	_, apply, err := usbPolicyWithExceptions(path, true, "1234:ABcd,0001:0002")
	if err != nil || apply() != nil {
		t.Fatal(err)
	}
	b, e := os.ReadFile(path)
	if e != nil || string(b) != usbRules("0001:0002,1234:abcd") {
		t.Fatal(string(b), e)
	}
	_, restore, e := usbPolicy(path, false)
	if e != nil || restore() != nil {
		t.Fatal(e)
	}
}
func TestAssessmentMembershipPaths(t *testing.T) {
	groups := []UserGroup{{DN: "a", Name: "A", Primary: true}, {DN: "b", Name: "B", Nested: true}, {DN: "c", Name: "C", Nested: true}, {DN: "d", Name: "D", Nested: true}}
	membershipPaths(groups, map[string][]string{"a": {"B"}, "b": {"a", "c"}, "c": {"b"}})
	if groups[2].Path != "A → B → C" || groups[3].Path != "" {
		t.Fatal(groups)
	}
}
