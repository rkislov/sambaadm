package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAssessmentCoverage(t *testing.T) {
	a := Assessment{}
	a.Add(Finding{Weight: 30, Unknown: true})
	a.Add(Finding{Weight: 30, Objects: []string{"one", "two"}})
	a.Add(Finding{Weight: 40})
	if a.Possible != 100 || a.Checked != 70 || a.Score != 57 {
		t.Fatal(a)
	}
}
func TestFleetPolicyManifest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "example.test", "Policies")
	if e := os.MkdirAll(p, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(p, "a"), []byte("file"), 0600); e != nil {
		t.Fatal(e)
	}
	m, e := policyManifest(t.Context(), dir)
	if e != nil || len(m["example.test/Policies/a"]) != 64 {
		t.Fatal(m, e)
	}
	if e = os.Symlink("/etc/passwd", filepath.Join(p, "b")); e != nil {
		t.Fatal(e)
	}
	if _, e = policyManifest(t.Context(), dir); e == nil {
		t.Fatal("symlink accepted")
	}
	if _, _, e = fleetFile(FleetInput{Action: "repository", Value: "p11\nother"}); e == nil {
		t.Fatal("arbitrary repository accepted")
	}
}
func TestIntegrationAssessment(t *testing.T) {
	s, cfg := integrationServices(t, false)
	report, e := s.Users.Assess(t.Context(), "dc1.sambaadm.test", []string{"Legacy"})
	if e != nil || report.Possible != 76 {
		t.Fatal(e, report, cfg.BaseDN)
	}
	groups, e := s.Users.AllMemberships(t.Context(), "Administrator")
	if e != nil || len(groups) == 0 {
		t.Fatal(e, groups)
	}
}
