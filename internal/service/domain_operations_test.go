package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/config"
)

func TestDomainSecurityClassification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ticks := func(days int) string {
		return strconv.FormatInt((now.AddDate(0, 0, days).Unix()+11644473600)*10000000, 10)
	}
	for _, test := range []struct {
		local, replicated string
		enabled           bool
		want              []string
	}{
		{ticks(-91), ticks(-130), true, []string{"total", "admins", "locked", "never", "inactive"}},
		{ticks(-10), ticks(-130), true, []string{"total", "admins", "locked", "never"}},
		{"", "0", true, []string{"total", "admins", "locked", "never", "noLogin"}},
		{"bad", "", true, []string{"total", "admins", "locked", "never", "unknown"}},
		{"", "", false, []string{"total", "admins", "locked", "disabled"}},
	} {
		e := ldap.NewEntry("CN=A", map[string][]string{"lastLogon": {test.local}, "lastLogonTimestamp": {test.replicated}, "primaryGroupID": {"512"}})
		r := UserSecurityRow{Enabled: &test.enabled, Password: "never", Lockout: "locked"}
		r.classify(e, now, 90, adminMembership{primary: map[string]bool{"512": true}})
		if !slices.Equal(r.Categories, test.want) {
			t.Fatalf("%v != %v", r.Categories, test.want)
		}
	}
	pc := ldap.NewEntry("CN=PC", map[string][]string{lapsModes[0].expiry: {ticks(-3)}, lapsModes[1].expiry: {ticks(2)}})
	if _, flagged := reviewLAPS(pc, lapsModes, now); flagged {
		t.Fatal("valid secondary LAPS ignored")
	}
	if r, flagged := reviewLAPS(pc, lapsModes[:1], now); !flagged || r.State != "expired" {
		t.Fatal(r)
	}
}

func TestRecordedProfileIdentityAndReadback(t *testing.T) {
	entry := func(id string, department ...string) *ldap.Entry {
		return ldap.NewEntry("CN=a", map[string][]string{"objectGUID": {id}, "department": department})
	}
	id := "1234567890123456"
	before := entry(id, "A")
	d := DirectoryDelta{GUID: changeGUID(before)}
	d.record(before, "department", "B")
	if !d.matches(entry(id, "B")) || d.matches(entry(id, "C")) || d.matches(entry("6543210987654321", "B")) || d.matches(entry(id, "B", "C")) {
		t.Fatal("invalid restore preconditions")
	}
	if d.Changes[0].Before != "A" {
		t.Fatal(d)
	}
	d.record(entry(id, "B", "C"), "department", "new")
	if !d.Partial || d.matches(entry(id, "B")) {
		t.Fatal("partial snapshot is not reversible")
	}
}

func TestFleetRejectsUnplannedAndUnlistedChanges(t *testing.T) {
	for _, in := range []FleetInput{
		{Action: "package", Target: "-o=bad"},
		{Action: "service", Target: "sshd.service", Value: "stop"},
		{Action: "service", Target: "cups.service", Value: "mask"},
		{Action: "ssh", Value: "-----BEGIN PRIVATE KEY-----"},
		{Action: "ca", Value: "not a certificate"},
		{Action: "banner", Value: "\x1b[2J"},
	} {
		if _, err := runFleet(context.Background(), &config.Config{}, "fleet.apply", in); err == nil {
			t.Fatalf("accepted %v", in)
		}
	}
	if _, _, e := fleetFile(FleetInput{Action: "ssh", Value: strings.Repeat("x", 100)}); e == nil {
		t.Fatal("invalid key accepted")
	}
}

func BenchmarkDomainSecurity10000(b *testing.B) {
	entry := ldap.NewEntry("CN=alice", map[string][]string{"userAccountControl": {"512"}, "msDS-User-Account-Control-Computed": {"0"}, "pwdLastSet": {"0"}, "sAMAccountName": {"alice"}})
	now := time.Now()
	for b.Loop() {
		for range 10000 {
			row := userSecurityRow(entry, now, 14)
			row.classify(entry, now, 90, adminMembership{})
		}
	}
}

// For disposable ALT containers only. Never reuse an existing managed directory.
func TestFleetALTContainer(t *testing.T) {
	if os.Getenv("SAMBAADM_FLEET_ALT_CONTAINER") != "1" {
		t.Skip("requires disposable ALT container")
	}
	if err := os.Mkdir(fleetDir, 0755); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(fleetDir)
	defer os.Remove(fleetDir + "/issue")
	ctx := context.Background()
	cfg := &config.Config{}
	cfg.Helper.Node = "test.example.org"
	inventory, err := runFleet(ctx, cfg, "fleet.inventory", FleetInput{})
	if err != nil || len(inventory.Packages) == 0 || inventory.RAM == 0 {
		t.Fatal(err, inventory.OS, len(inventory.Packages))
	}
	t.Log(inventory.OS, "packages", len(inventory.Packages))
	if inventory.Memory == "" || inventory.Load == "" || len(inventory.Admins) == 0 {
		t.Fatal("missing host inventory")
	}
	defer os.Remove(fleetDir + "/profile.conf")
	profile := FleetInput{Action: "profile", Value: "site=lab"}
	proposed, err := runFleet(ctx, cfg, "fleet.plan", profile)
	if err != nil {
		t.Fatal(err)
	}
	profile.Revision = proposed.Revision
	if _, err = runFleet(ctx, cfg, "fleet.apply", profile); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(fleetDir + "/profile.conf"); err != nil || string(data) != "site=lab" {
		t.Fatal("profile not installed")
	}

	in := FleetInput{Action: "banner", Value: "ALT test"}
	plan, err := runFleet(ctx, cfg, "fleet.plan", in)
	if err != nil {
		t.Fatal(err)
	}
	in.Revision = "stale"
	if _, err = runFleet(ctx, cfg, "fleet.apply", in); err == nil {
		t.Fatal("stale plan")
	}
	in.Revision = plan.Revision
	if _, err = runFleet(ctx, cfg, "fleet.apply", in); err != nil {
		t.Fatal(err)
	}
	if data, e := os.ReadFile(fleetDir + "/issue"); e != nil || string(data) != "ALT test\n" {
		t.Fatal(e, string(data))
	}
	if _, err = runFleet(ctx, cfg, "fleet.apply", in); err == nil {
		t.Fatal("replayed changed plan")
	}
}

func TestIntegrationDomainSecurityHistory(t *testing.T) {
	s, _ := integrationServices(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	login := "sec" + strconv.FormatInt(time.Now().UnixNano(), 36)
	user, e := s.Users.Create(ctx, CreateUserInput{Login: login}, "integration", "")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if err := s.Users.Delete(context.Background(), login, "integration", ""); err != nil {
			t.Error(err)
		}
	})
	report, e := s.Users.DomainSecurity(ctx, "dc1", 14, 90, true)
	if e != nil {
		t.Fatal(e)
	}
	if report.Counts["admins"] < 1 || report.Counts["total"] != len(report.Rows) || report.Counts["disabled"] < 1 {
		t.Fatal(report.Counts, report.Warnings)
	}
	var admin bool
	for _, row := range report.Rows {
		if strings.EqualFold(row.Login, "Administrator") && slices.Contains(row.Categories, "admins") {
			admin = true
		}
	}
	if !admin {
		t.Fatal("administrator missing from domain admins")
	}
	reader, e := s.Users.DomainSecurity(ctx, "dc1", 14, 90, false)
	if e != nil || reader.Counts["admins"] != 0 || len(reader.Computers) != 0 {
		t.Fatal("reader scope", e)
	}
	department := "Отдел сопровождения"
	updated, e := s.Users.Update(ctx, login, UpdateUserInput{Revision: user.Revision, Department: &department}, "integration", "")
	if e != nil {
		t.Fatal(e)
	}
	events, e := s.Users.audit.Recent(20)
	if e != nil {
		t.Fatal(e)
	}
	var change DirectoryDelta
	for _, event := range events {
		if event.Action == "user.update" && event.Target == user.DN {
			b, _ := json.Marshal(event.Details)
			if e = json.Unmarshal(b, &change); e != nil {
				t.Fatal(e)
			}
		}
	}
	if change.Revision != updated.Revision || len(change.Changes) != 1 || change.Changes[0].After != department {
		t.Fatal(change)
	}
	if e = s.Users.RestoreProfile(ctx, user.DN, change, "integration", ""); e != nil {
		t.Fatal(e)
	}
	current, e := s.Users.Show(ctx, login)
	if e != nil || current.Department != "" {
		t.Fatal(current, e)
	}
	if err := s.Users.RestoreProfile(ctx, user.DN, change, "integration", ""); !errors.Is(err, ErrUserConflict) {
		t.Fatalf("replayed restore: %v", err)
	}
}
