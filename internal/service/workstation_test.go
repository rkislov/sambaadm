package service

import (
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/config"
)

func TestWorkstationRestrictions(t *testing.T) {
	cfg := &config.Config{}
	for _, target := range FleetOptions()["station"] {
		if _, e := runFleet(t.Context(), cfg, "fleet.plan", FleetInput{Action: "station", Target: target}); e == nil {
			t.Fatal(target)
		}
	}
	cfg.Helper.Workstation = true
	if _, e := runFleet(t.Context(), cfg, "fleet.apply", FleetInput{Action: "station", Target: "custom"}); e == nil {
		t.Fatal("unexpected target")
	}
	if _, e := new(Services).HelperDispatch(t.Context(), cfg, "samba.audit.apply", nil); e == nil {
		t.Fatal("domain method allowed")
	}
}
func BenchmarkSecurity100k(b *testing.B) {
	entries := make([]*ldap.Entry, 100000)
	for i := range entries {
		name := "test" + strconv.Itoa(i)
		flags := "0"
		if i%20 == 0 {
			flags = "16"
		}
		entries[i] = ldap.NewEntry("CN="+name+",DC=example,DC=org", map[string][]string{
			"sAMAccountName": {name}, "userAccountControl": {"512"},
			"msDS-User-Account-Control-Computed": {flags}, "badPwdCount": {strconv.Itoa(i % 7)},
			"pwdLastSet": {"1"}, "msDS-UserPasswordExpiryTimeComputed": {"9223372036854775807"},
		})
	}
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		rows := make([]UserSecurityRow, 100000)
		for i := range rows {
			rows[i] = userSecurityRow(entries[i], now, 14)
		}
		if rows[len(rows)-1].Password != "never" || rows[0].Lockout != "locked" || rows[99999].Login != "test99999" {
			b.Fatal("unexpected password state")
		}
	}
}

func TestWorkstationLoginCalls(t *testing.T) {
	for input, method := range map[string]string{"lock": "LockSessions", "reboot": "Reboot", "poweroff": "PowerOff"} {
		got, args, e := stationLoginCall(input)
		if e != nil || got != "org.freedesktop.login1.Manager."+method || input == "lock" && len(args) != 0 || input != "lock" && (len(args) != 1 || args[0] != false) {
			t.Fatalf("%s: %s %v %v", input, got, args, e)
		}
	}
	if _, _, e := stationLoginCall("custom"); e == nil {
		t.Fatal("unexpected method")
	}
}
func TestWorkstationJournal(t *testing.T) {
	if s := filterJournal("SSSD ready\nsssd Password=secret\nsssd token=123\nother", "sssd"); s != "SSSD ready" {
		t.Fatal(s)
	}
	cfg := &config.Config{}
	if _, e := runFleet(t.Context(), cfg, "fleet.journal", FleetInput{Target: "sssd.service"}); e == nil {
		t.Fatal("workstation flag")
	}
	cfg.Helper.Workstation = true
	if _, e := runFleet(t.Context(), cfg, "fleet.journal", FleetInput{Target: "other.service"}); e == nil {
		t.Fatal("unit not allowed")
	}
}
