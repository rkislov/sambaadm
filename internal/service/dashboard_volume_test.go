package service

import (
	"fmt"
	"github.com/go-ldap/ldap/v3"
	"os"
	"testing"
	"time"
)

func TestUserSecurityDashboardVolume(t *testing.T) {
	if os.Getenv("SAMBAADM_REPORT_LOAD") != "1" {
		t.Skip("opt-in volume test")
	}
	now := time.Now()
	rows := make([]UserSecurityRow, 100000)
	locked := 0
	for i := range rows {
		name := fmt.Sprintf("user%06d", i)
		status := "0"
		if i%10 == 0 {
			status = "16"
		}
		entry := ldap.NewEntry("cn="+name+",dc=example,dc=org", map[string][]string{"sAMAccountName": {name}, "userAccountControl": {"512"}, "msDS-User-Account-Control-Computed": {status}})
		rows[i] = userSecurityRow(entry, now, 7)
		if rows[i].Lockout == "locked" {
			locked++
		}
	}
	if locked != 10000 || rows[99999].Login != "user099999" {
		t.Fatal(locked)
	}
	t.Log("100000 synthetic users classified in", time.Since(now))
}
