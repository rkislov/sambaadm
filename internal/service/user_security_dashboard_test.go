package service

import (
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestUserSecurityDashboardClassifiesPasswordAndLockout(t *testing.T) {
	ticks := func(t time.Time) string { return strconv.FormatInt((t.Unix()+11644473600)*10000000, 10) }
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		password, computed, expiry, pwd, lock string
		wantLock                              string
	}{
		{"expiring", "0", ticks(now.Add(5 * 24 * time.Hour)), "123", "0", "clear"},
		{"expired", "0", ticks(now.Add(-time.Hour)), "123", "0", "clear"},
		{"mustChange", "16", "0", "0", ticks(now.Add(-time.Hour)), "locked"},
		{"never", "0", "9223372036854775807", "123", ticks(now.Add(-time.Hour)), "clear"},
		{"unknown", "", "", "123", ticks(now.Add(-time.Hour)), "unknown"},
	} {
		entry := ldap.NewEntry("CN=Alice,DC=example", map[string][]string{
			"sAMAccountName": {"alice"}, "userAccountControl": {"512"},
			"msDS-User-Account-Control-Computed": {tc.computed}, "pwdLastSet": {tc.pwd},
			"msDS-UserPasswordExpiryTimeComputed": {tc.expiry}, "lockoutTime": {tc.lock},
			"badPwdCount": {"7"},
		})
		row := userSecurityRow(entry, now, 14)
		if row.Password != tc.password || row.Lockout != tc.wantLock || row.BadPasswords == nil || *row.BadPasswords != 7 {
			t.Fatalf("unexpected row %+v", row)
		}
		if (row.Revision != "") != (row.Lockout == "locked") {
			t.Fatal("unlock revision available for unconfirmed lockout")
		}
	}
}
