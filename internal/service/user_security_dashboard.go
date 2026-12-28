package service

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
)

type UserSecurityRow struct {
	LastLogon     *time.Time `json:"lastLogon,omitempty"`
	Categories    []string   `json:"categories,omitempty"`
	Login         string     `json:"login"`
	Name          string     `json:"name"`
	Enabled       *bool      `json:"enabled"`
	Password      string     `json:"password"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
	DaysLeft      *int       `json:"daysLeft,omitempty"`
	Lockout       string     `json:"lockout"`
	BadPasswords  *int       `json:"badPasswords"`
	BadPasswordAt *time.Time `json:"badPasswordAt,omitempty"`
	LockedAt      *time.Time `json:"lockedAt,omitempty"`
	Revision      string     `json:"revision,omitempty"`
}

type UserSecurityDashboard struct {
	Counts       map[string]int    `json:"counts,omitempty"`
	Computers    []LAPSReview      `json:"computers,omitempty"`
	Warnings     map[string]string `json:"warnings,omitempty"`
	InactiveDays int               `json:"inactiveDays,omitempty"`
	Controller   string            `json:"controller"`
	ObservedAt   time.Time         `json:"observedAt"`
	Days         int               `json:"days"`
	Total        int               `json:"total"`
	Expired      int               `json:"expired"`
	Expiring     int               `json:"expiring"`
	MustChange   int               `json:"mustChange"`
	Locked       int               `json:"locked"`
	Unknown      int               `json:"unknown"`
	Rows         []UserSecurityRow `json:"rows"`
}

func userSecurityRow(entry *ldap.Entry, now time.Time, days int) UserSecurityRow {
	attr := entry.GetAttributeValue
	row := UserSecurityRow{
		Login: attr("sAMAccountName"), Name: attr("displayName"),
		Password: "unknown", Lockout: "unknown",
	}
	uac, ue := strconv.ParseUint(attr("userAccountControl"), 10, 32)
	if ue == nil {
		enabled := uac&2 == 0
		row.Enabled = &enabled
	}
	computed, ce := strconv.ParseUint(attr("msDS-User-Account-Control-Computed"), 10, 32)
	if ce == nil {
		row.Lockout = "clear"
		if computed&16 != 0 {
			row.Lockout = "locked"
			row.Revision = loginRevision(entry)
		}
	}
	pwd, expiry := attr("pwdLastSet"), attr("msDS-UserPasswordExpiryTimeComputed")
	date, hasDate := filetimeDate(expiry)
	if hasDate {
		row.ExpiresAt = &date
		remaining := int(math.Ceil(date.Sub(now).Hours() / 24))
		row.DaysLeft = &remaining
	}
	switch {
	case pwd == "0":
		row.Password = "mustChange"
	case ce == nil && computed&0x800000 != 0:
		row.Password = "expired"
	case expiry == "9223372036854775807" || ue == nil && uac&0x10000 != 0:
		row.Password = "never"
	case hasDate && !date.After(now):
		row.Password = "expired"
	case hasDate && !date.After(now.Add(time.Duration(days)*24*time.Hour)):
		row.Password = "expiring"
	case hasDate:
		row.Password = "valid"
	}
	if count, err := strconv.Atoi(attr("badPwdCount")); err == nil && count >= 0 {
		row.BadPasswords = &count
	}
	if value, ok := filetimeDate(attr("badPasswordTime")); ok {
		row.BadPasswordAt = &value
	}
	if value, ok := filetimeDate(attr("lockoutTime")); ok {
		row.LockedAt = &value
	}
	return row
}

func (s *UserService) SecurityDashboard(ctx context.Context, controller string, days int) (*UserSecurityDashboard, error) {
	return s.domainSecurity(ctx, controller, days, 0, false, false)
}

func (s *UserService) domainSecurity(ctx context.Context, controller string, days, inactive int, admin, includeLAPS bool) (*UserSecurityDashboard, error) {
	if days < 1 || days > 365 {
		return nil, fmt.Errorf("days must be between 1 and 365")
	}
	entries, err := s.ldap.Search(ctx, ldapproto.SearchOptions{
		Filter: "(&(objectCategory=person)(objectClass=user))",
		Attributes: []string{"sAMAccountName", "displayName", "objectGUID", "uSNChanged",
			"userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime",
			"badPwdCount", "badPasswordTime", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "lastLogon", "lastLogonTimestamp", "primaryGroupID"},
	})
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := &UserSecurityDashboard{Controller: controller, ObservedAt: now, Days: days, Rows: []UserSecurityRow{}}
	var admins adminMembership
	if inactive > 0 {
		out.InactiveDays = inactive
		out.Counts = map[string]int{}
		out.Warnings = map[string]string{}
		if admin {
			admins, err = s.adminMembership(ctx)
			if err != nil {
				out.Warnings["admins"] = "Не удалось прочитать состав группы администраторов домена"
			}
			if includeLAPS {
				s.lapsReview(ctx, out)
			}
		}
	}
	for _, entry := range entries {
		row := userSecurityRow(entry, now, days)
		if row.Login == "" {
			continue
		}
		out.Total++
		active := row.Enabled == nil || *row.Enabled
		if inactive > 0 && row.Enabled == nil {
			active = false
		}
		issue := false
		if active {
			switch row.Password {
			case "expired":
				out.Expired++
				issue = true
			case "expiring":
				out.Expiring++
				issue = true
			case "mustChange":
				out.MustChange++
				issue = true
			}
		}
		if row.Lockout == "locked" {
			out.Locked++
			issue = true
		}
		if active && (row.Password == "unknown" || row.Lockout == "unknown" || row.Enabled == nil) {
			out.Unknown++
			issue = true
		}
		if inactive > 0 {
			row.classify(entry, now, inactive, admins)
			for _, key := range row.Categories {
				out.Counts[key]++
			}
		}
		if issue || inactive > 0 {
			out.Rows = append(out.Rows, row)
		}
	}
	if inactive > 0 {
		out.Unknown = out.Counts["unknown"]
	}
	sort.Slice(out.Rows, func(i, j int) bool { return out.Rows[i].Login < out.Rows[j].Login })
	return out, nil
}
