package service

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldaproto "sambaadm/internal/ldap"
)

func (s *UserService) DomainSecurity(ctx context.Context, dc string, days, inactive int, admin bool) (*UserSecurityDashboard, error) {
	if inactive < 1 || inactive > 3650 {
		return nil, fmt.Errorf("invalid inactivity interval")
	}
	return s.domainSecurity(ctx, dc, days, inactive, admin, admin)
}

// MonitorAccounts needs account and group state only. Avoid reading computer
// objects and checking the LAPS schema on every scheduled poll.
func (s *UserService) MonitorAccounts(ctx context.Context, dc string) (*UserSecurityDashboard, error) {
	return s.domainSecurity(ctx, dc, 14, 90, true, false)
}

type adminMembership struct {
	users, primary map[string]bool
}

// Resolve RID 512 within this domain, independent of the group's localized name.
// LDAP's matching-rule-in-chain omits primary group links, including nested groups.
func (s *UserService) adminMembership(ctx context.Context) (adminMembership, error) {
	var m adminMembership
	domain, err := s.ldap.SearchOne(ctx, ldaproto.SearchOptions{BaseDN: s.ldap.BaseDN(), Scope: ldaproto.ScopeBase(), Filter: "(objectClass=domainDNS)", Attributes: []string{"objectSid"}})
	if err != nil {
		return m, err
	}
	sid := append([]byte(nil), domain.GetEqualFoldRawAttributeValue("objectSid")...)
	if len(sid) < 12 || len(sid) != 8+4*int(sid[1]) {
		return m, fmt.Errorf("invalid domain SID")
	}
	prefix := sidString(sid) + "-"
	sid[1]++
	sid = binary.LittleEndian.AppendUint32(sid, 512)
	group, err := s.ldap.SearchOne(ctx, ldaproto.SearchOptions{Filter: "(&(objectClass=group)(objectSid=" + ldap.EscapeFilter(string(sid)) + "))", Attributes: []string{"objectSid"}})
	if err != nil {
		return m, err
	}
	entries, err := s.ldap.Search(ctx, ldaproto.SearchOptions{Filter: "(memberOf:" + groupChain + ":=" + ldap.EscapeFilter(group.DN) + ")", Attributes: []string{"objectSid", "objectClass"}})
	if err != nil {
		return m, err
	}
	m = adminMembership{map[string]bool{}, map[string]bool{"512": true}}
	for _, entry := range entries {
		m.users[strings.ToLower(entry.DN)] = true
		for _, class := range entry.GetEqualFoldAttributeValues("objectClass") {
			if strings.EqualFold(class, "group") {
				id := sidString(entry.GetEqualFoldRawAttributeValue("objectSid"))
				if strings.HasPrefix(id, prefix) {
					m.primary[strings.TrimPrefix(id, prefix)] = true
				}
			}
		}
	}
	return m, nil
}

func (row *UserSecurityRow) classify(e *ldap.Entry, now time.Time, inactive int, m adminMembership) {
	add := func(key string) { row.Categories = append(row.Categories, key) }
	add("total")
	if m.users[strings.ToLower(e.DN)] || m.primary[e.GetEqualFoldAttributeValue("primaryGroupID")] {
		add("admins")
	}
	if row.Lockout == "locked" {
		add("locked")
	}
	invalid := false
	for _, attr := range []string{"lastLogonTimestamp", "lastLogon"} {
		raw := e.GetEqualFoldAttributeValue(attr)
		if raw == "" || raw == "0" {
			continue
		}
		value, ok := filetimeDate(raw)
		if !ok || value.After(now.Add(5*time.Minute)) {
			invalid = true
			continue
		}
		if row.LastLogon == nil || value.After(*row.LastLogon) {
			row.LastLogon = &value
		}
	}
	if row.Enabled == nil {
		add("unknown")
		return
	}
	if !*row.Enabled {
		add("disabled")
		return
	}
	switch row.Password {
	case "expired", "expiring", "mustChange", "never":
		add(row.Password)
	}
	if row.Password == "unknown" || row.Lockout == "unknown" || invalid {
		add("unknown")
	}
	if invalid {
		return
	}
	if row.LastLogon == nil {
		add("noLogin")
	} else if row.LastLogon.Before(now.AddDate(0, 0, -inactive)) {
		add("inactive")
	}
}

type LAPSReview struct {
	Name    string     `json:"name"`
	DNS     string     `json:"dns"`
	State   string     `json:"state"`
	Expired *time.Time `json:"expired,omitempty"`
}

func reviewLAPS(e *ldap.Entry, modes []LAPSMode, now time.Time) (LAPSReview, bool) {
	row := LAPSReview{Name: e.GetEqualFoldAttributeValue("sAMAccountName"), DNS: e.GetEqualFoldAttributeValue("dNSHostName"), State: "missing"}
	for _, mode := range modes {
		raw := e.GetEqualFoldAttributeValue(mode.expiry)
		if raw == "0" {
			row.State = "pending"
			continue
		}
		if raw == "" {
			continue
		}
		t, ok := filetimeDate(raw)
		if !ok {
			row.State = "unknown"
			continue
		}
		if t.After(now) {
			return row, false
		}
		if row.Expired == nil || t.After(*row.Expired) {
			row.Expired = &t
		}
		if row.State == "missing" {
			row.State = "expired"
		}
	}
	return row, true
}
func (s *UserService) lapsReview(ctx context.Context, out *UserSecurityDashboard) {
	modes, err := NewLAPSService(s.ldap, s.audit).Schema(ctx)
	if err != nil {
		out.Warnings["laps"] = "Не удалось проверить схему LAPS"
		return
	}
	if len(modes) == 0 {
		out.Warnings["laps"] = "Расширение LAPS не найдено в схеме"
		return
	}
	attrs := []string{"sAMAccountName", "dNSHostName"}
	for _, m := range modes {
		attrs = append(attrs, m.expiry)
	}
	entries, err := s.ldap.Search(ctx, ldaproto.SearchOptions{Filter: "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=4096)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(primaryGroupID=521)))", Attributes: attrs})
	if err != nil {
		out.Warnings["laps"] = "Не удалось прочитать сроки LAPS"
		return
	}
	for _, entry := range entries {
		if row, review := reviewLAPS(entry, modes, out.ObservedAt); review {
			out.Computers = append(out.Computers, row)
		}
	}
	out.Counts["laps"] = len(out.Computers)
}
