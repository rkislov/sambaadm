package service

import (
	"context"
	"encoding/hex"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/audit"
)

type FieldChange struct{ Field, Before, After string }
type DirectoryDelta struct {
	Login, GUID, Revision string
	Changes               []FieldChange
	Partial               bool
}

func changeGUID(e *ldap.Entry) string {
	id := e.GetEqualFoldRawAttributeValue("objectGUID")
	if len(id) != 16 {
		return ""
	}
	return hex.EncodeToString(id)
}

func (d *DirectoryDelta) record(e *ldap.Entry, name, value string) {
	old := e.GetEqualFoldAttributeValues(name)
	if len(old) > 1 {
		d.Partial = true
		return
	}
	before := e.GetEqualFoldAttributeValue(name)
	if before != value {
		d.Changes = append(d.Changes, FieldChange{name, before, value})
	}
}

func (d DirectoryDelta) matches(e *ldap.Entry) bool {
	if d.Partial || d.GUID == "" || d.GUID != changeGUID(e) || len(d.Changes) == 0 {
		return false
	}
	for _, c := range d.Changes {
		if len(e.GetEqualFoldAttributeValues(c.Field)) > 1 || e.GetEqualFoldAttributeValue(c.Field) != c.After {
			return false
		}
	}
	return true
}

func logDelta(l *audit.Logger, actor, action, target, ip string, d DirectoryDelta) {
	l.Log(audit.Event{Actor: actor, Action: action, Target: target, IP: ip, Result: "success", Details: d})
}

func logMembership(l *audit.Logger, actor, group, member, ip string, remove bool) {
	action := "group.add-member"
	change := FieldChange{"member", "", member}
	if remove {
		action = "group.remove-member"
		change.Before, change.After = member, ""
	}
	logDelta(l, actor, action, group, ip, DirectoryDelta{Changes: []FieldChange{change}})
}

// RestoreProfile only accepts a delta from the server's own audit journal.
// Update repeats the revision check and uses an LDAP assertion at write time.
func (s *UserService) RestoreProfile(ctx context.Context, dn string, d DirectoryDelta, actor, ip string) error {
	e, err := s.findByLogin(ctx, d.Login)
	if err != nil {
		return err
	}
	if e.DN != dn || d.Revision == "" || d.Revision != e.GetEqualFoldAttributeValue("uSNChanged") || !d.matches(e) {
		return ErrUserConflict
	}
	in := UpdateUserInput{expectedGUID: d.GUID, expectedDN: dn, Revision: d.Revision, Attributes: map[string]string{}}
	for _, c := range d.Changes {
		switch c.Field {
		case "displayName":
			in.DisplayName = &c.Before
		case "mail":
			in.Mail = &c.Before
		case "description":
			in.Description = &c.Before
		case "givenName":
			in.GivenName = &c.Before
		case "sn":
			in.Surname = &c.Before
		case "telephoneNumber":
			in.Telephone = &c.Before
		case "department":
			in.Department = &c.Before
		case "title":
			in.Title = &c.Before
		default:
			in.Attributes[c.Field] = c.Before // Update checks the editable allowlist.
		}
	}
	_, err = s.Update(ctx, d.Login, in, actor, ip)
	return err
}
