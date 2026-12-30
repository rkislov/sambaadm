package web

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/auth"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type accessRequest struct {
	ID, Revision, UserID, Login, DN, Group, GroupID, Reason, Status, By string
	Days                                                                int
	At, Until                                                           time.Time
	Review                                                              bool
}
type accessInput struct {
	Action, ID, Revision, Group, Reason, Code string
	Days                                      int
}

func equalAccessDN(a, b string) bool {
	x, e := ldap.ParseDN(a)
	y, f := ldap.ParseDN(b)
	return e == nil && f == nil && len(x.RDNs) > 0 && x.EqualFold(y)
}
func hasDN(list []string, dn string) bool {
	for _, v := range list {
		if equalAccessDN(v, dn) {
			return true
		}
	}
	return false
}
func (s *Server) accessAllowed(group string) bool {
	c := s.cfg.Auth
	if len(c.Roles.Admins) == 0 || !hasDN(c.AccessGroups, group) || hasDN(c.Roles.Admins, group) || hasDN(c.Roles.Helpdesk, group) || hasDN(c.Roles.Observers, group) || hasDN(s.cfg.Server.CriticalGroups, group) {
		return false
	}
	for _, d := range c.Delegations {
		if equalAccessDN(group, d.Group) {
			return false
		}
	}
	return true
}
func (s *Server) canReview(user string, roles []string, admin bool, q accessRequest) bool {
	if user == "" || strings.EqualFold(user, q.UserID) {
		return false
	}
	if admin {
		return true
	}
	dn, err := ldap.ParseDN(q.DN)
	if err != nil {
		return false
	}
	for _, d := range s.cfg.Auth.Delegations {
		ou, e := ldap.ParseDN(d.OU)
		if e == nil && len(ou.RDNs) > 0 && ou.AncestorOfFold(dn) && hasDN(roles, d.Group) {
			return true
		}
	}
	return false
}
func (s *Server) accessTarget(ctx context.Context, q *accessRequest, grant bool) (bool, error) {
	// A grant is scoped to the approved OU. A scheduled revocation must also
	// follow moves, using both original GUIDs rather than a recycled DN.
	if !grant {
		current := func(id, kind string) (string, error) {
			filter, e := service.IdentityFilter(id)
			if e != nil {
				return "", e
			}
			row, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{Filter: "(&(objectClass=" + kind + ")" + filter + ")", Attributes: []string{"objectGUID"}})
			if e != nil || hex.EncodeToString(row.GetRawAttributeValue("objectGUID")) != id {
				return "", errOperation
			}
			return row.DN, nil
		}
		user, e := current(q.UserID, "user")
		if e != nil {
			return false, e
		}
		group, e := current(q.GroupID, "group")
		if e != nil {
			return false, e
		}
		q.DN = user
		q.Group = group
	}
	// Re-read both objects even for an automated revocation. A disabled account must still lose the grant.
	u, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: q.DN, Scope: ldapproto.ScopeBase(), Filter: "(&(objectClass=user)(!(objectClass=computer)))", Attributes: []string{"objectGUID"}})
	if e != nil || len(q.UserID) != 32 || hex.EncodeToString(u.GetRawAttributeValue("objectGUID")) != q.UserID {
		return false, errOperation
	}
	g, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: q.Group, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=group)", Attributes: []string{"objectGUID", "member", "adminCount", "memberOf", "isCriticalSystemObject"}})
	if e != nil {
		return false, errOperation
	}
	id := hex.EncodeToString(g.GetRawAttributeValue("objectGUID"))
	if len(id) != 32 || q.GroupID != "" && id != q.GroupID {
		return false, errOperation
	}
	if grant && (!s.accessAllowed(q.Group) || g.GetAttributeValue("adminCount") == "1" || strings.EqualFold(g.GetAttributeValue("isCriticalSystemObject"), "TRUE") || len(g.GetAttributeValues("memberOf")) > 0) {
		return false, errOperation
	}
	for _, a := range g.Attributes {
		if strings.Contains(strings.ToLower(a.Name), ";range=") {
			return false, errOperation
		}
	}
	q.GroupID = id
	return hasDN(g.GetAttributeValues("member"), q.DN), nil
}
func saveRequest(ctx context.Context, db *opsdb.Store, q *accessRequest) error {
	q.At = time.Now().UTC()
	stamp := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if q.Status == "active" {
		stamp = q.Until
	}
	if q.Status == "revoking" {
		stamp = q.At.Add(2 * time.Minute)
	}
	rev, e := db.Put(ctx, "access", q.ID, q.Revision, stamp, *q)
	if e != nil {
		return e
	}
	q.Revision = rev
	return logRecord(ctx, db, "accessHistory", *q)
}
func (s *Server) changeAccess(ctx context.Context, db *opsdb.Store, q accessRequest, action, by, ip string) error {
	q.By = by
	if action == "reject" && (q.Status == "pending" || q.Status == "review" || q.Status == "applying" && time.Since(q.At) > 5*time.Minute) {
		q.Status = "rejected"
		return saveRequest(ctx, db, &q)
	}
	grant := action == "approve"
	if grant && q.Status != "pending" || !grant && (action != "revoke" || q.Status != "active" && q.Status != "revoking") {
		return errOperation
	}
	if grant {
		u, e := s.svcs.Users.SelfEntry(ctx, q.UserID)
		if e != nil || !equalAccessDN(u.DN, q.DN) {
			return errOperation
		}
		q.Status = "applying"
		if q.Until.IsZero() {
			q.Until = time.Now().UTC().Add(time.Duration(q.Days) * 24 * time.Hour)
		} else if q.Days != 0 || !q.Until.After(time.Now()) || time.Until(q.Until) > 90*24*time.Hour {
			return errOperation
		}
	} else {
		q.Status = "revoking"
	}
	if e := saveRequest(ctx, db, &q); e != nil {
		return e
	}
	present, e := s.accessTarget(ctx, &q, grant)
	if e == nil {
		if grant {
			if present {
				e = errOperation
			} else {
				e = s.ldap.AddAttrValues(ctx, q.Group, "member", q.DN)
			}
		} else if present {
			e = s.ldap.DeleteAttrValues(ctx, q.Group, "member", q.DN)
		}
	}
	if s.audit != nil {
		if e == nil {
			s.audit.Success(by, "access."+action, q.ID, ip)
		} else {
			s.audit.Failure(by, "access."+action, q.ID, ip, errOperation)
		}
	}
	if grant {
		q.Status = "active"
		if e != nil {
			q.Status = "review"
		}
	} else if e == nil {
		q.Status = "revoked"
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := saveRequest(finish, db, &q); err != nil {
		return err
	}
	if e != nil {
		return errOperation
	}
	return nil
}
func (s *Server) expireAccess(ctx context.Context, db *opsdb.Store, now time.Time) {
	rows, e := db.List(ctx, "access", time.Time{}, now, 50)
	if e != nil {
		return
	}
	for _, row := range rows {
		var q accessRequest
		if json.Unmarshal(row.Data, &q) != nil || (q.Status != "revoking" && q.Until.After(now)) {
			continue
		}
		q.Revision = row.Revision
		_ = s.changeAccess(ctx, db, q, "revoke", "scheduler", "")
	}
}

func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request) {
	if !s.selfReady(w, r) {
		return
	}
	ctx := r.Context()
	a := employeeActor(r)
	fail := func() {
		writeJSON(w, 409, map[string]string{"error": "Проверьте права, состав группы и состояние заявки"})
	}
	u, e := s.svcs.Users.SelfEntry(ctx, a.ID)
	if e != nil {
		fail()
		return
	}
	groups := u.GetAttributeValues("memberOf")
	admin := auth.CanAdmin(sessionFrom(r).Role) && len(s.cfg.Auth.Roles.Admins) > 0 && auth.CanAdmin(auth.NewRBAC(s.cfg.Auth.Roles).Resolve(groups))
	db, e := s.db(ctx)
	if e != nil {
		fail()
		return
	}
	if r.Method == "GET" {
		var reports map[string]bool
		if !admin && s.cfg.Auth.ManagerApproval && len(s.cfg.Auth.Delegations) > 0 {
			rows, e := s.ldap.Search(ctx, ldapproto.SearchOptions{Filter: "(&(objectCategory=person)(objectClass=user)(manager=" + ldap.EscapeFilter(u.DN) + "))", Attributes: []string{"objectGUID"}})
			if e != nil {
				fail()
				return
			}
			reports = map[string]bool{}
			for _, person := range rows {
				if id := person.GetRawAttributeValue("objectGUID"); len(id) == 16 {
					reports[hex.EncodeToString(id)] = true
				}
			}
		}
		var choices []string
		for _, g := range s.cfg.Auth.AccessGroups {
			if s.accessAllowed(g) {
				choices = append(choices, g)
			}
		}
		rows, e := db.List(ctx, "access", time.Time{}, time.Date(2101, 1, 1, 0, 0, 0, 0, time.UTC), 10001)
		if e != nil || len(rows) > 10000 {
			fail()
			return
		}
		var out []accessRequest
		for _, row := range rows {
			var q accessRequest
			if json.Unmarshal(row.Data, &q) != nil {
				fail()
				return
			}
			q.Review = s.canReview(a.ID, groups, admin, q) && (admin || !s.cfg.Auth.ManagerApproval || reports[q.UserID])
			if q.Review || a.ID == q.UserID {
				q.Revision = row.Revision
				out = append(out, q)
			}
		}
		var resources []string
		if s.svcs.Shares != nil {
			login := u.GetAttributeValue("sAMAccountName")
			memberships, me := s.svcs.Users.AllMemberships(ctx, login)
			if me == nil {
				if list, se := s.svcs.Shares.ListFileShares(ctx); se == nil {
					for _, cell := range shareRules(list, login, memberships) {
						if cell.Rule == "valid users" {
							resources = append(resources, cell.Share)
						}
					}
				}
			}
		}
		writeJSON(w, 200, map[string]any{"Resources": resources, "Groups": choices, "Requests": out, "Unlock": s.cfg.Auth.SelfUnlock})
		return
	}
	var in accessInput
	if r.TLS == nil || sessionFrom(r).SkipLDAPVerify {
		fail()
		return
	}
	if !selfJSON(w, r, &in) {
		return
	}
	var q accessRequest
	switch in.Action {
	case "unlock":
		if !s.cfg.Auth.SelfUnlock || r.TLS == nil || !s.secondFactor(ctx, a.ID, sessionFrom(r).Role, in.Code, true) {
			fail()
			return
		}
		login := u.GetAttributeValue("sAMAccountName")
		status, err := s.svcs.Users.LoginStatus(ctx, login, s.loginController())
		if err != nil || !status.CanUnlock || !equalAccessDN(status.DN, u.DN) {
			fail()
			return
		}
		_, e = s.svcs.Users.Unlock(ctx, login, status.Revision, s.loginController(), a.Name, a.IP)
	case "request":
		if !s.accessAllowed(in.Group) || in.Days < 1 || in.Days > 90 || strings.TrimSpace(in.Reason) == "" || len(in.Reason) > 500 {
			fail()
			return
		}
		q = accessRequest{UserID: a.ID, Login: u.GetAttributeValue("sAMAccountName"), DN: u.DN, Group: in.Group, Reason: in.Reason, Days: in.Days, Status: "pending", By: a.Name}
		present, err := s.accessTarget(ctx, &q, true)
		if err != nil || present {
			fail()
			return
		}
		q.ID = notificationDigest([]string{a.ID, q.GroupID})
		var old accessRequest
		rev, err := db.Get(ctx, "access", q.ID, &old)
		if err == nil {
			if old.Status != "rejected" && old.Status != "revoked" {
				fail()
				return
			}
			q.Revision = rev
		} else if !errors.Is(err, sql.ErrNoRows) {
			fail()
			return
		}
		e = saveRequest(ctx, db, &q)
	case "approve", "reject", "revoke":
		rev, err := db.Get(ctx, "access", in.ID, &q)
		if err != nil || rev != in.Revision || !s.canReview(a.ID, groups, admin, q) {
			fail()
			return
		}
		if !admin {
			target, err := s.svcs.Users.SelfEntry(ctx, q.UserID)
			if err != nil || !equalAccessDN(target.DN, q.DN) || s.cfg.Auth.ManagerApproval && !equalAccessDN(target.GetEqualFoldAttributeValue("manager"), u.DN) {
				fail()
				return
			}
		}
		q.Revision = rev
		e = s.changeAccess(ctx, db, q, in.Action, a.Name, a.IP)
	default:
		fail()
		return
	}
	if e != nil {
		fail()
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
