package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"sambaadm/internal/auth"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

// Only these actions may be delegated. A new endpoint or operation is denied
// until it is explicitly classified. Administrator rights cannot be issued here.
var sectionActions = map[string][]string{
	"map": {}, "score": {}, "domains": {}, "tasks": {}, "history": {},
	"incidents": {}, "rights": {"inspect"}, "pki": {}, "recovery": {},
	"policies": {"read", "live"}, "fleet": {"filter", "device"},
}

type sectionRole struct {
	Label, Group, GUID, Actor string
	Sections                  []string
	Until                     time.Time
}

func roleSection(path string) string {
	for _, prefix := range []string{"/control/", "/api/v1/control/"} {
		if k, ok := strings.CutPrefix(path, prefix); ok {
			if _, allowed := sectionActions[k]; allowed {
				return k
			}
		}
	}
	return ""
}
func allowedSection(v sectionRole, groups []string, section string, at time.Time) bool {
	return v.Until.After(at) && slices.Contains(v.Sections, section) && hasDN(groups, v.Group)
}
func (s *Server) roleGroup(ctx context.Context, dn string) (string, error) {
	base, e := ldap.ParseDN(s.cfg.LDAP.BaseDN)
	g, f := ldap.ParseDN(dn)
	if e != nil || f != nil || !base.AncestorOfFold(g) || hasDN(s.cfg.Auth.AccessGroups, dn) {
		return "", errOperation
	}
	row, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: dn, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=group)", Attributes: []string{"objectGUID"}})
	if e != nil {
		return "", errOperation
	}
	id := hex.EncodeToString(row.GetRawAttributeValue("objectGUID"))
	if len(id) != 32 {
		return "", errOperation
	}
	return id, nil
}
func (s *Server) delegatedSections(r *http.Request) map[string]string {
	sess := sessionFrom(r)
	if !s.cfg.Auth.ControlRoles || r.TLS == nil || sess == nil || sess.SkipLDAPVerify || sess.ObjectGUID == "" || s.svcs == nil || s.svcs.Users == nil {
		return nil
	}
	ctx := r.Context()
	u, e := s.svcs.Users.SelfEntry(ctx, sess.ObjectGUID)
	if e != nil {
		return nil
	}
	groups := u.GetAttributeValues("memberOf")
	db, e := s.db(ctx)
	if e != nil {
		return nil
	}
	all, e := records(ctx, db, "sectionRole", 501)
	if e != nil || len(all) > 500 {
		return nil
	}
	out := map[string]string{}
	for _, row := range all {
		var role sectionRole
		if json.Unmarshal(row.Data, &role) != nil || !hasDN(groups, role.Group) || !role.Until.After(time.Now()) {
			continue
		}
		guid, e := s.roleGroup(ctx, role.Group)
		if e != nil || guid != role.GUID {
			continue
		}
		for k := range sectionActions {
			if allowedSection(role, groups, k, time.Now()) {
				out[k] = controlPages[k]
			}
		}
	}
	return out
}
func (s *Server) activeAdmin(ctx context.Context, id string) bool {
	if len(id) != 32 || len(s.cfg.Auth.Roles.Admins) == 0 || s.svcs == nil || s.svcs.Users == nil {
		return false
	}
	u, e := s.svcs.Users.SelfEntry(ctx, id)
	return e == nil && auth.CanAdmin(auth.NewRBAC(s.cfg.Auth.Roles).Resolve(u.GetAttributeValues("memberOf")))
}
func (s *Server) roleManager(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor) (any, error) {
	sections := map[string]string{}
	for k := range sectionActions {
		sections[k] = controlPages[k]
	}
	if in.Action == "" {
		rows, e := records(ctx, db, "sectionRole", 500)
		return map[string]any{"Enabled": s.cfg.Auth.ControlRoles, "Sections": sections, "Roles": rows}, e
	}
	if !s.cfg.Auth.ControlRoles || !in.Confirm || !s.activeAdmin(ctx, a.ID) {
		return nil, errOperation
	}
	switch in.Action {
	case "add":
		if in.Days < 1 || in.Days > 365 || strings.TrimSpace(in.Label) == "" || len(in.Label) > 120 || len(in.Nodes) == 0 || len(in.Nodes) > len(sections) {
			return nil, errOperation
		}
		for _, k := range in.Nodes {
			if sections[k] == "" {
				return nil, errOperation
			}
		}
		guid, e := s.roleGroup(ctx, in.Owner)
		if e != nil {
			return nil, e
		}
		rows, e := records(ctx, db, "sectionRole", 500)
		if e != nil || len(rows) >= 500 {
			return nil, errOperation
		}
		v := sectionRole{in.Label, in.Owner, guid, a.Name, in.Nodes, time.Now().UTC().Add(time.Duration(in.Days) * 24 * time.Hour)}
		id := uuid.NewString()
		if _, e = db.Put(ctx, "sectionRole", id, "", time.Now(), v); e != nil {
			return nil, e
		}
		return id, logRecord(ctx, db, "roleHistory", map[string]any{"Action": "add", "Actor": a.Name, "ID": id, "Role": v})
	case "remove":
		var v sectionRole
		rev, e := db.Get(ctx, "sectionRole", in.ID, &v)
		if e != nil || rev != in.Revision {
			return nil, opsdb.Conflict
		}
		if e = db.Delete(ctx, "sectionRole", in.ID, rev); e != nil {
			return nil, e
		}
		return true, logRecord(ctx, db, "roleHistory", map[string]any{"Action": "remove", "Actor": a.Name, "ID": in.ID, "Role": v})
	}
	return nil, errOperation
}

func (s *Server) reviewFleet(ctx context.Context, in controlInput, a service.EmployeeActor) (any, error) {
	if !s.cfg.Auth.DualFleet || (in.Action != "approve" && in.Action != "deny") || !s.activeAdmin(ctx, a.ID) {
		return nil, errOperation
	}
	if !s.operations.fleet.TryLock() {
		return nil, errOperation
	}
	defer s.operations.fleet.Unlock()
	p, ok := s.operations.plans[in.ID]
	if !ok || p.Expires.Before(time.Now()) || strings.EqualFold(p.Initiator, a.ID) || p.Initiator == "" || p.Approver != "" || !in.Confirm {
		return nil, errors.New("нужен действующий план другого администратора")
	}
	db, e := s.db(ctx)
	if e != nil {
		return nil, e
	}
	if e = logRecord(ctx, db, "configuration", map[string]any{"ID": in.ID, "Actor": a.Name, "Initiator": p.Actor, "Action": in.Action, "Operation": p.Task.Action, "Target": p.Task.Target, "Nodes": p.Nodes}); e != nil {
		return nil, e
	}
	if in.Action == "deny" {
		delete(s.operations.plans, in.ID)
		return true, nil
	}
	p.Approver = a.ID
	s.operations.plans[in.ID] = p
	return true, nil
}
func (s *Server) approvedFleet(ctx context.Context, p fleetPlan) bool {
	if !s.cfg.Auth.DualFleet {
		return true
	}
	return !strings.EqualFold(p.Approver, p.Initiator) && s.activeAdmin(ctx, p.Initiator) && s.activeAdmin(ctx, p.Approver)
}
