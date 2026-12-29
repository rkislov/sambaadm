package web

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type policyValue struct {
	Label, Key, Value, Digest, State string
	Values                           map[string]json.RawMessage
}
type policyVersion struct {
	ID, GUID, Scope, Actor, Revision string
	At                               time.Time
	Version                          uint32
	Settings                         map[string]policyValue `json:",omitempty"`
}

func freezePolicy(guid, actor string, p *service.ALTPolicy) (policyVersion, error) {
	v := policyVersion{ID: uuid.NewString(), GUID: guid, Scope: p.Scope, Actor: actor, At: time.Now().UTC(), Version: p.Version, Revision: p.Revision, Settings: map[string]policyValue{}}
	for _, s := range p.Settings {
		if s.Unsupported != "" {
			continue
		}
		var fields map[string]json.RawMessage
		b, e := json.Marshal(s.Values)
		if e != nil || json.Unmarshal(b, &fields) != nil {
			return v, errOperation
		}
		v.Settings[s.ID] = policyValue{s.Label, s.Key, s.Value, s.Digest, s.State, fields}
	}
	return v, nil
}

func (s *Server) policyCenter(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor) (any, error) {
	if in.Action == "" {
		rows, e := records(ctx, db, "policyVersion", 200)
		if e != nil {
			return nil, e
		}
		list := []policyVersion{}
		for _, r := range rows {
			var v policyVersion
			if json.Unmarshal(r.Data, &v) != nil {
				return nil, errOperation
			}
			v.Settings = nil
			list = append(list, v)
		}
		var policies []service.GPO
		if s.svcs != nil && s.svcs.GPO != nil {
			policies, e = s.svcs.GPO.List(ctx)
		}
		return map[string]any{"Versions": list, "Policies": policies}, e
	}
	if s.svcs == nil || s.svcs.GPO == nil {
		return nil, errOperation
	}
	svc := s.svcs.GPO
	var old policyVersion
	if in.Action == "read" || in.Action == "restore" || in.Action == "template" {
		if _, e := db.Get(ctx, "policyVersion", in.ID, &old); e != nil {
			return nil, e
		}
		if in.Action == "read" {
			return old, nil
		}
	}
	if _, e := uuid.Parse(in.Label); e != nil {
		return nil, errOperation
	}
	switch in.Action {
	case "links", "applyLinks":
		if len(in.Nodes) == 0 || len(in.Nodes) > 50 {
			return nil, errOperation
		}
		base, e := ldap.ParseDN(s.cfg.LDAP.BaseDN)
		if e != nil {
			return nil, e
		}
		before := map[string]string{}
		for _, dn := range in.Nodes {
			parsed, e := ldap.ParseDN(dn)
			if e != nil || !base.AncestorOfFold(parsed) {
				return nil, errOperation
			}
			ou, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: dn, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=organizationalUnit)", Attributes: []string{"gPLink", "uSNChanged", "objectGUID"}})
			if e != nil {
				return nil, e
			}
			before[dn] = notificationDigest([]any{ou.GetAttributeValue("gPLink"), ou.GetAttributeValue("uSNChanged"), ou.GetRawAttributeValue("objectGUID")})
		}
		rev := notificationDigest([]any{a.ID, in.Label, in.Nodes, before})
		if in.Action == "links" {
			return map[string]any{"Nodes": in.Nodes, "Revision": rev}, nil
		}
		if !in.Confirm || rev != in.Revision {
			return nil, opsdb.Conflict
		}
		result := map[string]string{}
		for _, dn := range in.Nodes {
			if e := svc.Link(ctx, dn, in.Label, a.Name, a.IP); e != nil {
				result[dn] = "Ошибка. Остальные подключения остановлены"
				break
			}
			result[dn] = "Привязано"
		}
		return result, nil
	case "snapshot", "live", "restore", "template":
	default:
		return nil, errOperation
	}
	if !slices.Contains([]string{"Machine", "User"}, in.Kind) {
		return nil, errOperation
	}
	current, e := svc.ALTSettingsScope(ctx, in.Label, in.Kind)
	if e != nil {
		return nil, e
	}
	v, e := freezePolicy(in.Label, a.Name, current)
	if e != nil {
		return nil, e
	}
	if in.Action == "snapshot" && in.Revision != "" && current.Revision != in.Revision {
		return nil, service.ErrPolicyConflict
	}
	if in.Action == "live" {
		return v, nil
	}
	if in.Action == "restore" || in.Action == "template" {
		prev, ok := old.Settings[in.Comment]
		now, exists := v.Settings[in.Comment]
		if !in.Confirm || !ok || !exists || (in.Action == "restore") != strings.EqualFold(old.GUID, in.Label) || old.Scope != in.Kind || prev.Key != now.Key || prev.Value != now.Value || prev.Digest != now.Digest || in.Revision == "" || in.Revision != v.Revision {
			return nil, opsdb.Conflict
		}
		if prev.State != "enabled" && prev.State != "disabled" && prev.State != "not-configured" {
			return nil, errors.New("Невозможно восстановить состояние параметра")
		}
	}
	if _, e = db.Put(ctx, "policyVersion", v.ID, "", v.At, v); e != nil {
		return nil, e
	}
	if in.Action == "snapshot" {
		return v.ID, nil
	}
	prev := old.Settings[in.Comment]
	_, e = svc.SetALTSetting(ctx, in.Label, service.ALTChange{ID: in.Comment, Revision: v.Revision, Scope: in.Kind, State: prev.State, Values: prev.Values}, a.Name, a.IP)
	return v.ID, e
}
