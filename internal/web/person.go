package web

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

func (s *Server) assess(ctx context.Context, db *opsdb.Store, run bool) (any, error) {
	if !run {
		return records(ctx, db, "score", 1)
	}
	if s.svcs == nil || s.svcs.Users == nil {
		return nil, errors.New("Каталог недоступен")
	}
	a, e := s.svcs.Users.Assess(ctx, s.loginController(), s.cfg.Server.LegacyOS)
	if e != nil {
		return nil, e
	}
	nodes, e := s.sambaAuditControllers(ctx)
	ldap := service.Finding{Name: "LDAP strong auth", Advice: "Проверьте совместимость клиентов перед включением обязательной защиты LDAP", Weight: 7, Unknown: e != nil || len(nodes) == 0}
	smb := service.Finding{Name: "Обязательная подпись SMB", Advice: "Проверьте server signing и поддержку клиентами", Weight: 7, Unknown: ldap.Unknown}
	results := make([]service.FleetResult, len(nodes))
	probeNodes(len(nodes), func(i int) {
		if s.svcs.Helpers == nil || !s.svcs.Helpers.Has(nodes[i]) {
			return
		}
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var res service.FleetResult
		if s.svcs.Helpers.Call(c, nodes[i], "fleet.posture", service.FleetInput{}, &res) == nil {
			results[i] = res
		}
	})
	for i, r := range results {
		switch r.LDAPStrong {
		case "yes", "true", "1":
		case "no", "false", "0":
			ldap.Objects = append(ldap.Objects, nodes[i])
		default:
			ldap.Unknown = true
		}
		switch r.Signing {
		case "required", "mandatory":
		case "auto", "disabled", "if_required", "off":
			smb.Objects = append(smb.Objects, nodes[i])
		default:
			smb.Unknown = true
		}
	}
	a.Add(ldap)
	a.Add(smb)
	changes := service.Finding{Name: "Непроверенные изменения администраторов", Weight: 10, Advice: "Сверьте назначения прав с заявками и закройте рассмотренные инциденты"}
	snapshot, err := s.monitorDomain(ctx, opsInput{}, false)
	changes.Unknown = err != nil || snapshot.(domainSnapshot).At.IsZero() || time.Since(snapshot.(domainSnapshot).At) > 24*time.Hour
	rows, err := records(ctx, db, "incident", 2001)
	if err != nil || len(rows) > 2000 {
		changes.Unknown = true
	}
	for _, row := range rows {
		var item incident
		if json.Unmarshal(row.Data, &item) != nil {
			changes.Unknown = true
			continue
		}
		if item.Kind == "admins" && item.Status != "closed" {
			changes.Objects = append(changes.Objects, item.Message)
		}
	}
	a.Add(changes)
	return a, logRecord(ctx, db, "score", a)
}

type personEvent struct {
	At                     time.Time
	Source, Action, Detail string
}

func (s *Server) person(ctx context.Context, login string) (any, error) {
	if login == "" || s.svcs == nil || s.svcs.Users == nil {
		return nil, errors.New("Укажите логин")
	}
	u, err := s.svcs.Users.Show(ctx, login)
	if err != nil {
		return nil, err
	}
	login = u.SAMAccountName
	out := map[string]any{"User": u}
	var missing []string
	add := func(key string, value any, err error) {
		if err != nil {
			missing = append(missing, key)
		} else {
			out[key] = value
		}
	}
	status, e := s.svcs.Users.LoginStatus(ctx, login, s.loginController())
	add("Security", status, e)
	groups, e := s.svcs.Users.AllMemberships(ctx, login)
	add("Groups", groups, e)
	if e == nil && s.svcs.Shares != nil {
		shares, e := s.svcs.Shares.ListFileShares(ctx)
		var matched []map[string]string
		for _, sh := range shares {
			for name, list := range map[string]string{"valid users": sh.ValidUsers, "write list": sh.WriteList, "read list": sh.ReadList} {
				for _, token := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
					t := strings.Trim(token, "\"")
					t = t[strings.LastIndex(t, "\\")+1:]
					if strings.EqualFold(t, login) || slices.ContainsFunc(groups, func(g service.UserGroup) bool { return strings.EqualFold(strings.TrimLeft(t, "@+&"), g.Name) }) {
						matched = append(matched, map[string]string{"Share": sh.Name, "Rule": name, "Principal": token})
					}
				}
			}
		}
		add("SMB", matched, e)
	}
	if s.svcs.GPO != nil {
		g, e := s.svcs.GPO.Model(ctx, service.GPModelInput{User: u.DN, Loopback: "none", Security: "unknown", WMI: "unknown"})
		add("GPO", g, e)
	}
	var timeline []personEvent
	var devices []string
	if s.svcs.Domain != nil {
		policy, e := s.svcs.Domain.EffectivePasswordPolicy(ctx, login, s.loginController())
		add("PSO", policy, e)
		domain, e := s.svcs.Domain.Info(ctx)
		nodes, ne := s.sambaAuditControllers(ctx)
		if e != nil || ne != nil || len(nodes) == 0 || s.svcs.Helpers == nil {
			missing = append(missing, "DC")
		} else {
			sources := make([]lockoutSource, len(nodes))
			after := time.Now().Add(-30 * 24 * time.Hour)
			probeNodes(len(nodes), func(i int) { sources[i] = s.loginSource(ctx, nodes[i], login, domain, after) })
			for _, src := range sources {
				for _, attempt := range src.Attempts {
					device := strings.TrimSpace(attempt.Workstation + " " + attempt.Address)
					if device != "" && !slices.Contains(devices, device) {
						devices = append(devices, device)
					}
					timeline = append(timeline, personEvent{attempt.Time, src.Node, attempt.Result, device + " " + attempt.Service})
				}
			}
			out["Sources"] = sources
		}
	}
	if raw, e := s.directoryHistory(ctx, opsInput{}, "", ""); e == nil {
		for _, item := range raw.([]historyItem) {
			member := slices.ContainsFunc(item.Changes, func(c service.FieldChange) bool {
				return c.Field == "member" && (strings.EqualFold(c.Before, u.DN) || strings.EqualFold(c.After, u.DN))
			})
			if member || strings.EqualFold(item.Target, login) || strings.EqualFold(item.Target, u.DN) {
				changes, _ := json.Marshal(item.Changes)
				action := item.Action
				if member {
					action += " · " + item.Target
				}
				timeline = append(timeline, personEvent{item.Time, item.Actor, action, string(changes)})
			}
		}
	} else {
		missing = append(missing, "Изменения")
	}
	slices.SortFunc(timeline, func(a, b personEvent) int { return b.At.Compare(a.At) })
	out["Devices"] = devices
	out["Timeline"] = timeline
	out["Missing"] = missing
	return out, nil
}
