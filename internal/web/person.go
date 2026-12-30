package web

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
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
	legacy := service.Finding{Name: "Разрешён SMBv1", Weight: 7, Unknown: ldap.Unknown, Advice: "Проверьте минимальный протокол сервера и совместимость клиентов"}
	encrypt := service.Finding{Name: "Шифрование SMB не обязательно", Weight: 5, Unknown: ldap.Unknown, Advice: "Сверьте требования к ресурсам и совместимость клиентов. Настройки отдельных общих папок могут отличаться"}
	for i, r := range results {
		switch r.Encryption {
		case "required", "mandatory":
		case "off", "disabled", "if_required", "desired", "default", "enabled":
			encrypt.Objects = append(encrypt.Objects, nodes[i])
		default:
			encrypt.Unknown = true
		}
		switch r.MinSMB {
		case "core", "coreplus", "lanman1", "lanman2", "nt1":
			legacy.Objects = append(legacy.Objects, nodes[i])
		default:
			if !strings.HasPrefix(r.MinSMB, "smb2") && !strings.HasPrefix(r.MinSMB, "smb3") {
				legacy.Unknown = true
			}
		}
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
	a.Add(legacy)
	a.Add(encrypt)
	changes := service.Finding{Name: "Непроверенные изменения администраторов", Weight: 10, Advice: "Сверьте назначения прав с заявками и закройте рассмотренные инциденты"}
	snapshot, err := s.monitorDomain(ctx, opsInput{}, false)
	changes.Unknown = err != nil || snapshot.(domainSnapshot).At.IsZero() || time.Since(snapshot.(domainSnapshot).At) > 24*time.Hour
	authRisk := service.Finding{Name: "События устаревших протоколов и массовые отказы входа", Weight: 8, Advice: "Откройте инциденты, проверьте источник, протокол и затронутые учётные записи"}
	authRisk.Unknown = changes.Unknown || !snapshot.(domainSnapshot).AuditComplete || time.Since(snapshot.(domainSnapshot).At) > 20*time.Minute
	rows, err := records(ctx, db, "incident", 2001)
	if err != nil || len(rows) > 2000 {
		authRisk.Unknown = true
		changes.Unknown = true
	}
	for _, row := range rows {
		var item incident
		if json.Unmarshal(row.Data, &item) != nil {
			authRisk.Unknown = true
			changes.Unknown = true
			continue
		}
		if (item.Kind == "legacy" || item.Kind == "spray") && item.Status != "closed" {
			authRisk.Objects = append(authRisk.Objects, item.Message)
		}
		if item.Kind == "admins" && item.Status != "closed" {
			changes.Objects = append(changes.Objects, item.Message)
		}
	}
	a.Add(changes)
	a.Add(authRisk)
	if len(s.cfg.Server.ForbiddenPackages) > 0 {
		a.Add(s.softwareFinding(ctx, db))
	}
	return a, logRecord(ctx, db, "score", a)
}

type personEvent struct {
	At                     time.Time
	Source, Action, Detail string
}

func (s *Server) directoryCertificates(ctx context.Context, dn string) ([]certificateItem, error) {
	if s.ldap == nil {
		return nil, errOperation
	}
	row, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: dn, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=*)", Attributes: []string{"userCertificate"}})
	if e != nil {
		return nil, e
	}
	certs := []certificateItem{}
	for _, attr := range row.Attributes {
		if !strings.EqualFold(attr.Name, "userCertificate") && !strings.EqualFold(attr.Name, "userCertificate;binary") {
			continue
		}
		for _, der := range attr.ByteValues {
			c, e := x509.ParseCertificate(der)
			if e != nil {
				return nil, e
			}
			certs = append(certs, describeCert(dn, c))
		}
	}
	return certs, nil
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
	certs, e := s.directoryCertificates(ctx, u.DN)
	add("Certificates", certs, e)
	if s.ldap != nil {
		computers, e := s.ldap.Search(ctx, ldapproto.SearchOptions{BaseDN: s.cfg.LDAP.BaseDN, Filter: "(&(objectClass=computer)(managedBy=" + ldap.EscapeFilter(u.DN) + "))", Attributes: []string{"dNSHostName", "cn"}, MaxEntries: 500})
		var pcs []map[string]string
		for _, pc := range computers {
			name := pc.GetAttributeValue("dNSHostName")
			if name == "" {
				name = pc.GetAttributeValue("cn")
			}
			pcs = append(pcs, map[string]string{"Name": name, "DN": pc.DN})
		}
		add("Assigned", pcs, e)
	}
	if db, e := s.db(ctx); e == nil {
		rows, e := records(ctx, db, "incident", 2001)
		var cases []incident
		if len(rows) > 2000 {
			missing = append(missing, "Инциденты · показана часть истории")
		}
		for _, row := range rows {
			var item incident
			if json.Unmarshal(row.Data, &item) == nil && (strings.EqualFold(item.Subject, login) || strings.EqualFold(item.Subject, u.DN)) {
				cases = append(cases, item)
			}
		}
		add("Incidents", cases, e)
	} else {
		missing = append(missing, "Incidents")
	}
	status, e := s.svcs.Users.LoginStatus(ctx, login, s.loginController())
	add("Security", status, e)
	groups, e := s.svcs.Users.AllMemberships(ctx, login)
	add("Groups", groups, e)
	if e == nil && s.svcs.Shares != nil {
		shares, e := s.svcs.Shares.ListFileShares(ctx)
		matched := shareRules(shares, login, groups)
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
