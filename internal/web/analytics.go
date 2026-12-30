package web

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/service"
)

func (s *Server) inspectDomain(ctx context.Context, m *monitorState) {
	if s.svcs.Sites != nil {
		sites, e := s.svcs.Sites.Controllers(ctx)
		if e != nil {
			m.Warnings = append(m.Warnings, "Не удалось определить сайты контроллеров")
		}
		names := map[string]string{}
		peers := map[string]string{}
		for _, d := range sites {
			names[strings.ToLower(d.DNS)] = d.Site
			if d.NTDS != "" {
				peers[strings.ToLower(d.NTDS)] = d.DNS
			}
		}
		for i, n := range m.Nodes {
			m.Nodes[i].Site = names[strings.ToLower(n.Node)]
			for j, link := range n.Links {
				if peer := peers[strings.ToLower(link.Partner)]; peer != "" {
					m.Nodes[i].Links[j].Partner = peer
				}
			}
		}
	}
	if m.Critical == nil {
		m.Critical = map[string][]string{}
	}
	for _, dn := range s.cfg.Server.CriticalGroups {
		row, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: dn, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=group)", Attributes: []string{"member"}})
		if e != nil {
			m.Warnings = append(m.Warnings, "Нет данных о группе "+dn)
			continue
		}
		incomplete := false
		for _, a := range row.Attributes {
			if strings.HasPrefix(strings.ToLower(a.Name), "member;range=") {
				incomplete = true
			}
		}
		if incomplete {
			m.Warnings = append(m.Warnings, "Неполный список участников "+dn)
			continue
		}
		m.groupChanges(dn, row.GetAttributeValues("member"))
	}
}

func (m *monitorState) groupChanges(group string, current []string) {
	prev, known := m.Critical[group]
	m.Critical[group] = current
	if !known {
		return
	}
	delta := func(a, b []string, op string) {
		seen := map[string]bool{}
		for _, v := range b {
			seen[strings.ToLower(v)] = true
		}
		for _, v := range a {
			if !seen[strings.ToLower(v)] {
				m.Events = append(m.Events, monitorEvent{At: m.At, Kind: "privilege", Key: group + "/" + v, Message: group + " · " + op + " · " + v})
			}
		}
	}
	delta(current, prev, "Добавлен")
	delta(prev, current, "Исключён")
}

func (s *Server) analyzeLogins(m *monitorState, logs []service.RODCAuthReport, cutoff time.Time) {
	cfg := s.cfg.Server
	start, end, configured := strings.Cut(cfg.OfficeHours, "-")
	zone, zerr := time.LoadLocation(cfg.Timezone)
	failures := map[string]map[string]bool{}
	signals := map[string]map[string]string{"spray": {}, "legacy": {}, "offhours": {}}
	complete := len(logs) > 0
	for i, l := range logs {
		if l.Status != "available" || l.Truncated || l.Malformed != 0 || len(l.Events) == 0 {
			complete = false
		}
		for _, e := range l.Events {
			if e.Time.Before(cutoff) || e.Time.After(m.At) || e.Account == "" {
				continue
			}
			account := strings.ToLower(e.Account)
			if e.Domain != "" {
				account = strings.ToLower(e.Domain) + "/" + account
			}
			node := m.Nodes[i].Node
			ip := auditAddress(e.Client)
			key := node + "/" + account
			msg := node + " · " + account + " · " + ip
			for _, p := range []string{e.PasswordType, e.Authentication, e.Service} {
				switch strings.ToUpper(p) {
				case "NTLMV1", "NTLM V1", "SMB1", "SMBV1", "LDAP CLEARTEXT":
					signals["legacy"][key+"/"+p] = msg + " · " + p
				}
			}
			switch strings.ToUpper(e.Status) {
			case "NT_STATUS_WRONG_PASSWORD", "NT_STATUS_LOGON_FAILURE", "NT_STATUS_ACCOUNT_LOCKED_OUT":
				addr, err := netip.ParseAddr(ip)
				if err != nil || addr.IsUnspecified() {
					continue
				}
				source := addr.Unmap().String()
				if failures[source] == nil {
					failures[source] = map[string]bool{}
				}
				failures[source][account] = true
			case "NT_STATUS_OK":
				if !configured || zerr != nil || strings.HasSuffix(e.Account, "$") {
					continue
				}
				local := e.Time.In(zone)
				hm := local.Format("15:04")
				if local.Weekday() == time.Saturday || local.Weekday() == time.Sunday || hm < start || hm >= end {
					signals["offhours"][key] = "Аутентификация вне графика · " + msg + " · " + e.Service
				}
			}
		}
	}
	for ip, users := range failures {
		if len(users) >= 5 {
			signals["spray"][ip] = fmt.Sprintf("%s · отказы для %d разных учётных записей за 15 минут", ip, len(users))
		}
	}
	m.AuditComplete = complete
	for kind, active := range signals {
		for key, msg := range active {
			m.signal(kind, key, true, msg)
		}
		if complete {
			for id := range m.Incidents {
				if key, ok := strings.CutPrefix(id, kind+"/"); ok && active[key] == "" {
					m.signal(kind, key, false, "")
				}
			}
		}
	}
}
