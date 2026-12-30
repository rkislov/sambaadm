package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
)

type Finding struct {
	Name, Advice string
	Weight       int
	Unknown      bool
	Objects      []string
}
type Assessment struct {
	At                                           time.Time
	Score, Checked, Possible, Computers, Covered int
	Findings                                     []Finding
}

func (a *Assessment) Add(f Finding) {
	a.Possible += f.Weight
	if !f.Unknown || len(f.Objects) > 0 {
		a.Checked += f.Weight
	}
	a.Findings = append(a.Findings, f)
	loss := 0
	for _, item := range a.Findings {
		if len(item.Objects) > 0 {
			loss += item.Weight
		}
	}
	if a.Checked > 0 {
		a.Score = (a.Checked - loss) * 100 / a.Checked
	}
}
func (s *UserService) Assess(ctx context.Context, dc string, legacy []string) (*Assessment, error) {
	d, err := s.DomainSecurity(ctx, dc, 14, 90, true)
	if err != nil {
		return nil, err
	}
	a := &Assessment{At: d.ObservedAt}
	never := Finding{Name: "Бессрочные пароли администраторов", Advice: "Проверьте исключения из политики паролей", Weight: 18, Unknown: d.Warnings["admins"] != ""}
	idle := Finding{Name: "Администраторы без недавнего входа", Advice: "Подтвердите необходимость доступа и проверьте историю на всех DC", Weight: 14, Unknown: never.Unknown}
	for _, r := range d.Rows {
		if !slices.Contains(r.Categories, "admins") {
			continue
		}
		if r.Enabled == nil || r.Password == "unknown" {
			never.Unknown = true
		}
		if slices.Contains(r.Categories, "never") {
			never.Objects = append(never.Objects, r.Login)
		}
		if slices.Contains(r.Categories, "inactive") || slices.Contains(r.Categories, "noLogin") {
			idle.Objects = append(idle.Objects, r.Login)
		}
	}
	a.Add(never)
	a.Add(idle)
	noPwd := Finding{Name: "Флаг PASSWD_NOTREQD", Advice: "Проверьте необходимость флага. Он не доказывает отсутствие пароля", Weight: 16}
	users, e := s.ldap.Search(ctx, ldapproto.SearchOptions{Filter: "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", Attributes: []string{"sAMAccountName"}})
	noPwd.Unknown = e != nil
	for _, u := range users {
		noPwd.Objects = append(noPwd.Objects, u.GetEqualFoldAttributeValue("sAMAccountName"))
	}
	a.Add(noPwd)
	pcs, e := s.ldap.Search(ctx, ldapproto.SearchOptions{Filter: memberComputerFilter, Attributes: []string{"sAMAccountName", "operatingSystem", "lastLogonTimestamp", "lastLogon"}})
	a.Computers = len(pcs)
	stale := Finding{Name: "Компьютеры без отметки входа за 90 дней", Weight: 8, Unknown: e != nil, Advice: "Сверьте с инвентаризацией перед отключением"}
	old := Finding{Name: "ОС из списка устаревших", Weight: 8, Unknown: e != nil || len(legacy) == 0, Advice: "Список префиксов задаётся в server.legacy_os. Проверьте версию на узле"}
	for _, pc := range pcs {
		name := pc.GetEqualFoldAttributeValue("sAMAccountName")
		osName := pc.GetEqualFoldAttributeValue("operatingSystem")
		if osName == "" {
			old.Unknown = true
		}
		for _, prefix := range legacy {
			if prefix != "" && strings.HasPrefix(strings.ToLower(osName), strings.ToLower(prefix)) {
				old.Objects = append(old.Objects, name+" · "+osName)
				break
			}
		}
		enabled := true
		r := UserSecurityRow{Enabled: &enabled}
		r.classify(pc, d.ObservedAt, 90, adminMembership{})
		if slices.Contains(r.Categories, "inactive") || slices.Contains(r.Categories, "noLogin") {
			stale.Objects = append(stale.Objects, name)
		}
		if slices.Contains(r.Categories, "unknown") {
			stale.Unknown = true
		}
	}
	a.Add(stale)
	a.Add(old)
	laps := Finding{Name: "Нет актуального срока LAPS", Weight: 12, Unknown: e != nil || d.Warnings["laps"] != "", Advice: "Проверьте схему, доступ к атрибуту срока и применение политики"}
	if !laps.Unknown {
		a.Covered = max(0, len(pcs)-len(d.Computers))
	}
	for _, c := range d.Computers {
		laps.Objects = append(laps.Objects, c.Name+" · "+c.State)
	}
	a.Add(laps)
	return a, nil
}

const memberComputerFilter = "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=4096)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(primaryGroupID=521)))"

// Include ancestors of the primary group, omitted by memberOf.
func (s *UserService) AllMemberships(ctx context.Context, login string) ([]UserGroup, error) {
	groups, err := s.Memberships(ctx, login)
	if err != nil {
		return nil, err
	}
	u, err := s.Show(ctx, login)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	chain := func(dn string) string { return "(member:" + groupChain + ":=" + ldap.EscapeFilter(dn) + ")" }
	filter := "(|" + chain(u.DN)
	for _, g := range groups {
		seen[strings.ToLower(g.DN)] = true
		if g.Primary {
			filter += chain(g.DN) + "(distinguishedName=" + ldap.EscapeFilter(g.DN) + ")"
		}
	}
	entries, err := s.ldap.Search(ctx, ldapproto.SearchOptions{Filter: "(&(objectClass=group)" + filter + "))", Attributes: []string{"sAMAccountName", "memberOf"}})
	if err != nil {
		return nil, err
	}
	parents := map[string][]string{}
	for _, e := range entries {
		parents[strings.ToLower(e.DN)] = e.GetEqualFoldAttributeValues("memberOf")
		if !seen[strings.ToLower(e.DN)] {
			groups = append(groups, UserGroup{DN: e.DN, Name: e.GetEqualFoldAttributeValue("sAMAccountName"), Nested: true})
		}
	}
	membershipPaths(groups, parents)
	return groups, nil
}

// Breadth first from direct and primary groups. Never infer an unreadable link.
func membershipPaths(groups []UserGroup, parents map[string][]string) {
	index := map[string]int{}
	var queue []int
	for i, g := range groups {
		index[strings.ToLower(g.DN)] = i
		if !g.Nested {
			groups[i].Path = g.Name
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		g := groups[queue[0]]
		queue = queue[1:]
		for _, dn := range parents[strings.ToLower(g.DN)] {
			i, ok := index[strings.ToLower(dn)]
			if !ok || groups[i].Path != "" || groups[i].Name == "" || len(g.Path) > 4096 {
				continue
			}
			groups[i].Path = g.Path + " → " + groups[i].Name
			queue = append(queue, i)
		}
	}
}

// Recheck eligibility at confirmation time, before the existing bulk workflow
// performs its own identity, protection and revision checks.
func (s *UserService) InactiveLogins(ctx context.Context, dc string, days int) ([]string, error) {
	if days < 30 || days > 3650 {
		return nil, fmt.Errorf("укажите от 30 до 3650 дней")
	}
	report, err := s.domainSecurity(ctx, dc, 14, days, true, false)
	if err != nil {
		return nil, err
	}
	if report.Warnings["admins"] != "" {
		return nil, fmt.Errorf("не удалось исключить администраторов")
	}
	var result []string
	for _, r := range report.Rows {
		if slices.Contains(r.Categories, "inactive") && !slices.Contains(r.Categories, "admins") && !slices.Contains(r.Categories, "unknown") {
			result = append(result, r.Login)
		}
	}
	if len(result) == 0 {
		return nil, nil
	}
	// lastLogon is local to each DC. Exclude an account if a more recent
	// timestamp exists on any peer, or if replication has not reached it.
	controllers, e := (&SiteService{ldap: s.ldap}).Controllers(ctx)
	if e != nil || len(controllers) == 0 {
		return nil, fmt.Errorf("невозможно проверить входы на всех DC")
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	for _, node := range controllers {
		if len(result) == 0 {
			break
		}
		host := strings.ToLower(strings.TrimSuffix(node.DNS, "."))
		if host == "" {
			return nil, fmt.Errorf("неизвестный контроллер")
		}
		uri, e := consistencyPeerURI("ldaps://localhost:636", host)
		if e != nil {
			return nil, e
		}
		peer := s.ldap.ServicePeer(uri)
		entries, e := peer.Search(ctx, ldapproto.SearchOptions{Filter: "(&(objectCategory=person)(objectClass=user))", Attributes: []string{"sAMAccountName", "lastLogon", "lastLogonTimestamp"}})
		peer.Close()
		if e != nil || len(entries) == 0 {
			return nil, fmt.Errorf("не удалось проверить входы через LDAPS на %s", host)
		}
		safe := map[string]bool{}
		for _, entry := range entries {
			eligible := true
			for _, name := range []string{"lastLogon", "lastLogonTimestamp"} {
				raw := entry.GetEqualFoldAttributeValue(name)
				if raw == "" || raw == "0" {
					continue
				}
				stamp, ok := filetimeDate(raw)
				if !ok || !stamp.Before(cutoff) {
					eligible = false
				}
			}
			safe[strings.ToLower(entry.GetEqualFoldAttributeValue("sAMAccountName"))] = eligible
		}
		result = slices.DeleteFunc(result, func(login string) bool { return !safe[strings.ToLower(login)] })
	}
	return result, nil
}
