package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	directory "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type finding struct{ Category, Target, Detail, Advice string }
type policyDelta struct{ Name, Key, Before, After, Compatibility string }

func compareADMX(a, b policyVersion) []policyDelta {
	var result []policyDelta
	keys := map[string]bool{}
	for id := range a.Settings {
		keys[id] = true
	}
	for id := range b.Settings {
		keys[id] = true
	}
	show := func(p policyValue, ok bool) string {
		if !ok {
			return "Нет в шаблоне"
		}
		raw, _ := json.Marshal(p.Values)
		if len(p.Values) == 0 {
			return p.State
		}
		return p.State + " · " + string(raw)
	}
	for k := range keys {
		v, x := a.Settings[k]
		w, y := b.Settings[k]
		l, r := show(v, x), show(w, y)
		compat := "Совместимы"
		if !x || !y || v.Key != w.Key || v.Value != w.Value || v.Digest != w.Digest {
			compat = "Разные определения ADMX"
		} else if l == r {
			continue
		}
		if !x {
			v = w
		}
		result = append(result, policyDelta{v.Label, v.Key, l, r, compat})
	}
	slices.SortFunc(result, func(a, b policyDelta) int { return strings.Compare(a.Name+a.Key, b.Name+b.Key) })
	return result
}
func (s *Server) compareLive(ctx context.Context, in controlInput, a service.EmployeeActor) (any, error) {
	if in.Action == "" {
		return []policyDelta{}, nil
	}
	if in.Action != "compare" || s.svcs == nil || s.svcs.GPO == nil || strings.EqualFold(in.ID, in.Label) {
		return nil, errOperation
	}
	get := func(id string) (policyVersion, error) {
		v, e := s.policyCenter(ctx, nil, controlInput{Action: "live", Kind: in.Kind, Label: id}, a)
		if e != nil {
			return policyVersion{}, e
		}
		p, ok := v.(policyVersion)
		if !ok {
			return p, errOperation
		}
		return p, nil
	}
	left, e := get(in.ID)
	if e != nil {
		return nil, e
	}
	right, e := get(in.Label)
	if e != nil {
		return nil, e
	}
	return compareADMX(left, right), nil
}
func auditPermissions(entries []service.GPFilterACE) []finding {
	var out []finding
	for _, a := range entries {
		if a.Type != 0 && a.Type != 5 {
			continue
		}
		if a.Mask&(0x10000000|0x40000000|0x000d0020) == 0 {
			continue
		}
		category := "Делегирование записи"
		if slices.Contains([]string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545"}, a.SID) || strings.HasSuffix(a.SID, "-513") || strings.HasSuffix(a.SID, "-515") {
			category = "Широкие права записи"
		}
		out = append(out, finding{category, a.Name + " " + a.SID, fmt.Sprintf("Маска 0x%08x · наследование %t", a.Mask, a.Inherited), "Сверить область ACE и наследование в делегировании GPO"})
	}
	return out
}
func (s *Server) riskReview(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	if in.Action == "" {
		scores, e := records(ctx, db, "score", 30)
		if e != nil {
			return nil, e
		}
		events, e := records(ctx, db, "event", 300)
		if e != nil {
			return nil, e
		}
		var signals []monitorEvent
		for _, row := range events {
			var v monitorEvent
			if json.Unmarshal(row.Data, &v) == nil && slices.Contains([]string{"privilege", "spray", "legacy", "offhours", "failures", "lock"}, v.Kind) {
				signals = append(signals, v)
			}
		}
		return map[string]any{"Scores": scores, "Signals": signals}, nil
	}
	if in.Action != "review" || in.Days < 1 || in.Days > 3650 || s.svcs == nil || s.svcs.Users == nil || s.ldap == nil {
		return nil, errOperation
	}
	now := time.Now().UTC()
	users, err := s.svcs.Users.DomainSecurity(ctx, s.loginController(), 14, in.Days, true)
	if err != nil {
		return nil, err
	}
	var rows []finding
	for _, u := range users.Rows {
		for _, k := range u.Categories {
			var title, advice string
			switch k {
			case "inactive":
				title = "Неактивная учётная запись"
				advice = "Подтвердить последний вход у владельца до блокировки"
			case "never":
				title = "Бессрочный пароль"
				advice = "Сверить исключение с парольной политикой"
			case "noLogin":
				title = "Нет данных о входе"
				advice = "Проверить дату создания и журналы DC"
			case "locked":
				title = "Блокировка"
				advice = "Проверить источники ошибок входа"
			default:
				continue
			}
			detail := u.Name
			if u.LastLogon != nil {
				detail += " · " + u.LastLogon.Format("2006-01-02")
			}
			rows = append(rows, finding{title, u.Login, detail, advice})
		}
	}
	cutoff := (now.AddDate(0, 0, -in.Days).Unix() + 11644473600) * 10000000
	filter := fmt.Sprintf("(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp>=1)(lastLogonTimestamp<=%d))", cutoff)
	devices, e := s.ldap.Search(ctx, directory.SearchOptions{Filter: filter, Attributes: []string{"sAMAccountName", "lastLogonTimestamp"}, MaxEntries: 100000})
	if e != nil {
		return nil, e
	}
	for _, d := range devices {
		stamp, e := strconv.ParseInt(d.GetAttributeValue("lastLogonTimestamp"), 10, 64)
		if e != nil {
			continue
		}
		rows = append(rows, finding{"Неактивный компьютер", d.GetAttributeValue("sAMAccountName"), time.Unix(stamp/10000000-11644473600, 0).UTC().Format("2006-01-02"), "Сопоставить с реестром и проверить назначение компьютера"})
	}
	if in.ID != "" {
		id, e := uuid.Parse(in.ID)
		if e != nil || s.svcs.GPO == nil {
			return nil, errOperation
		}
		acl, e := s.svcs.GPO.SecurityFilter(ctx, id.String())
		if e != nil {
			return nil, e
		}
		rows = append(rows, auditPermissions(acl.Entries)...)
	}
	if in.Format == "" {
		return rows, nil
	}
	if !slices.Contains([]string{"pdf", "xlsx"}, in.Format) || len(rows) > 10000 {
		return nil, errors.New("Уточните выборку для экспорта до 10 000 строк")
	}
	report := domainReport{Domain: dnsFromBaseDN(s.cfg.LDAP.BaseDN), Title: "Проверка безопасности домена", From: now.AddDate(0, 0, -in.Days), Until: now, Columns: []string{"Признак", "Объект", "Подробности", "Действие"}}
	for _, f := range rows {
		report.Rows = append(report.Rows, []string{f.Category, f.Target, f.Detail, f.Advice})
	}
	return report.file(in.Format)
}

type lifecycleCert struct {
	Name, Subject, ID, Revision, Issuer, State string
	Until                                      time.Time
}

func interval(until, at time.Time) string {
	for _, n := range []int{0, 1, 7, 14, 30} {
		if !until.After(at.AddDate(0, 0, n)) {
			if n == 0 {
				return "Истёк"
			}
			return fmt.Sprintf("До %d дн.", n)
		}
	}
	return "Действует"
}
func (s *Server) calendarPKI(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor, secure bool) (any, error) {
	if in.Action == "renew" && secure && in.Confirm && strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
		return s.renewClients(ctx, db, in, a.Name)
	}
	if in.Action == "batch" && secure && strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") && in.Confirm && len(in.Nodes) > 0 && len(in.Nodes) <= 25 && slices.Contains([]string{"ocsp", "revoke", "crl"}, in.Kind) {
		if in.Kind == "revoke" && in.Label != "ОТОЗВАТЬ" {
			return nil, errOperation
		}
		var crl map[string]bool
		if in.Kind == "crl" {
			ca, _, e := s.externalAuthority()
			if e != nil {
				return nil, e
			}
			crl, e = fullCRL(ca, in.File, time.Now())
			if e != nil {
				return nil, e
			}
		}
		var batch []controlInput
		seen := map[string]bool{}
		checks := map[string]string{}
		for _, v := range in.Nodes {
			id, rev, ok := strings.Cut(v, "|")
			if !ok || len(id) != 64 || rev == "" {
				return nil, errOperation
			}
			var c clientCertificate
			current, e := db.Get(ctx, "clientCert", id, &c)
			if e != nil || rev != current || !c.Revoked.IsZero() {
				return nil, opsdb.Conflict
			}
			if seen[id] {
				return nil, errOperation
			}
			seen[id] = true
			if crl != nil {
				cert, e := oneCertificate([]byte(c.PEM))
				ca, _, err := s.externalAuthority()
				if e != nil || err != nil || cert.CheckSignatureFrom(ca) != nil || c.Serial != cert.SerialNumber.Text(16) {
					return nil, errOperation
				}
				checks[id] = "Не найден в этом CRL"
				if crl[c.Serial] {
					checks[id] = "Отозван по CRL"
				}
			}
			batch = append(batch, controlInput{Action: in.Kind, ID: id, Revision: rev, Confirm: true})
		}
		if crl != nil {
			return checks, nil
		}
		results := map[string]string{}
		for _, q := range batch {
			resp, e := s.clientPKI(ctx, db, q, a.Name)
			if e != nil {
				results[q.ID] = "Ошибка · " + e.Error()
				break
			}
			if q.Action == "revoke" {
				results[q.ID] = "Отозван"
			} else {
				results[q.ID] = fmt.Sprint(resp)
			}
		}
		return results, nil
	}
	if in.Action != "" {
		return nil, errOperation
	}
	now := time.Now().UTC()
	var rows []lifecycleCert
	raw, e := s.certificateRegister(ctx, controlInput{})
	if e != nil {
		return nil, e
	}
	data := raw.(map[string]any)
	for _, v := range data["Items"].([]certificateItem) {
		rows = append(rows, lifecycleCert{Name: v.Name, Subject: v.Subject, Issuer: v.Issuer, Until: v.Until, State: interval(v.Until, now)})
	}
	entries, e := records(ctx, db, "clientCert", 10000)
	if e != nil {
		return nil, e
	}
	for _, v := range entries {
		var c clientCertificate
		if json.Unmarshal(v.Data, &c) != nil {
			return nil, errOperation
		}
		state := interval(c.Until, now)
		if !c.Revoked.IsZero() {
			state = "Отозван"
		}
		rows = append(rows, lifecycleCert{Name: c.Kind, Subject: c.Name, ID: v.ID, Revision: v.Revision, Until: c.Until, State: state})
	}
	if err := db.Walk(ctx, "windowsInventory", time.Time{}, now.Add(time.Minute), func(_ time.Time, b []byte) error {
		var pc windowsInventory
		if json.Unmarshal(b, &pc) != nil {
			return errOperation
		}
		for _, c := range pc.Certificates {
			rows = append(rows, lifecycleCert{Name: pc.Node, Subject: c.Subject, Issuer: c.Issuer, Until: c.Until, State: interval(c.Until, now)})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	slices.SortFunc(rows, func(a, b lifecycleCert) int { return a.Until.Compare(b.Until) })
	return map[string]any{"Rows": rows, "Warnings": data["Warnings"]}, nil
}
