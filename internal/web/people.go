package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/xuri/excelize/v2"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type personRow struct {
	managed                                                               []string
	EmployeeID, Login, DisplayName, Department, Title, Mail, OU, CopyFrom string
}
type personResult struct {
	Certificates       []departureCert
	Login, Error, Home string
	Plan               *service.EmployeePlan
}
type personBatch struct {
	RevokeCertificates bool
	HomeNode           string
	ID                 string
	Expires            time.Time
	Rows               []personResult
	Bulk               *service.BulkUserPlan
	actor              string
	days               int
}

func parsePeople(data, format string, defaults personRow) ([]personRow, error) {
	raw, e := base64.StdEncoding.DecodeString(data)
	if e != nil || len(raw) > 3<<20 {
		return nil, errOperation
	}
	var next func() ([]string, error)
	switch format {
	case "csv":
		if !utf8.Valid(raw) {
			return nil, errors.New("Требуется CSV в UTF-8")
		}
		rd := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
		if bytes.Contains(bytes.SplitN(raw, []byte("\n"), 2)[0], []byte(";")) {
			rd.Comma = ';'
		}
		next = rd.Read
	case "xlsx":
		f, e := excelize.OpenReader(bytes.NewReader(raw), excelize.Options{UnzipSizeLimit: 24 << 20, UnzipXMLSizeLimit: 4 << 20})
		if e != nil {
			return nil, errors.New("Проверьте размер и формат XLSX")
		}
		defer f.Close()
		if f.SheetCount != 1 {
			return nil, errors.New("Оставьте ровно один лист XLSX")
		}
		rows, e := f.Rows(f.GetSheetName(0))
		if e != nil {
			return nil, errOperation
		}
		defer rows.Close()
		next = func() ([]string, error) {
			if rows.Next() {
				return rows.Columns()
			}
			if rows.Error() != nil {
				return nil, rows.Error()
			}
			return nil, io.EOF
		}
	default:
		return nil, errOperation
	}
	header, e := next()
	if e != nil {
		return nil, errOperation
	}
	seen := map[string]bool{}
	for i, k := range header {
		k = strings.ToLower(strings.TrimSpace(k))
		if !slices.Contains([]string{"employeeid", "login", "displayname", "department", "title", "mail", "ou", "copyfrom"}, k) || seen[k] {
			return nil, errors.New("Неизвестный или повторный столбец. Уберите пароли и лишние поля")
		}
		seen[k] = true
		header[i] = k
	}
	if !seen["login"] && !seen["employeeid"] {
		return nil, errors.New("Нужен login или employeeID")
	}
	var result []personRow
	users := map[string]bool{}
	staff := map[string]bool{}
	for {
		cols, err := next()
		if err == io.EOF {
			break
		}
		if err != nil || len(cols) > len(header) || len(result) >= 100 {
			return nil, errors.New("Проверьте строки файла, максимум 100 записей")
		}
		r := defaults
		r.Login = ""
		r.EmployeeID = ""
		for i, v := range cols {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if len(v) > 2048 || strings.HasPrefix(v, "=") {
				return nil, errOperation
			}
			switch header[i] {
			case "employeeid":
				r.EmployeeID = v
			case "login":
				r.Login = v
			case "displayname":
				r.DisplayName = v
			case "department":
				r.Department = v
			case "title":
				r.Title = v
			case "mail":
				r.Mail = v
			case "ou":
				r.OU = v
			case "copyfrom":
				r.CopyFrom = v
			}
		}
		key := strings.ToLower(r.Login)
		id := strings.ToLower(r.EmployeeID)
		if id != "" && (staff[id] || len([]rune(id)) > 16) {
			return nil, fmt.Errorf("Строка %d: повтор или неверная длина employeeID", len(result)+2)
		}
		staff[id] = true
		if key == "" && id == "" || key != "" && users[key] {
			return nil, fmt.Errorf("Строка %d: отсутствует или повторяется логин", len(result)+2)
		}
		users[key] = true
		result = append(result, r)
	}
	if len(result) == 0 {
		return nil, errOperation
	}
	return result, nil
}
func previewPerson(ctx context.Context, svc *service.EmployeeService, actor service.EmployeeActor, kind string, r personRow, resources ...string) (*service.EmployeePlan, error) {
	if kind == "handoff" {
		if len(resources) == 0 || r.CopyFrom == "" || strings.EqualFold(r.CopyFrom, r.Login) {
			return nil, errors.New("Укажите получателя, источник copyFrom и разрешённые группы server.job_resources")
		}
		source, e := svc.Context(ctx, r.CopyFrom, "", actor)
		if e != nil {
			return nil, e
		}
		groups := resourceGroups(source.Groups, resources)
		if len(groups) == 0 {
			return nil, errors.New("У источника нет прямых групп из списка ресурсов")
		}
		return svc.Preview(ctx, service.EmployeeInput{Scenario: "transfer", EmployeeID: r.EmployeeID, Login: r.Login, AddGroups: groups}, actor)
	}
	input := service.EmployeeInput{Scenario: kind, EmployeeID: r.EmployeeID, Login: r.Login, DisplayName: r.DisplayName, ForceChange: kind == "join"}
	if r.OU != "" {
		p, e := svc.Parent(ctx, r.OU)
		if e != nil {
			return nil, e
		}
		input.Parent = &p
	}
	if r.Mail != "" {
		input.Mail = &r.Mail
	}
	if r.Title != "" {
		input.Title = &r.Title
	}
	if r.Department != "" {
		input.Department = &r.Department
	}
	if kind == "offboard" && r.CopyFrom != "" {
		return nil, errOperation
	}
	if r.CopyFrom != "" || kind == "offboard" {
		source := r.CopyFrom
		if kind == "offboard" {
			source = r.Login
		}
		p, e := svc.Context(ctx, source, "", actor)
		if e != nil {
			return nil, e
		}
		for _, g := range p.Groups {
			if g.Primary {
				continue
			}
			if kind == "offboard" {
				input.RemoveGroups = append(input.RemoveGroups, g)
			} else {
				input.AddGroups = append(input.AddGroups, g)
			}
		}
	}
	for _, name := range resources {
		refs, e := svc.Choices(ctx, "group", name)
		if e != nil {
			return nil, e
		}
		i := slices.IndexFunc(refs, func(g service.EmployeeRef) bool { return strings.EqualFold(name, g.Name) })
		if i < 0 {
			return nil, errors.New("Уточните группу ресурсов для этой должности")
		}
		if !slices.ContainsFunc(input.AddGroups, func(g service.EmployeeRef) bool { return g.ID == refs[i].ID }) {
			input.AddGroups = append(input.AddGroups, refs[i])
		}
	}
	if len(r.managed) > 0 {
		if kind != "transfer" || len(resources) == 0 || r.CopyFrom != "" {
			return nil, errors.New("Для пересмотра прав укажите должность с настроенными группами без copyFrom")
		}
		current, e := svc.Context(ctx, r.Login, "", actor)
		if e != nil {
			return nil, e
		}
		for _, g := range resourceGroups(current.Groups, r.managed) {
			if !slices.ContainsFunc(input.AddGroups, func(a service.EmployeeRef) bool { return a.ID == g.ID }) {
				input.RemoveGroups = append(input.RemoveGroups, g)
			}
		}
	}
	return svc.Preview(ctx, input, actor)
}
func readInbox(path string) (string, string, string, error) {
	raw, e := readRegular(path, 3000000)
	if e != nil {
		return "", "", "", errors.New("Укажите доступный файл server.hr_inbox размером до 3 МБ")
	}
	return base64.StdEncoding.EncodeToString(raw), strings.TrimPrefix(filepath.Ext(path), "."), fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}
func (s *Server) people(ctx context.Context, db *opsdb.Store, in controlInput, actor service.EmployeeActor) (any, error) {
	switch in.Action {
	case "":
		return records(ctx, db, "template", 200)
	case "template":
		if strings.TrimSpace(in.Label) == "" || len(in.Label) > 150 || in.Template.EmployeeID != "" || in.Template.Login != "" || in.Template.Mail != "" || in.Template.DisplayName != "" {
			return nil, errOperation
		}
		return db.Put(ctx, "template", uuid.NewString(), "", time.Now(), map[string]any{"Label": in.Label, "Defaults": in.Template})
	case "remove":
		return nil, db.Delete(ctx, "template", in.ID, in.Revision)
	case "hr-api":
		raw, e := connector(ctx, "HR", nil)
		if e != nil {
			return nil, e
		}
		in.File, in.Format = base64.StdEncoding.EncodeToString(raw), "csv"
	case "inbox":
		data, format, rev, e := readInbox(s.cfg.Server.HRInbox)
		if e != nil {
			return nil, e
		}
		if in.Revision != "" && in.Revision != rev {
			return nil, opsdb.Conflict
		}
		in.File, in.Format = data, format
	case "pending":
		return db.List(ctx, "departures", time.Time{}, time.Now().Add(31*24*time.Hour), 200)
	case "cancel":
		if !in.Confirm || in.Revision == "" {
			return nil, errOperation
		}
		return true, db.Delete(ctx, "departures", in.ID, in.Revision)
	case "preview", "apply", "inactive", "defer":
	default:
		return nil, errOperation
	}
	svc := s.employees()
	owner := actor.Name + "/" + actor.ID
	s.center.mu.Lock()
	if s.center.batches == nil {
		s.center.batches = map[string]*personBatch{}
	}
	for id, b := range s.center.batches {
		if time.Now().After(b.Expires) {
			delete(s.center.batches, id)
		}
	}
	batch := s.center.batches[in.ID]
	if (in.Action == "apply" || in.Action == "defer") && batch != nil && batch.actor == owner && in.Confirm && in.RevokeCertificates == batch.RevokeCertificates && in.Homes == (batch.HomeNode != "") {
		delete(s.center.batches, in.ID)
	} else {
		batch = nil
	}
	s.center.mu.Unlock()
	if in.Action == "defer" {
		now := time.Now().UTC()
		if batch == nil || batch.RevokeCertificates || batch.Bulk != nil || len(batch.Rows) == 0 || !in.At.After(now) || in.At.Sub(now) > 30*24*time.Hour || !s.activeAdmin(ctx, actor.ID) {
			return nil, errOperation
		}
		d := departure{Actor: actor, Approved: now, Due: in.At}
		for _, r := range batch.Rows {
			if r.Plan == nil || r.Plan.Scenario != "offboard" || r.Plan.State != "ready" || r.Plan.NeedsPassword || !r.Plan.Expires.After(now) {
				return nil, errOperation
			}
			d.Items = append(d.Items, departingUser{Login: r.Login, ID: r.Plan.ID, Revision: r.Plan.Revision, HomeNode: batch.HomeNode})
		}
		return db.Put(ctx, "departures", batch.ID, "", in.At, d)
	}
	if in.Action == "apply" {
		if batch == nil {
			return nil, errors.New("Запросите новый план и подтвердите изменения")
		}
		if batch.Bulk != nil {
			eligible, e := s.svcs.Users.InactiveLogins(ctx, s.loginController(), batch.days)
			if e != nil {
				return nil, e
			}
			for _, item := range batch.Bulk.Items {
				if item.State == "ready" && !slices.Contains(eligible, item.Login) {
					return nil, opsdb.Conflict
				}
			}
			p, e := svc.BulkApply(ctx, batch.Bulk.ID, batch.Bulk.Revision, actor)
			if e != nil {
				return nil, e
			}
			batch.Bulk = p
		} else {
			for i, item := range batch.Rows {
				if item.Plan == nil {
					continue
				}
				password := ""
				if item.Plan.NeedsPassword {
					password = uuid.NewString() + "Aa9!"
				}
				plan, e := svc.Apply(ctx, item.Plan.ID, item.Plan.Revision, password, actor)
				if e != nil {
					batch.Rows[i].Error = e.Error()
				}
				batch.Rows[i].Plan = plan
				if e == nil && batch.RevokeCertificates && plan != nil && plan.Scenario == "offboard" && plan.State == "completed" {
					for j, c := range item.Certificates {
						_, err := s.clientPKI(ctx, db, controlInput{Action: "revoke", ID: c.ID, Revision: c.revision, Confirm: true}, actor.Name)
						if err != nil {
							batch.Rows[i].Error = "AD изменён, отзыв части сертификатов не подтверждён. Проверьте раздел сертификатов"
							continue
						}
						batch.Rows[i].Certificates[j].Revoked = true
					}
				}
				if e == nil && batch.HomeNode != "" && plan != nil && plan.State == "completed" {
					status, err := s.applyHome(ctx, batch.HomeNode, item.Login, plan.Scenario, plan.ID)
					batch.Rows[i].Home = status
					if err != nil {
						batch.Rows[i].Error = "AD изменён, состояние домашней папки не подтверждено. Проверьте helper и NSS."
					}
				}
			}
		}
		batch.ID = ""
		_ = logRecord(ctx, db, "batch", map[string]any{"Actor": actor.Name, "Result": batch})
		return batch, nil
	}
	batch = &personBatch{actor: owner, ID: uuid.NewString(), Expires: time.Now().Add(10 * time.Minute)}
	if in.RevokeCertificates && in.Kind != "offboard" {
		return nil, errOperation
	}
	batch.RevokeCertificates = in.RevokeCertificates
	if in.Action == "inactive" {
		users, e := s.svcs.Users.InactiveLogins(ctx, s.loginController(), in.Days)
		if e != nil {
			return nil, e
		}
		if len(users) == 0 || len(users) > 100 {
			return nil, fmt.Errorf("Найдено %d записей. Выберите период для 1–100 пользователей", len(users))
		}
		batch.days = in.Days
		batch.Bulk, e = svc.BulkPreview(ctx, "disable", users, actor)
		if e != nil {
			return nil, e
		}
	} else {
		if in.Homes {
			node := s.cfg.Server.HomeNode
			if node == "" || s.svcs == nil || s.svcs.Helpers == nil || !s.svcs.Helpers.Has(node) || !slices.Contains([]string{"join", "offboard"}, in.Kind) {
				return nil, errors.New("Проверьте server.home_node и выберите приём или увольнение")
			}
			batch.HomeNode = node
		}
		rows, e := parsePeople(in.File, in.Format, in.Template)
		if e != nil {
			return nil, e
		}
		seen := map[string]bool{}
		for _, row := range rows {
			row.Login, e = svc.ResolveStaffID(ctx, row.EmployeeID, row.Login, in.Kind == "join")
			if e != nil {
				return nil, e
			}
			key := strings.ToLower(row.Login)
			if seen[key] {
				return nil, errors.New("Несколько строк ссылаются на одну учётную запись")
			}
			seen[key] = true
			if in.Reconcile {
				if in.Kind != "transfer" || len(s.cfg.Server.JobResources) == 0 {
					return nil, errOperation
				}
				for _, list := range s.cfg.Server.JobResources {
					row.managed = append(row.managed, list...)
				}
			}
			var groups []string
			if in.Kind == "handoff" {
				for _, list := range s.cfg.Server.JobResources {
					groups = append(groups, list...)
				}
			} else if in.Kind != "offboard" && row.Title != "" {
				groups = s.cfg.Server.JobResources[strings.ToLower(row.Title)]
			}
			p, e := previewPerson(ctx, svc, actor, in.Kind, row, groups...)
			result := personResult{Login: row.Login, Plan: p}
			if e != nil {
				result.Error = e.Error()
				batch.ID = ""
			}
			batch.Rows = append(batch.Rows, result)
		}
	}
	if batch.ID != "" && batch.RevokeCertificates {
		if _, _, e := s.externalAuthority(); e != nil {
			return nil, errors.New("Укажите УЦ для отзыва клиентских сертификатов")
		}
		if e := planRevocations(ctx, db, batch); e != nil {
			return nil, e
		}
	}
	if batch.ID != "" {
		s.center.mu.Lock()
		for id, b := range s.center.batches {
			if b.actor == owner {
				delete(s.center.batches, id)
			}
		}
		s.center.batches[batch.ID] = batch
		s.center.mu.Unlock()
	}
	return batch, nil
}

func (s *Server) applyHome(ctx context.Context, node, login, action, id string) (string, error) {
	if node == "" || node != s.cfg.Server.HomeNode || s.svcs == nil || s.svcs.Helpers == nil || !s.svcs.Helpers.Has(node) {
		return "", errOperation
	}
	var status string
	err := s.svcs.Helpers.Call(ctx, node, "employee.home", service.HomeRequest{Login: login, Action: action, ID: id}, &status)
	return status, err
}

func resourceGroups(groups []service.EmployeeRef, allowed []string) []service.EmployeeRef {
	var out []service.EmployeeRef
	for _, g := range groups {
		if !g.Primary && slices.ContainsFunc(allowed, func(name string) bool { return name != "" && strings.EqualFold(g.Name, name) }) {
			out = append(out, g)
		}
	}
	return out
}

type departureCert struct {
	ID, Serial string
	Revoked    bool
	revision   string
}

// Freeze the exact IDs and record revisions for confirmation. Never include a
// new certificate issued after the preview, or send PEM data to the HR page.
func planRevocations(ctx context.Context, db *opsdb.Store, b *personBatch) error {
	now := time.Now()
	users := map[string]int{}
	for i, r := range b.Rows {
		users[strings.ToLower(r.Login)] = i
	}
	var ids []string
	e := db.WalkIDs(ctx, "clientCert", time.Time{}, now.Add(time.Second), func(id string, _ time.Time, raw []byte) error {
		var c clientCertificate
		if json.Unmarshal(raw, &c) != nil || c.Fingerprint != id {
			return errOperation
		}
		if _, ok := users[strings.ToLower(c.Name)]; ok && c.Kind == "user" && c.Revoked.IsZero() && now.Before(c.Until) {
			ids = append(ids, id)
			if len(ids) > 100 {
				return errors.New("Сократите план до 100 сертификатов")
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	for _, id := range ids {
		var c clientCertificate
		rev, e := db.Get(ctx, "clientCert", id, &c)
		i, ok := users[strings.ToLower(c.Name)]
		if e != nil || !ok || c.Kind != "user" || c.Fingerprint != id || !c.Revoked.IsZero() {
			return opsdb.Conflict
		}
		b.Rows[i].Certificates = append(b.Rows[i].Certificates, departureCert{ID: id, Serial: c.Serial, revision: rev})
	}
	return nil
}
