package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"sambaadm/internal/auth"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type controlCenter struct {
	mu sync.Mutex
	db *opsdb.Store

	batches map[string]*personBatch
}
type controlInput struct {
	Absence                                                                             absenceInput
	RevokeCertificates                                                                  bool
	Reconcile                                                                           bool
	Homes                                                                               bool
	Filter                                                                              fleetFilter
	At                                                                                  time.Time
	Action, ID, Revision, Kind, Login, Owner, Priority, Comment, Status, Label, Channel string
	Confirm                                                                             bool
	Days, Wave                                                                          int
	Nodes                                                                               []string
	Task                                                                                service.FleetInput
	Settings                                                                            monitorSettings
	Schedule                                                                            schedule
	Template                                                                            personRow
	Certificate                                                                         string
	File, Format                                                                        string
}

var controlPages = map[string]string{
	"pulse": "Репликация и доступность", "review": "Проверка безопасности", "compare": "Сравнение GPO", "calendar": "Сроки сертификатов", "playbooks": "Сценарии автоматизации",
	"estate": "Реестр станций", "absences": "Календарь замещений", "continuity": "Готовность домена",
	"exchange": "Обмен инвентаризацией",
	"reports":  "Отчёты и доступность",
	"roles":    "Роли центра управления",
	"fleet":    "Состояние компьютеров",
	"tasks":    "Задачи",
	"rights":   "Матрица доступа",
	"pki":      "Сертификаты",
	"recovery": "Восстановление",
	"policies": "Версии GPO",
	"map":      "Карта домена", "incidents": "Инциденты", "score": "Оценка безопасности", "person": "Карточка сотрудника", "people": "Кадровые операции", "automation": "Планировщик", "history": "История и графики", "systems": "Парк Linux", "support": "Самодиагностика", "domains": "Домены",
}
var historyTypes = []string{"sample", "partition", "event", "job", "delivery", "configuration", "change", "score", "batch", "roleHistory", "note", "accessHistory", "exchangeLog", "metricUse"}

func (s *Server) db(ctx context.Context) (*opsdb.Store, error) {
	s.center.mu.Lock()
	defer s.center.mu.Unlock()
	if s.center.db == nil {
		d, e := opsdb.Open(ctx, s.cfg.Server.SettingsDir, s.cfg.LDAP.BaseDN, s.cfg.Server.OperationsDSNEnv)
		if e != nil {
			return nil, e
		}
		s.center.db = d
	}
	return s.center.db, nil
}
func (s *Server) CloseOperations() {
	s.center.mu.Lock()
	defer s.center.mu.Unlock()
	if s.center.db != nil {
		s.center.db.Close()
		s.center.db = nil
	}
}

// Observers may read the last samples only. They cannot trigger a scan or mutate an incident.
func (s *Server) controlAccess(w http.ResponseWriter, r *http.Request) bool {
	sess := sessionFrom(r)
	section := chi.URLParam(r, "section")
	if sess != nil && !auth.CanAdmin(sess.Role) && section != "" && s.delegatedSections(r)[section] != "" {
		return true
	}
	if r.Method == http.MethodGet && slices.Contains([]string{"score", "map", "domains"}, chi.URLParam(r, "section")) && sess != nil && !auth.CanAdmin(sess.Role) && !sess.SkipLDAPVerify && len(s.cfg.Auth.Roles.Observers) > 0 && s.svcs != nil && s.svcs.Users != nil {
		if u, e := s.svcs.Users.SelfEntry(r.Context(), sess.ObjectGUID); e == nil {
			for _, g := range u.GetAttributeValues("memberOf") {
				if hasDN(s.cfg.Auth.Roles.Observers, g) {
					return true
				}
			}
		}
	}
	return requireRole(w, r, auth.CanAdmin)
}
func (s *Server) controlPage(w http.ResponseWriter, r *http.Request) {
	if !s.controlAccess(w, r) {
		return
	}
	section := chi.URLParam(r, "section")
	if controlPages[section] == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	p := s.page(r, "nav.settings", section)
	p.Title = controlPages[section]
	if !auth.CanAdmin(p.Role) {
		p.Sections = s.delegatedSections(r)
	}
	s.render(w, "control.html", p)
}

func (s *Server) controlAPI(w http.ResponseWriter, r *http.Request) {
	if !s.controlAccess(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	section := chi.URLParam(r, "section")
	if controlPages[section] == "" {
		http.NotFound(w, r)
		return
	}
	var input controlInput
	post := r.Method == http.MethodPost
	if post {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Action == "" || len(input.Action) > 40 || strings.ContainsAny(input.Action, "\r\n") {
			writeJSON(w, 400, map[string]string{"error": "Проверьте параметры операции"})
			return
		}
	}
	if post && !auth.CanAdmin(sessionFrom(r).Role) && !slices.Contains(sectionActions[section], input.Action) {
		writeJSON(w, 403, map[string]string{"error": "Недостаточно прав для изменения"})
		return
	}
	db, err := s.db(r.Context())
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "История недоступна. Проверьте каталог настроек и подключение к БД."})
		return
	}
	actor := employeeActor(r)
	var out any
	ctx := r.Context()
	switch section {
	case "pulse", "review", "compare", "calendar", "playbooks":
		if !auth.CanAdmin(sessionFrom(r).Role) {
			err = errOperation
			break
		}
		secure := r.TLS != nil && !sessionFrom(r).SkipLDAPVerify
		switch section {
		case "pulse":
			out, err = s.pulse(ctx, db, input, secure)
		case "review":
			out, err = s.riskReview(ctx, db, input)
		case "compare":
			out, err = s.compareLive(ctx, input, actor)
		case "calendar":
			out, err = s.calendarPKI(ctx, db, input, actor, secure)
		case "playbooks":
			out, err = s.playbooks(ctx, db, input, actor, secure)
		}
	case "estate", "absences", "continuity":
		if !auth.CanAdmin(sessionFrom(r).Role) {
			err = errOperation
			break
		}
		if section == "estate" {
			out, err = s.estate(ctx, db, input)
		} else if section == "absences" {
			out, err = s.absences(ctx, db, input, actor, r.TLS != nil && !sessionFrom(r).SkipLDAPVerify)
		} else {
			out, err = s.continuity(ctx, db, input, actor, r.TLS != nil && !sessionFrom(r).SkipLDAPVerify)
		}
	case "exchange":
		if !auth.CanAdmin(sessionFrom(r).Role) || (input.Action == "glpi-send" || input.Action == "zabbix" || input.Action == "issueWindows" || input.Action == "revokeWindows") && r.TLS == nil {
			err = errOperation
			break
		}
		out, err = s.exchange(ctx, db, input, actor.Name)
	case "reports":
		if input.Action == "" {
			input.Kind = "sla"
			input.Days = 7
		} else if input.Action != "preview" {
			err = errOperation
			break
		}
		var report domainReport
		report, err = s.makeReport(ctx, db, input.Kind, input.Days, input.Filter.Text)
		total := len(report.Rows)
		report.Rows = report.Rows[:min(250, total)]
		out = struct {
			domainReport
			Total int
		}{report, total}
	case "roles":
		out, err = s.roleManager(ctx, db, input, actor)
	case "fleet":
		if input.Action == "device" && !auth.CanAdmin(sessionFrom(r).Role) {
			out, err = s.fleetOverview(ctx, db, input)
			if values, ok := out.(map[string]any); ok {
				if v, ok := values["Inventory"].(service.FleetResult); ok {
					v.GPResult = ""
					values["Inventory"] = v
				}
			}
			break
		}
		out, err = s.fleetOverview(ctx, db, input)
	case "tasks":
		out, err = s.tasks(ctx, db, input, actor.Name)
	case "rights":
		out, err = s.rights(ctx, input)
	case "pki":
		if !post {
			out, err = s.certificateRegister(ctx, input)
		} else if !auth.CanAdmin(sessionFrom(r).Role) || r.TLS == nil || sessionFrom(r).SkipLDAPVerify || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
			err = errOperation
		} else {
			out, err = s.clientPKI(ctx, db, input, actor.Name)
		}
	case "recovery":
		out, err = s.recoveryCenter(ctx, db, input)
	case "policies":
		out, err = s.policyCenter(ctx, db, input, actor)
	case "map":
		if post && input.Action != "scan" {
			err = errOperation
		} else {
			out, err = s.monitorDomain(ctx, opsInput{Action: input.Action}, false)
			if view, ok := out.(domainSnapshot); ok && !auth.CanAdmin(sessionFrom(r).Role) {
				view.Settings = monitorSettings{}
				out = view
			}
		}
	case "incidents":
		out, err = incidentAction(ctx, db, input, actor.Name)
	case "history":
		out, err = s.history(ctx, db, r, input)
	case "automation":
		out, err = s.scheduleAPI(ctx, db, input, actor)
	case "support":
		out, err = s.support(ctx, db, input)
	case "score":
		if post && input.Action != "check" {
			err = errOperation
		} else {
			out, err = s.assess(ctx, db, post)
		}
	case "person":
		if post {
			err = errOperation
		} else {
			out, err = s.person(ctx, r.URL.Query().Get("login"))
		}
	case "people":
		if input.RevokeCertificates && !auth.CanAdmin(sessionFrom(r).Role) || (input.RevokeCertificates || input.Homes || input.Action == "defer" || input.Action == "inbox" || input.Action == "hr-api") && (r.TLS == nil || sessionFrom(r).SkipLDAPVerify || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://")) {
			err = errOperation
		} else {
			out, err = s.people(ctx, db, input, actor)
		}
	case "systems":
		out, err = s.systems(ctx, db, input, actor.Name)
	case "domains":
		if post {
			err = errOperation
		} else {
			out = s.domainSites(ctx)
		}
	}
	if post && s.audit != nil {
		action := "control." + section
		if err != nil {
			s.audit.Failure(actor.Name, action, input.Action, auditPeer(r), errors.New("операция не выполнена"))
		} else {
			s.audit.Success(actor.Name, action, input.Action, auditPeer(r))
		}
	}
	if err != nil {
		code := 400
		message := err.Error()
		if errors.Is(err, opsdb.Conflict) {
			code = 409
		}
		if errors.Is(err, sql.ErrNoRows) {
			code = 404
			message = "Запись не найдена"
		}
		if strings.Contains(message, "SQL") || strings.HasPrefix(message, "pq:") {
			message = "Ошибка хранилища операций"
		}
		writeJSON(w, code, map[string]string{"error": message})
		return
	}
	writeJSON(w, 200, out)
}
func records(ctx context.Context, db *opsdb.Store, kind string, limit int) ([]opsdb.Record, error) {
	return db.List(ctx, kind, time.Time{}, time.Now().UTC().Add(time.Minute), limit)
}
func logRecord(ctx context.Context, db *opsdb.Store, kind string, value any) error {
	_, e := db.Put(ctx, kind, uuid.NewString(), "", time.Now().UTC(), value)
	return e
}
func (s *Server) history(ctx context.Context, db *opsdb.Store, r *http.Request, in controlInput) (any, error) {
	if in.Action != "" {
		if in.Action != "archive" || !in.Confirm {
			return nil, errOperation
		}
		return s.archive(ctx, db)
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	if kind == "" {
		kind = "sample"
	}
	if !slices.Contains(historyTypes, kind) || kind == "metricUse" && (sessionFrom(r) == nil || !auth.CanAdmin(sessionFrom(r).Role)) {
		return nil, errOperation
	}
	until := time.Now().UTC().Add(time.Second)
	from := until.Add(-24 * time.Hour)
	var err error
	if q.Get("from") != "" {
		from, err = time.Parse(time.RFC3339, q.Get("from"))
		if err != nil {
			return nil, errOperation
		}
	}
	if q.Get("until") != "" {
		until, err = time.Parse(time.RFC3339, q.Get("until"))
		if err != nil {
			return nil, errOperation
		}
	}
	if !until.After(from) {
		return nil, errOperation
	}
	if q.Get("archive") == "1" {
		if sessionFrom(r) == nil || !auth.CanAdmin(sessionFrom(r).Role) || len(q.Get("term")) > 256 {
			return nil, errOperation
		}
		search, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		rows, partial, e := db.SearchArchive(search, kind, from, until, strings.TrimSpace(q.Get("term")))
		if e != nil {
			return nil, errors.New("Не удалось прочитать архив. Сузьте период и проверьте целостность файлов")
		}
		return map[string]any{"Rows": rows, "Truncated": partial, "Archive": true}, nil
	}
	rows, e := db.List(ctx, kind, from, until, 10001)
	if e != nil {
		return nil, e
	}
	return map[string]any{"Rows": rows[:min(len(rows), 10000)], "Truncated": len(rows) > 10000, "Driver": db.Driver, "Days": s.keepDays()}, nil
}
func (s *Server) keepDays() int {
	if s.cfg.Server.HistoryDays < 1 {
		return 180
	}
	return s.cfg.Server.HistoryDays
}
func (s *Server) archive(ctx context.Context, db *opsdb.Store) (string, error) {
	count := 0
	cutoff := time.Now().UTC().AddDate(0, 0, -s.keepDays())
	for _, kind := range historyTypes {
		for {
			n, e := db.Archive(ctx, kind, cutoff)
			count += n
			if e != nil {
				return "", e
			}
			if n < 500 {
				break
			}
		}
	}
	return fmt.Sprintf("Архивировано записей: %d", count), nil
}
