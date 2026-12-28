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
	At                                                                                  time.Time
	Action, ID, Revision, Kind, Login, Owner, Priority, Comment, Status, Label, Channel string
	Confirm                                                                             bool
	Days, Wave                                                                          int
	Nodes                                                                               []string
	Task                                                                                service.FleetInput
	Settings                                                                            monitorSettings
	Schedule                                                                            schedule
	Template                                                                            personRow
	File, Format                                                                        string
}

var controlPages = map[string]string{
	"incidents": "Инциденты", "score": "Оценка безопасности", "person": "Карточка сотрудника", "people": "Кадровые операции", "automation": "Планировщик", "history": "История и графики", "systems": "Парк Linux", "support": "Самодиагностика", "domains": "Домены",
}
var historyTypes = []string{"sample", "event", "job", "delivery", "configuration", "change", "score", "batch", "note"}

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
func (s *Server) controlPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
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
	s.render(w, "control.html", p)
}

func (s *Server) controlAPI(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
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
	db, err := s.db(r.Context())
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "История недоступна. Проверьте каталог настроек и подключение к БД."})
		return
	}
	actor := employeeActor(r)
	var out any
	ctx := r.Context()
	switch section {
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
		out, err = s.people(ctx, db, input, actor)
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
	if !slices.Contains(historyTypes, kind) {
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
