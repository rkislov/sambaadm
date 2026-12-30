package web

import (
	"context"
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
	"sambaadm/internal/audit"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

type operationsStore struct {
	observation sync.Mutex
	monitor     sync.Mutex
	fleet       sync.Mutex
	plans       map[string]fleetPlan
}
type opsInput struct {
	Wave       int
	Action, ID string
	Confirm    bool
	Settings   monitorSettings
	Nodes      []string
	Task       service.FleetInput
}

func (s *Server) operationsPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	section := chi.URLParam(r, "section")
	if !slices.Contains([]string{"health", "changes", "alerts", "linux"}, section) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "operations.html", s.page(r, "nav.settings", section))
}

func (s *Server) operationsAPI(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	actor := sessionFrom(r).Username
	var in opsInput
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || in.Action == "" {
			writeJSON(w, 400, map[string]string{"error": "Проверьте параметры запроса"})
			return
		}
	}
	var out any
	var err error
	section := chi.URLParam(r, "section")
	switch section {
	case "health", "alerts":
		if in.Action != "" && !(section == "health" && in.Action == "scan" || section == "alerts" && in.Action == "save" && in.Confirm) {
			err = errOperation
			break
		}
		out, err = s.monitorDomain(r.Context(), in, false)
	case "changes":
		out, err = s.directoryHistory(r.Context(), in, actor, auditPeer(r))
	case "linux":
		out, err = s.linuxFleet(r.Context(), in, actor)
	default:
		http.NotFound(w, r)
		return
	}
	if in.Action != "" && s.audit != nil && slices.Contains([]string{"save", "apply", "plan", "scan", "inventory", "restore"}, in.Action) {
		if len(in.ID) > 64 {
			in.ID = ""
		}
		action := "operations." + section + "." + in.Action
		if err != nil {
			s.audit.Failure(actor, action, in.ID, auditPeer(r), err)
		} else {
			s.audit.Success(actor, action, in.ID, auditPeer(r))
		}
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}

var errOperation = errors.New("Проверьте операцию и подтверждение")

type historyItem struct {
	ID, Actor, Target, Action string
	Time                      time.Time
	Changes                   []service.FieldChange
	Partial, Restore          bool
}

func (s *Server) directoryHistory(ctx context.Context, in opsInput, actor, ip string) (any, error) {
	if s.audit == nil {
		return nil, errors.New("Журнал недоступен")
	}
	entries, err := s.audit.Recent(2000)
	if err != nil {
		return nil, errors.New("Не удалось прочитать журнал")
	}
	rows := []historyItem{}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Result != "success" || !slices.Contains([]string{"user.update", "user.enable", "user.disable", "group.add-member", "group.remove-member"}, e.Action) {
			continue
		}
		var d service.DirectoryDelta
		raw, _ := json.Marshal(e.Details)
		if json.Unmarshal(raw, &d) != nil || (len(d.Changes) == 0 && !d.Partial) {
			continue
		}
		item := historyItem{notificationDigest(e), e.Actor, e.Target, e.Action, e.Time, d.Changes, d.Partial, e.Action == "user.update" && d.Revision != "" && d.GUID != "" && !d.Partial}
		if in.Action == "restore" && in.Confirm && in.ID == item.ID && item.Restore {
			if s.svcs == nil || s.svcs.Users == nil {
				return nil, errors.New("Каталог недоступен")
			}
			if err = s.svcs.Users.RestoreProfile(ctx, item.Target, d, actor, ip); err != nil {
				return nil, errors.New("Восстановление не подтверждено. Проверьте версию объекта и журнал аудита")
			}
			return item, nil
		}
		rows = append(rows, item)
	}
	if in.Action != "" {
		return nil, errOperation
	}
	return rows, nil
}

type fleetPlan struct {
	Initiator, Approver string
	Summary             map[string]string
	Wave                int
	Actor               string
	Expires             time.Time
	Task                service.FleetInput
	Nodes               []string
	Revisions           map[string]string
}
type fleetRow struct {
	Version     string
	Node, Error string
	Result      service.FleetResult
}
type fleetResponse struct {
	ID   string
	Rows []fleetRow
}

func (s *Server) linuxFleet(ctx context.Context, in opsInput, actor string) (any, error) {
	nodes := s.fullBackupNodes()
	if in.Action == "" {
		return map[string]any{"Nodes": nodes, "Options": service.FleetOptions()}, nil
	}
	store := &s.operations
	if !store.fleet.TryLock() {
		return nil, errors.New("Выполняется другая операция Linux")
	}
	defer store.fleet.Unlock()
	if store.plans == nil {
		store.plans = map[string]fleetPlan{}
	}
	for k, p := range store.plans {
		if !time.Now().Before(p.Expires) || p.Actor == actor && in.Action == "plan" {
			delete(store.plans, k)
		}
	}
	p := fleetPlan{Wave: in.Wave, Actor: actor, Nodes: in.Nodes, Task: in.Task, Revisions: map[string]string{}}
	p.Task.Revision = ""
	if s.cfg.Auth.DualFleet && in.Action != "inventory" {
		sess, _ := ctx.Value(sessionKey).(*auth.Session)
		if sess == nil || sess.SkipLDAPVerify || !s.activeAdmin(ctx, sess.ObjectGUID) {
			return nil, errOperation
		}
		p.Initiator = sess.ObjectGUID
	}
	switch in.Action {
	case "apply":
		var ok bool
		initiator := p.Initiator
		p, ok = store.plans[in.ID]
		if s.cfg.Auth.DualFleet && (initiator != p.Initiator || !s.approvedFleet(ctx, p)) {
			return nil, errors.New("Ожидается согласование другим администратором")
		}
		if !ok || p.Actor != actor || !in.Confirm {
			return nil, errors.New("Обновите предварительный просмотр и подтвердите применение")
		}
		delete(store.plans, in.ID)
	case "inventory", "plan":
	default:
		return nil, errOperation
	}
	if in.Action == "inventory" {
		p.Task = service.FleetInput{}
	}
	if in.Action == "plan" {
		if !slices.Contains([]string{"time", "station", "profile", "banner", "ssh", "ca", "service", "package", "repository"}, p.Task.Action) {
			return nil, errOperation
		}
		options := service.FleetOptions()
		if allowed, ok := options[p.Task.Action]; ok {
			if !slices.Contains(allowed, p.Task.Target) {
				return nil, errOperation
			}
		} else {
			p.Task.Target = ""
		}
		if p.Task.Action == "package" {
			p.Task.Value = ""
		}
		if p.Task.Action == "service" && !slices.Contains(options["action"], p.Task.Value) {
			return nil, errOperation
		}
	}
	return s.executeFleet(ctx, in, p, nodes, actor)
}
func (s *Server) executeFleet(ctx context.Context, in opsInput, p fleetPlan, nodes []string, actor string) (any, error) {
	store := &s.operations
	if in.Action == "apply" && !s.approvedFleet(ctx, p) {
		return nil, errOperation
	}
	if len(p.Nodes) == 0 || len(p.Nodes) > 64 {
		return nil, errors.New("Выберите от 1 до 64 узлов")
	}
	for i, node := range p.Nodes {
		if p.Task.Action == "station" && strings.HasPrefix(p.Task.Target, "wheel-") && !s.cfg.Auth.DualFleet {
			return nil, errors.New("Для управления wheel включите auth.dual_fleet")
		}
		if p.Task.Action == "station" && !slices.Contains(s.cfg.Server.Workstations, node) {
			return nil, errors.New("Узел не входит в server.workstations")
		}
		if !slices.Contains(nodes, node) || slices.Contains(p.Nodes[:i], node) {
			return nil, errors.New("Выберите уникальные зарегистрированные узлы")
		}
	}
	out := fleetResponse{}
	if p.Wave < 0 || p.Wave > 64 {
		return nil, errOperation
	}
	failed := false
	for i, node := range p.Nodes {
		if in.Action == "apply" && failed && p.Wave > 0 && i%p.Wave == 0 {
			for _, skip := range p.Nodes[i:] {
				out.Rows = append(out.Rows, fleetRow{Node: skip, Error: "Пропущено после ошибки предыдущей группы"})
			}
			break
		}
		row := fleetRow{Node: node}
		task := p.Task
		task.Revision = p.Revisions[node]
		err := s.svcs.Helpers.Call(ctx, node, "fleet."+in.Action, task, &row.Result)
		if err != nil {
			failed = true
			row.Error = fmt.Sprintf("Ответ helper не получен или операция не выполнена: %v", err)
		} else if row.Result.Revision != "" {
			p.Revisions[node] = row.Result.Revision
		}
		if s.audit != nil && in.Action != "inventory" {
			result := "success"
			if err != nil {
				result = "failure"
			}
			s.audit.Log(audit.Event{Actor: actor, Action: "fleet." + in.Action, Target: node, Result: result, Details: map[string]string{"operation": task.Action, "target": task.Target, "revision": task.Revision}})
		}
		if in.Action == "apply" {
			if db, e := s.db(ctx); e == nil {
				_ = logRecord(ctx, db, "configuration", map[string]any{"Node": node, "Action": task.Action, "Target": task.Target, "Revision": task.Revision, "Success": err == nil, "Actor": actor})
			}
		}
		out.Rows = append(out.Rows, row)
	}
	if in.Action == "plan" && len(p.Revisions) == len(p.Nodes) {
		out.ID = uuid.NewString()
		p.Expires = time.Now().Add(5 * time.Minute)
		if s.cfg.Auth.DualFleet {
			p.Summary = map[string]string{}
			for _, r := range out.Rows {
				p.Summary[r.Node] = r.Result.Summary
			}
		}
		store.plans[out.ID] = p
	}
	return out, nil
}
