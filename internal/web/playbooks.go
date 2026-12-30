package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	directory "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

var triggers = []string{"replication", "lock", "certificate", "backup", "service", "privilege", "spray", "expiring", "stale", "forbidden", "absence"}
var responses = []string{"notify", "incident", "sysvol", "certificates", "score", "drill", "user-mail", "schedule"}

type rule struct {
	Trigger, Action, Owner, OwnerID, Task, Spec, Label string
	Enabled                                            bool
}
type execution struct {
	Rule, Revision, Trigger, Subject, Action, Status, Result, Actor, TaskRevision string
	At                                                                            time.Time
}

func taskSpec(j schedule) string {
	j.Next = time.Time{}
	j.Lease = time.Time{}
	j.BackupPlan = ""
	return notificationDigest(j)
}
func allowedJob(j schedule) bool {
	return j.Enabled && slices.Contains([]string{"backup", "renew-ldaps", "renew-external", "inventory", "objects", "verify"}, j.Kind)
}
func (s *Server) playbooks(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor, secure bool) (any, error) {
	now := time.Now().UTC()
	if in.Action == "" {
		rules, e := records(ctx, db, "rule", 500)
		if e != nil {
			return nil, e
		}
		runs, e := records(ctx, db, "execution", 150)
		if e != nil {
			return nil, e
		}
		jobs, e := records(ctx, db, "schedule", 500)
		if e != nil {
			return nil, e
		}
		tasks := map[string]string{}
		for _, v := range jobs {
			var j schedule
			if json.Unmarshal(v.Data, &j) == nil && allowedJob(j) {
				tasks[v.ID] = j.Label + " · " + j.Kind + " · " + strings.Join(j.Nodes, ", ")
			}
		}
		return map[string]any{"Rules": rules, "Runs": runs, "Tasks": tasks, "Events": triggers, "Actions": responses}, nil
	}
	if !secure || !in.Confirm || a.ID == "" {
		return nil, errOperation
	}
	switch in.Action {
	case "save":
		if list, e := records(ctx, db, "rule", 500); e != nil || len(list) >= 500 {
			return nil, errOperation
		}
		if !slices.Contains(triggers, in.Kind) || !slices.Contains(responses, in.Status) || in.Status == "user-mail" && in.Kind != "expiring" {
			return nil, errOperation
		}
		r := rule{Trigger: in.Kind, Action: in.Status, Owner: a.Name, OwnerID: a.ID, Enabled: true}
		if in.Status == "schedule" {
			var job schedule
			if _, e := db.Get(ctx, "schedule", in.ID, &job); e != nil || !allowedJob(job) {
				return nil, errOperation
			}
			r.Task = in.ID
			r.Spec = taskSpec(job)
			r.Label = job.Label + " · " + job.Kind + " · " + strings.Join(job.Nodes, ", ")
		}
		id := notificationDigest([]string{r.Trigger, r.Action, r.Task})
		return db.Put(ctx, "rule", id, "", now, r)
	case "toggle", "delete":
		var r rule
		rev, e := db.Get(ctx, "rule", in.ID, &r)
		if e != nil || rev != in.Revision {
			return nil, opsdb.Conflict
		}
		if in.Action == "delete" {
			return nil, db.Delete(ctx, "rule", in.ID, rev)
		}
		r.Enabled = !r.Enabled
		r.Owner = a.Name
		r.OwnerID = a.ID
		return db.Put(ctx, "rule", in.ID, rev, now, r)
	case "approve", "cancel":
		var run execution
		rev, e := db.Get(ctx, "execution", in.ID, &run)
		if e != nil || rev != in.Revision || run.Status != "pending" {
			return nil, opsdb.Conflict
		}
		run.Actor = a.Name
		if in.Action == "cancel" {
			run.Status = "cancelled"
			return db.Put(ctx, "execution", in.ID, rev, now, run)
		}
		var r rule
		rr, e := db.Get(ctx, "rule", run.Rule, &r)
		if e != nil || !r.Enabled || rr != run.Revision || r.Action != "schedule" || r.OwnerID == a.ID || strings.EqualFold(r.Owner, a.Name) || now.Sub(run.At) > 24*time.Hour {
			return nil, errors.New("Нужен другой администратор и действующее правило. Срок согласования 24 часа")
		}
		var job schedule
		jr, e := db.Get(ctx, "schedule", r.Task, &job)
		if e != nil || jr != run.TaskRevision || !allowedJob(job) || taskSpec(job) != r.Spec {
			return nil, opsdb.Conflict
		}
		run.Status = "running"
		claim, e := db.Put(ctx, "execution", in.ID, rev, now, run)
		if e != nil {
			return nil, e
		}
		_, e = s.scheduleAPI(ctx, db, controlInput{Action: "run", ID: r.Task, Revision: jr, Confirm: true}, a)
		run.Status = "queued"
		if e != nil {
			run.Status = "failed"
			run.Result = "Не удалось поставить задание в очередь"
		}
		_, saveErr := db.Put(ctx, "execution", in.ID, claim, now, run)
		return true, errors.Join(e, saveErr)
	}
	return nil, errOperation
}

// Claim exactly once per rule and event. A lost reply never causes a second send.
func enqueueRules(ctx context.Context, db *opsdb.Store, events []monitorEvent) error {
	rules, e := records(ctx, db, "rule", 500)
	if e != nil {
		return e
	}
	for _, row := range rules {
		var r rule
		if json.Unmarshal(row.Data, &r) != nil || !r.Enabled {
			continue
		}
		for _, event := range events {
			if event.Cleared || event.Kind != r.Trigger || event.At.Before(row.At.Truncate(time.Millisecond)) {
				continue
			}
			id := notificationDigest([]any{row.ID, event.Kind, event.Key, event.At})
			x := execution{Rule: row.ID, Revision: row.Revision, Trigger: r.Trigger, Subject: event.Key, At: event.At, Action: r.Action, Status: "ready", Result: event.Message}
			if r.Action == "schedule" {
				var job schedule
				rev, e := db.Get(ctx, "schedule", r.Task, &job)
				if e != nil || !allowedJob(job) || r.Spec != taskSpec(job) {
					continue
				}
				x.Status = "pending"
				x.TaskRevision = rev
				x.Result = r.Label
			}
			if _, e := db.Put(ctx, "execution", id, "", x.At, x); e != nil && !errors.Is(e, opsdb.Conflict) {
				return e
			}
		}
	}
	return nil
}

func (s *Server) runRules(ctx context.Context, db *opsdb.Store, now time.Time) {
	runs, err := db.List(ctx, "execution", now.Add(-time.Hour), now.Add(time.Second), 10000)
	if err != nil {
		return
	}
	limit := 20
	for i := len(runs) - 1; i >= 0 && limit > 0; i-- {
		v := runs[i]
		var x execution
		if json.Unmarshal(v.Data, &x) != nil || x.Status != "ready" {
			continue
		}
		var r rule
		rev, e := db.Get(ctx, "rule", x.Rule, &r)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			continue
		}
		if !r.Enabled || r.Action != x.Action || rev != x.Revision {
			x.Status = "cancelled"
			_, _ = db.Put(ctx, "execution", v.ID, v.Revision, now, x)
			continue
		}
		x.Status = "running"
		x.Actor = r.Owner
		claim, e := db.Put(ctx, "execution", v.ID, v.Revision, now, x)
		if e != nil {
			continue
		}
		limit--
		c, stop := context.WithTimeout(ctx, 2*time.Minute)
		msg, e := s.runResponse(c, db, x)
		stop()
		x.Status = "done"
		x.Result = msg
		if e != nil {
			x.Status = "failed"
			x.Result = "Ошибка выполнения. Проверьте подключение и журнал"
		}
		_, _ = db.Put(ctx, "execution", v.ID, claim, time.Now(), x)
	}
}
func (s *Server) runResponse(ctx context.Context, db *opsdb.Store, x execution) (string, error) {
	switch x.Action {
	case "incident":
		return "Создан или дополнен инцидент", trackIncident(ctx, db, monitorEvent{At: x.At, Kind: "rule-" + x.Trigger, Key: x.Subject, Message: x.Result})
	case "notify", "user-mail":
		raw, e := s.monitorDomain(ctx, opsInput{}, false)
		if e != nil {
			return "", e
		}
		settings := raw.(domainSnapshot).Settings
		if !settings.Enabled || len(settings.Channels) == 0 {
			return "", errOperation
		}
		message := x.Trigger + " · " + x.Result
		if x.Action == "user-mail" {
			if s.ldap == nil || x.Trigger != "expiring" || !slices.Contains(settings.Channels, "email") {
				return "", errOperation
			}
			user, e := s.ldap.SearchOne(ctx, directory.SearchOptions{Filter: "(&(objectClass=user)(!(objectClass=computer))(sAMAccountName=" + ldap.EscapeFilter(x.Subject) + "))", Attributes: []string{"mail"}})
			if e != nil {
				return "", e
			}
			addr := user.GetAttributeValue("mail")
			if !mailAddress(addr) || !strings.HasSuffix(strings.ToLower(addr), "@"+strings.ToLower(dnsFromBaseDN(s.cfg.LDAP.BaseDN))) {
				return "", errOperation
			}
			settings.Email = addr
			settings.Channels = []string{"email"}
			message = "Срок действия вашего доменного пароля скоро закончится. Используйте штатную процедуру смены пароля."
		}
		for _, channel := range settings.Channels {
			if !s.sendDomainAlert(ctx, settings, channel, message, x.At) {
				return "", errOperation
			}
		}
		return "Передано в настроенные каналы", nil
	case "sysvol", "certificates", "score", "drill":
		return s.job(ctx, db, schedule{Kind: x.Action, Actor: x.Actor})
	}
	return "", errOperation
}

func (s *Server) stationSignals(ctx context.Context, db *opsdb.Store, m *monitorState) error {
	rules, e := records(ctx, db, "rule", 500)
	if e != nil {
		return e
	}
	wanted := map[string]bool{}
	for _, v := range rules {
		var r rule
		if json.Unmarshal(v.Data, &r) == nil && r.Enabled {
			wanted[r.Trigger] = true
		}
	}
	if wanted["expiring"] && s.svcs != nil && s.svcs.Users != nil {
		users, err := s.svcs.Users.MonitorAccounts(ctx, s.loginController())
		if err != nil {
			return err
		}
		for _, u := range users.Rows {
			if u.Password != "unknown" {
				m.signal("expiring", u.Login, u.Password == "expiring" && u.Enabled != nil && *u.Enabled, "Истекает пароль · "+u.Login)
			}
		}
	}
	if !wanted["stale"] && !wanted["forbidden"] {
		return nil
	}
	rows, e := s.estate(ctx, db, controlInput{})
	if e != nil {
		return e
	}
	for _, v := range rows.([]estateRow) {
		if wanted["stale"] {
			m.signal("stale", v.Node, v.Offline || v.At.IsZero() || m.At.Sub(v.At) > 48*time.Hour, fmt.Sprintf("Нет свежего отчёта · %s", v.Node))
		}
		if wanted["forbidden"] {
			m.signal("forbidden", v.Node, v.Forbidden != "", "Проверьте запрещённое ПО · "+v.Node)
		}
	}
	return nil
}
