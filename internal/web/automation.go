package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type schedule struct {
	Report                   string
	Days                     int
	BackupPlan               string
	Label, Kind, Cron, Actor string
	Nodes                    []string
	Timeout, Retries         int
	Notify, Enabled          bool
	Next, Lease              time.Time
}
type jobResult struct {
	Task, Label, Actor, Status, Result string
	Started, Finished                  time.Time
	Attempts                           int
}

var jobKinds = []string{"drill", "domain", "score", "certificates", "renew-ldaps", "renew-external", "hr", "sysvol", "lockouts", "updates", "inventory", "objects", "backup", "verify", "report", "attachments"}

func parseSchedule(j schedule) (cron.Schedule, error) {
	if j.Kind == "attachments" && (!reportPeriod(j.Days) || !slices.Contains([]string{"sla", "security", "recovery"}, j.Report)) {
		return nil, errOperation
	}
	if j.Kind == "backup" && j.Timeout < 300 {
		return nil, errors.New("Укажите для полной копии не менее 300 секунд")
	}
	if !slices.Contains(jobKinds, j.Kind) || j.Timeout < 10 || j.Timeout > 7200 || j.Retries < 0 || j.Retries > 3 || len(j.Label) > 150 || len(j.Cron) > 100 || len(strings.Fields(j.Cron)) != 5 {
		return nil, errOperation
	}
	if slices.Contains([]string{"backup", "objects", "report", "attachments", "renew-ldaps", "renew-external"}, j.Kind) && j.Retries != 0 {
		return nil, errors.New("Автоповтор недоступен для копирования и отправки отчётов")
	}
	c, e := cron.ParseStandard(j.Cron)
	if e != nil || c.Next(time.Now().UTC()).IsZero() {
		return nil, errors.New("Проверьте выражение cron из пяти полей (UTC)")
	}
	return c, nil
}
func (s *Server) scheduleAPI(ctx context.Context, db *opsdb.Store, in controlInput, actor service.EmployeeActor) (any, error) {
	now := time.Now().UTC()
	if in.Action == "" {
		tasks, e := records(ctx, db, "schedule", 500)
		if e != nil {
			return nil, e
		}
		jobs, e := records(ctx, db, "job", 100)
		return map[string]any{"Tasks": tasks, "Jobs": jobs, "Kinds": jobKinds, "Nodes": s.fullBackupNodes()}, e
	}
	if !in.Confirm {
		return nil, errOperation
	}
	if in.Action == "create" {
		j := in.Schedule
		if (j.Kind == "renew-ldaps" || j.Kind == "renew-external") && (len(s.cfg.Server.RenewLDAPS) < 2 || j.Timeout < 3600) {
			return nil, errors.New("Укажите server.renew_ldaps и тайм-аут от 3600 секунд")
		}
		j.BackupPlan = ""
		c, e := parseSchedule(j)
		if e != nil {
			return nil, e
		}
		if j.Kind == "inventory" || j.Kind == "backup" || j.Kind == "verify" {
			if !s.validGroup(j.Nodes) || j.Kind != "inventory" && len(j.Nodes) != 1 {
				return nil, errors.New("Выберите зарегистрированные узлы. Для копии требуется один DC")
			}
		} else {
			j.Nodes = nil
		}
		j.Actor = actor.Name
		j.Lease = time.Time{}
		j.Next = c.Next(now)
		j.Enabled = true
		if j.Kind == "attachments" || j.Kind == "report" || j.Notify {
			snap, e := s.monitorDomain(ctx, opsInput{}, false)
			if e != nil {
				return nil, e
			}
			cfg := snap.(domainSnapshot).Settings
			if !cfg.Enabled || len(cfg.Channels) == 0 || (j.Kind == "attachments" || j.Kind == "report") && !slices.Contains(cfg.Channels, "email") {
				return nil, errors.New("Включите уведомления. Для отчёта нужен канал email")
			}
		}
		list, e := records(ctx, db, "schedule", 500)
		if e != nil {
			return nil, e
		}
		if len(list) >= 500 {
			return nil, errors.New("Лимит 500 заданий")
		}
		return db.Put(ctx, "schedule", uuid.NewString(), "", now, j)
	}
	var j schedule
	rev, e := db.Get(ctx, "schedule", in.ID, &j)
	if e != nil {
		return nil, e
	}
	if rev != in.Revision || j.Lease.After(now) {
		return nil, opsdb.Conflict
	}
	switch in.Action {
	case "delete":
		return nil, db.Delete(ctx, "schedule", in.ID, rev)
	case "toggle":
		j.Enabled = !j.Enabled
		if j.Enabled {
			c, e := parseSchedule(j)
			if e != nil {
				return nil, e
			}
			j.Next = c.Next(now)
			j.BackupPlan = ""
		}
	case "run":
		j.Next = now
		j.Enabled = true
	default:
		return nil, errOperation
	}
	return db.Put(ctx, "schedule", in.ID, rev, now, j)
}

// Claim a single occurrence before starting it. Expired claims are marked
// interrupted instead of automatically replaying a possibly completed backup.
func (s *Server) due(ctx context.Context, db *opsdb.Store, now time.Time) {
	s.runDepartures(ctx, db, now)

	s.rollouts(ctx, db, now)
	tasks, e := records(ctx, db, "schedule", 500)
	if e != nil {
		return
	}
	for _, row := range tasks {
		if t := time.Now().UTC(); t.After(now) {
			now = t
		}
		var j schedule
		if json.Unmarshal(row.Data, &j) != nil || !j.Enabled || j.Lease.After(now) {
			continue
		}
		c, e := parseSchedule(j)
		if e != nil {
			continue
		}
		if j.Next.After(now) && j.Lease.IsZero() {
			// Resolve domain identity before the cold backup window, while LDAP is online.
			if j.Kind == "backup" && j.Next.Sub(now) <= 30*time.Minute && len(j.Nodes) == 1 && j.BackupPlan == "" {
				j.BackupPlan = "pending"
				rev, e := db.Put(ctx, "schedule", row.ID, row.Revision, now, j)
				if e != nil {
					continue
				}
				c, stop := context.WithTimeout(ctx, 30*time.Second)
				plan, e := s.fullBackupClient().Prepare(c, j.Nodes[0], j.Actor, "")
				stop()
				if e == nil {
					j.BackupPlan = plan.ID
				} else {
					j.BackupPlan = "unavailable"
				}
				_, _ = db.Put(ctx, "schedule", row.ID, rev, time.Now(), j)
			}
			continue
		}
		interrupted := !j.Lease.IsZero()
		if interrupted {
			j.BackupPlan = ""
			j.Lease = time.Time{}
		} else {
			j.Lease = now.Add(time.Duration(j.Timeout+90) * time.Second)
		}
		j.Next = c.Next(now)
		rev, e := db.Put(ctx, "schedule", row.ID, row.Revision, now, j)
		if e != nil {
			continue
		}
		result := jobResult{Task: j.Kind, Label: j.Label, Actor: j.Actor, Started: now, Status: "interrupted"}
		if interrupted {
			result.Finished = now
			_ = logRecord(ctx, db, "job", result)
			continue
		}
		result.Started = time.Now().UTC()
		s.executeJob(ctx, db, j, &result)
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		j.BackupPlan = ""
		j.Next = c.Next(time.Now().UTC())
		j.Lease = time.Time{}
		_ = logRecord(finish, db, "job", result)
		_, _ = db.Put(finish, "schedule", row.ID, rev, time.Now(), j)
		cancel()
		if ctx.Err() != nil {
			return
		}
	}
}
func (s *Server) executeJob(parent context.Context, db *opsdb.Store, j schedule, result *jobResult) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(j.Timeout)*time.Second)
	defer cancel()
	result.Status = "failed"
	for i := 0; i <= j.Retries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second * time.Duration(1<<i)):
			}
		}
		if ctx.Err() != nil {
			break
		}
		result.Attempts++
		msg, e := s.job(ctx, db, j)
		if e == nil {
			result.Status = "ok"
			result.Result = msg
			break
		}
		result.Result = "Проверка не завершена. Проверьте доступность служб и журнал операции"
		if msg != "" {
			result.Result = msg
		}
	}
	if ctx.Err() != nil {
		result.Status = "interrupted"
		result.Result = "Истекло время или сервер остановлен. Проверьте состояние операции перед повтором"
	}
	result.Finished = time.Now().UTC()
	if j.Notify && parent.Err() == nil {
		snap, e := s.monitorDomain(parent, opsInput{}, false)
		if e == nil {
			cfg := snap.(domainSnapshot).Settings
			if cfg.Enabled {
				s.deliverEvents(parent, cfg, []monitorEvent{{At: result.Finished, Kind: j.Kind, Message: j.Label + " · " + result.Status + " · " + result.Result}})
			}
		}
	}
}
func (s *Server) job(ctx context.Context, db *opsdb.Store, j schedule) (string, error) {
	switch j.Kind {
	case "drill":
		v, e := s.rehearsal(ctx, db, "")
		if e != nil {
			return "", e
		}
		return fmt.Sprintf("Изолированное чтение %s · %d объектов", v.Backup, v.Objects), nil
	case "domain":
		raw, e := s.monitorDomain(ctx, opsInput{Action: "scan"}, false)
		if e != nil {
			return "", e
		}
		snap := raw.(domainSnapshot)
		msg := fmt.Sprintf("DC: %d, предупреждений: %d", len(snap.Nodes), len(snap.Warnings))
		if len(snap.Nodes) == 0 {
			return msg, errOperation
		}
		return msg, nil
	case "sysvol":
		return s.compareSYSVOL(ctx, db)
	case "hr":
		data, format, rev, e := readInbox(s.cfg.Server.HRInbox)
		if e != nil {
			return "", e
		}
		rows, e := parsePeople(data, format, personRow{})
		if e != nil {
			return "", e
		}
		var last struct {
			Revision string
			Count    int
		}
		_, _ = db.Get(ctx, "hrInbox", "latest", &last)
		if last.Revision == rev {
			return "Кадровый файл не изменился", nil
		}
		last.Revision, last.Count = rev, len(rows)
		_, e = db.Put(ctx, "hrInbox", "latest", "*", time.Now(), last)
		return fmt.Sprintf("Новый файл кадров · %d строк · SHA-256 %s · требуется просмотр и подтверждение", len(rows), rev), e
	case "renew-ldaps", "renew-external":
		return s.renewLDAPS(ctx, db, j)
	case "certificates":
		raw, e := s.certificateRegister(ctx, controlInput{})
		if e != nil {
			return "", e
		}
		return certificateSummary(raw.(map[string]any)), nil
	case "score":
		prior, _ := records(ctx, db, "score", 1)
		raw, e := s.assess(ctx, db, true)
		if e != nil {
			return "", e
		}
		a := raw.(*service.Assessment)
		summary := fmt.Sprintf("Оценка %d/100 · проверено %d/%d", a.Score, a.Checked, a.Possible)
		var previous service.Assessment
		if len(prior) == 1 && json.Unmarshal(prior[0].Data, &previous) == nil {
			summary += fmt.Sprintf(" · изменение %+d баллов", int(a.Score)-int(previous.Score))
			if previous.Possible != a.Possible || previous.Checked != a.Checked {
				summary += " · набор проверок изменился"
			}
		}
		return summary, nil
	case "attachments":
		return s.mailReport(ctx, db, j)
	case "lockouts", "report":
		report, e := s.svcs.Users.MonitorAccounts(ctx, s.loginController())
		if e != nil {
			return "", e
		}
		msg := fmt.Sprintf("Заблокировано %d, истёк пароль у %d, истекает у %d", report.Counts["locked"], report.Counts["expired"], report.Counts["expiring"])
		if j.Kind == "lockouts" {
			return msg, nil
		}
		raw, e := s.monitorDomain(ctx, opsInput{}, false)
		if e != nil {
			return "", e
		}
		snap := raw.(domainSnapshot)
		now := time.Now().UTC()
		end := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		events, e := db.List(ctx, "event", end.AddDate(0, -1, 0), end, 10000)
		if e != nil {
			return "", e
		}
		counts := map[string]int{}
		for _, row := range events {
			var event monitorEvent
			if json.Unmarshal(row.Data, &event) == nil && !event.Cleared {
				counts[event.Kind]++
			}
		}
		msg = fmt.Sprintf("%s · события за %s (до 10000 записей) %v. Сейчас: %s", dnsFromBaseDN(s.cfg.LDAP.BaseDN), end.AddDate(0, -1, 0).Format("2006-01"), counts, msg)
		if !snap.Settings.Enabled || !slices.Contains(snap.Settings.Channels, "email") || !s.sendDomainAlert(ctx, snap.Settings, "email", msg, now) {
			return "Не удалось отправить отчёт", errOperation
		}
		return msg, nil
	case "updates":
		_, e := s.checkRelease(ctx)
		if e != nil {
			return "", e
		}
		s.release.mu.Lock()
		defer s.release.mu.Unlock()
		if s.release.available == "" {
			return "Обновлений не найдено", nil
		}
		return "Доступно " + s.release.available, nil
	case "inventory":
		raw, e := s.systems(ctx, db, controlInput{Action: "inventory", Nodes: j.Nodes}, j.Actor)
		if e != nil {
			return "", e
		}
		fail := 0
		for _, row := range raw.(fleetResponse).Rows {
			if row.Error != "" {
				fail++
				continue
			}
			r := row.Result
			if e := logRecord(ctx, db, "configuration", map[string]any{"Node": row.Node, "OS": r.OS, "Version": row.Version, "Samba": r.Samba, "Updates": r.Updates, "Policy": r.Policy, "Repository": r.Repo, "Packages": notificationDigest(r.Packages)}); e != nil {
				return "", e
			}
		}
		if fail > 0 {
			return fmt.Sprintf("Недоступно узлов: %d", fail), errOperation
		}
		return fmt.Sprintf("Проверено узлов: %d", len(j.Nodes)), nil
	case "objects":
		if !s.backupMu.TryLock() {
			return "Выполняется другое копирование", errOperation
		}
		defer s.backupMu.Unlock()
		snapshot, e := s.objectBackupClient().Create(ctx, j.Actor, "")
		if e != nil {
			return "", e
		}
		if c := s.cfg.Server.Archive; c.Directory != "" || c.Endpoint != "" {
			_, e := s.archiveSnapshot(ctx, db, snapshot.ID)
			if e != nil {
				return "Локальная копия готова, проверьте архив", e
			}
			return "Внешняя копия проверена", nil
		}
		return "Создана копия объектов", nil
	case "verify", "backup":
		if len(j.Nodes) != 1 {
			return "", errOperation
		}
		svc := s.fullBackupClient()
		if j.Kind == "verify" {
			list, e := svc.List()
			if e != nil {
				return "", e
			}
			for _, plan := range list {
				if !strings.EqualFold(plan.Controller, j.Nodes[0]) {
					continue
				}
				job, e := svc.Status(ctx, plan.ID)
				if e != nil {
					return "", e
				}
				if job.Status != "backed_up" {
					continue
				}
				if job.RestoreVerified {
					return "Подтверждена проверка восстановления " + plan.ID, nil
				}
				return "Нет подтверждения изолированного восстановления " + plan.ID, errOperation
			}
			return "Нет готовой копии", errOperation
		}
		if !s.backupMu.TryLock() {
			return "Выполняется другое копирование", errOperation
		}
		defer s.backupMu.Unlock()
		var plan *service.DomainBackupRequest
		var e error
		if _, valid := uuid.Parse(j.BackupPlan); valid == nil {
			plan, e = svc.Load(j.BackupPlan)
		} else {
			plan, e = svc.Prepare(ctx, j.Nodes[0], j.Actor, "")
		}
		if e != nil || !strings.EqualFold(plan.Controller, j.Nodes[0]) {
			return "Не удалось подтвердить контроллер перед холодной копией", errOperation
		}
		job, e := svc.Start(ctx, plan.ID, plan.PlanRevision, j.Actor, "")
		if e != nil {
			return "", e
		}
		for job.Status == "running" || job.Status == "queued" {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(5 * time.Second):
			}
			job, e = svc.Status(ctx, plan.ID)
			if e != nil {
				return "", e
			}
		}
		if job.Status != "backed_up" || !job.RestoreVerified {
			return "Копия или восстановление не подтверждены " + plan.ID, errOperation
		}
		return "Копия готова " + plan.ID, nil
	}
	return "", errOperation
}

type activeNode struct {
	Host string
	At   time.Time
}

func heartbeat(ctx context.Context, db *opsdb.Store, host string, now time.Time) error {
	var previous activeNode
	rev, e := db.Get(ctx, "activeNode", "current", &previous)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	current := activeNode{host, now.UTC()}
	if _, e = db.Put(ctx, "activeNode", "current", rev, now, current); e != nil {
		return e
	}
	if previous.Host != host || now.Sub(previous.At) > 2*time.Minute {
		return logRecord(ctx, db, "activeHistory", map[string]any{"Previous": previous, "Current": current})
	}
	return nil
}
func (s *Server) MonitorAutomation(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var archiveAt time.Time
	var workers sync.WaitGroup
	defer workers.Wait()
	var rulesBusy atomic.Bool
	var busy atomic.Bool
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			db, e := s.db(ctx)
			if e != nil {
				continue
			}
			if s.cfg.Server.Standby {
				if host, e := os.Hostname(); e == nil {
					_ = heartbeat(ctx, db, host, now)
				}
			}
			if s.cfg.Server.StandbySync {
				_ = mirrorSettings(ctx, db, s.cfg.Server.SettingsDir, false)
			}
			s.expireAccess(ctx, db, now.UTC())
			s.runAbsences(ctx, db, now.UTC())
			s.retryDelivery(ctx, db)
			if now.After(archiveAt) {
				if _, e := s.archive(ctx, db); e == nil {
					archiveAt = now.Add(24 * time.Hour)
				}
			}
			if rulesBusy.CompareAndSwap(false, true) {
				workers.Go(func() { defer rulesBusy.Store(false); s.runRules(ctx, db, now.UTC()) })
			}
			if busy.CompareAndSwap(false, true) {
				workers.Go(func() { defer busy.Store(false); s.due(ctx, db, now.UTC()) })
			}
		}
	}
}
