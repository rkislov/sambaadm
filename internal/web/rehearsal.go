package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

// Only typed application state is portable. No private keys, paths, or credentials.
type standbyFiles struct {
	Source  string
	Mail    *haMailConfig
	History map[string]*haHistoryState
}

func mirrorSettings(ctx context.Context, db *opsdb.Store, dir string, promote bool) error {
	var f standbyFiles
	rev, e := db.Get(ctx, "standby", "files", &f)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	host, eHost := os.Hostname()
	if eHost != nil {
		return eHost
	}
	if promote && e == nil {
		if f.Source == host {
			// Preserve the local queue when restarting on the same host.
			if _, e := os.Lstat(filepath.Join(dir, "ha-mail.json")); e == nil {
				return nil
			}
		}
		if f.Mail != nil {
			state := haMailState{Config: *f.Mail, Since: time.Now().UTC(), Outbox: map[string]haMailDelivery{}}
			if e = saveHAJSON(filepath.Join(dir, "ha-mail.json"), state); e != nil {
				return e
			}
		}
		if f.Mail == nil {
			if _, e := os.Lstat(filepath.Join(dir, "ha-mail.json")); e == nil {
				if err := saveHAJSON(filepath.Join(dir, "ha-mail.json"), haMailState{Config: haMailConfig{haSMTPConfig: haSMTPConfig{Port: 587, Security: "starttls"}}}); err != nil {
					return err
				}
			}
		}
		if f.History != nil {
			return saveHAJSON(filepath.Join(dir, "ha-history.json"), f.History)
		}
		return nil
	}
	var current standbyFiles
	current.Source = host
	var mail haMailState
	for name, target := range map[string]any{"ha-mail.json": &mail, "ha-history.json": &current.History} {
		path := filepath.Join(dir, name)
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			continue
		}
		raw, e := readRegular(path, 8<<20)
		if e != nil || json.Unmarshal(raw, target) != nil {
			return errors.New("Ошибка чтения настроек резервирования")
		}
		if name == "ha-mail.json" {
			current.Mail = &mail.Config
		}
	}
	if rev != "" && notificationDigest(f) == notificationDigest(current) {
		return nil
	}
	_, e = db.Put(ctx, "standby", "files", rev, time.Now(), current)
	return e
}

type drillResult struct {
	At      time.Time
	Backup  string
	Objects int
	Source  string
}

func (s *Server) rehearsal(ctx context.Context, db *opsdb.Store, id string) (drillResult, error) {
	var result drillResult
	if !s.backupMu.TryLock() {
		return result, errors.New("Уже выполняется проверка копии")
	}
	defer s.backupMu.Unlock()
	var receipt archiveReceipt
	if id == "" {
		list, e := records(ctx, db, "archiveReceipt", 100)
		if e != nil {
			return result, e
		}
		for _, v := range list {
			var item archiveReceipt
			if json.Unmarshal(v.Data, &item) == nil && item.Target == archiveTarget(s.cfg.Server.Archive) {
				id = v.ID
				break
			}
		}
	}
	if id == "" {
		return result, errors.New("Нет внешней копии")
	}
	if _, e := db.Get(ctx, "archiveReceipt", id, &receipt); e != nil {
		return result, e
	}
	if _, e := uuid.Parse(receipt.Backup); e != nil || filepath.Base(receipt.Backup) != receipt.Backup {
		return result, errOperation
	}
	root, e := os.MkdirTemp("", "sambaadm-drill-")
	if e != nil {
		return result, e
	}
	defer os.RemoveAll(root)
	file, e := os.OpenFile(filepath.Join(root, receipt.Backup+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return result, e
	}
	if e = errors.Join(s.readReceipt(ctx, db, id, file), file.Close()); e != nil {
		return result, e
	}
	sandbox := service.NewObjectBackupService(nil, nil, root, nil)
	b, e := sandbox.Load(receipt.Backup)
	if e != nil || !strings.EqualFold(b.BaseDN, s.cfg.LDAP.BaseDN) || len(b.Objects) == 0 {
		return result, errors.New("Ошибка разбора копии или другой домен")
	}
	result = drillResult{time.Now().UTC(), b.ID, len(b.Objects), id}
	_, e = db.Put(ctx, "drill", uuid.NewString(), "", result.At, result)
	return result, e
}

func (s *Server) EnableHandover() <-chan struct{} {
	if s.cfg.Server.Standby && s.cfg.Server.StandbySync && os.Getenv("SAMBAADM_ALLOW_HANDOVER") == "1" {
		s.handover = make(chan struct{}, 1)
	}
	return s.handover
}

func (s *Server) handoverRequest(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor) (any, error) {
	if s.handover == nil || !s.cfg.Server.StandbySync || a.ID == "" {
		return nil, errOperation
	}
	host, e := os.Hostname()
	if e != nil {
		return nil, e
	}
	now := time.Now().UTC()
	var active activeNode
	if _, e = db.Get(ctx, "activeNode", "current", &active); e != nil || active.Host != host || now.Sub(active.At) > time.Minute {
		return nil, errOperation
	}
	peers := passiveNodes(ctx, db, &active, now)
	if len(peers) != 1 || peers[0].Host != in.ID {
		return nil, errors.New("Нужен ровно один готовый резервный узел")
	}
	var digest string
	if _, e = db.Get(ctx, "passiveConfig", in.ID, &digest); e != nil || digest != standbyProfile(s.cfg) {
		return nil, errors.New("Профили панелей различаются")
	}
	if !s.backupMu.TryLock() {
		return nil, errOperation
	}
	defer s.backupMu.Unlock()
	jobs, e := records(ctx, db, "schedule", 500)
	if e != nil {
		return nil, e
	}
	for _, r := range jobs {
		var j schedule
		if json.Unmarshal(r.Data, &j) != nil || j.Lease.After(now) {
			return nil, errors.New("Дождитесь окончания задания")
		}
	}
	if !in.Confirm {
		key := uuid.NewString()
		_, e = db.Put(ctx, "handover", a.ID, "*", now, []string{key, host, in.ID, digest, now.Format(time.RFC3339)})
		return map[string]string{"Revision": key, "Host": host}, e
	}
	var p []string
	rev, e := db.Get(ctx, "handover", a.ID, &p)
	if e != nil || len(p) != 5 || p[0] != in.Revision || p[1] != host || p[2] != in.ID || p[3] != digest || in.Label != host {
		return nil, opsdb.Conflict
	}
	start, e := time.Parse(time.RFC3339, p[4])
	if e != nil || now.Sub(start) > time.Minute {
		return nil, opsdb.Conflict
	}
	if e = mirrorSettings(ctx, db, s.cfg.Server.SettingsDir, false); e != nil {
		return nil, e
	}
	if e = db.Delete(ctx, "handover", a.ID, rev); e != nil {
		return nil, e
	}
	if e = logRecord(ctx, db, "configuration", map[string]string{"From": host, "To": in.ID, "Actor": a.Name, "Action": "handover"}); e != nil {
		return nil, e
	}
	select {
	case s.handover <- struct{}{}:
		return fmt.Sprintf("Остановка %s. Проверьте нового лидера %s", host, in.ID), nil
	default:
		return nil, opsdb.Conflict
	}
}
