package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"sambaadm/internal/config"
	"sambaadm/internal/opsdb"
)

type archiveReceipt struct {
	Name, Target, Hash, Backup string
	At                         time.Time
}

func archiveTarget(c config.ArchiveTarget) string {
	return notificationDigest([]string{c.Directory, c.Endpoint, c.Bucket})
}
func archiveClient(c config.ArchiveTarget, transport http.RoundTripper) (*minio.Client, error) {
	key, secret := os.Getenv(c.AccessEnv), os.Getenv(c.SecretEnv)
	if c.Bucket == "" || key == "" || secret == "" || c.Directory != "" {
		return nil, errOperation
	}
	return minio.New(c.Endpoint, &minio.Options{Creds: credentials.NewStaticV4(key, secret, ""), Secure: true, Transport: transport})
}
func archiveIO(ctx context.Context, c config.ArchiveTarget, r archiveReceipt, raw []byte, remove bool) error {
	if archiveTarget(c) != r.Target || len(r.Hash) != 64 || r.Name != "sambaadm-"+r.Hash+".json" || filepath.Base(r.Name) != r.Name {
		return errOperation
	}
	if c.Endpoint != "" {
		client, e := archiveClient(c, nil)
		if e != nil {
			return e
		}
		return archiveS3(ctx, client, c.Bucket, r, raw, remove)
	}
	if !filepath.IsAbs(c.Directory) {
		return errOperation
	}
	root, e := os.OpenRoot(c.Directory)
	if e != nil {
		return e
	}
	defer root.Close()
	st, e := root.Stat(".")
	if e != nil || st.Mode().Perm()&0077 != 0 {
		return errors.New("требуется отдельный каталог архива с правами 0700")
	}
	if remove {
		return root.Remove(r.Name)
	}
	f, e := root.OpenFile(r.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e == nil {
		_, e = f.Write(raw)
		e = errors.Join(e, f.Sync(), f.Close())
		if e != nil {
			_ = root.Remove(r.Name)
			return e
		}
	} else if !os.IsExist(e) {
		return e
	}
	st, e = root.Lstat(r.Name)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errOperation
	}
	reader, e := root.Open(r.Name)
	if e != nil {
		return e
	}
	return checkArchive(reader, r, raw)
}
func archiveS3(ctx context.Context, client *minio.Client, bucket string, r archiveReceipt, raw []byte, remove bool) error {
	if remove {
		return client.RemoveObject(ctx, bucket, r.Name, minio.RemoveObjectOptions{})
	}
	opts := minio.PutObjectOptions{ContentType: "application/json"}
	if _, e := client.PutObject(ctx, bucket, r.Name, bytes.NewReader(raw), int64(len(raw)), opts); e != nil {
		return e
	}
	reader, e := client.GetObject(ctx, bucket, r.Name, minio.GetObjectOptions{})
	if e != nil {
		return e
	}
	return checkArchive(reader, r, raw)
}
func checkArchive(reader io.ReadCloser, r archiveReceipt, raw []byte) error {
	defer reader.Close()
	sum := sha256.New()
	n, e := io.Copy(sum, io.LimitReader(reader, int64(len(raw))+1))
	if e != nil || n != int64(len(raw)) || fmt.Sprintf("%x", sum.Sum(nil)) != r.Hash {
		return errors.New("не совпала контрольная сумма внешней копии")
	}
	return nil
}
func (s *Server) archiveSnapshot(ctx context.Context, db *opsdb.Store, id string) (archiveReceipt, error) {
	c := s.cfg.Server.Archive
	raw, e := s.objectBackupClient().Export(id)
	if e != nil {
		return archiveReceipt{}, e
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	r := archiveReceipt{Name: "sambaadm-" + hash + ".json", Backup: id, Hash: hash, At: time.Now().UTC(), Target: archiveTarget(c)}
	if e = archiveIO(ctx, c, r, raw, false); e != nil {
		return r, errors.New("Внешняя копия не подтверждена. Проверьте подключение и права хранилища")
	}
	_, e = db.Put(ctx, "archiveReceipt", r.Target+hash, "*", r.At, r)
	if e != nil || c.RetentionDays < 1 {
		return r, e
	}
	protected, e := archiveRetention(ctx, db, c, r.At)
	if e != nil {
		return r, e
	}
	expired, e := db.List(ctx, "archiveReceipt", time.Time{}, r.At.AddDate(0, 0, -c.RetentionDays), 1000)
	if e != nil {
		return r, e
	}
	for _, row := range expired {
		var old archiveReceipt
		if protected[row.ID] != "" || json.Unmarshal(row.Data, &old) != nil || old.Target != r.Target || old.Name == r.Name || row.ID != old.Target+old.Hash {
			continue
		}
		if e := archiveIO(ctx, c, old, nil, true); e != nil && !os.IsNotExist(e) {
			return r, errors.New("архив записан, ротация не завершена")
		}
		if e := db.Delete(ctx, "archiveReceipt", row.ID, row.Revision); e != nil {
			return r, e
		}
	}
	return r, nil
}

type recoveryItem struct {
	RehearsalSeconds *int64
	ID, Node, Status string
	At               time.Time
	Verified         bool
}

func (s *Server) recoveryCenter(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	cfg := s.cfg.Server.Archive
	enabled := cfg.Endpoint != "" || cfg.Directory != ""
	if in.Action != "" {
		if !enabled || in.Action != "copy" || !in.Confirm || !s.backupMu.TryLock() {
			return nil, errOperation
		}
		defer s.backupMu.Unlock()
		return s.archiveSnapshot(ctx, db, in.ID)
	}
	copies, e := s.objectBackupClient().List()
	svc := s.fullBackupClient()
	plans, f := svc.List()
	var jobs []recoveryItem
	var controllers []string
	var missing bool
	if s.svcs != nil && s.svcs.Sites != nil {
		var err error
		controllers, err = s.sambaAuditControllers(ctx)
		missing = err != nil
		included := map[string]bool{}
		for i, p := range plans {
			key := strings.ToLower(p.Controller)
			if i >= 10 && included[key] {
				continue
			}
			if i >= 10 {
				current := false
				for _, node := range controllers {
					if node == key {
						current = true
						break
					}
				}
				if !current {
					continue
				}
			}
			included[key] = true
			if strings.TrimSpace(p.ID) == "" {
				continue
			}
			item := recoveryItem{ID: p.ID, Node: p.Controller, At: p.PreparedAt, Status: "Нет связи"}
			j, err := svc.Status(ctx, p.ID)
			if err == nil {
				item.Status = j.Status
				item.RehearsalSeconds = j.RehearsalSeconds
				item.Verified = j.Status == "backed_up" && j.RestoreVerified
				if !j.Finished.IsZero() {
					item.At = j.Finished
				}
			}
			jobs = append(jobs, item)
		}
	}
	protected, err := archiveRetention(ctx, db, cfg, time.Now())
	if err != nil {
		return nil, err
	}
	receipts, err := records(ctx, db, "archiveReceipt", 100)
	return map[string]any{"Controllers": controllers, "Copies": copies, "Jobs": jobs, "Incomplete": missing || e != nil || f != nil, "Enabled": enabled, "Receipts": receipts, "Protected": protected, "Weeks": cfg.RetentionWeeks, "Months": cfg.RetentionMonths, "Retention": cfg.RetentionDays}, err
}

// Walk newest first. Protect the last verified copy in each UTC calendar
// period, in addition to the rolling window in which all copies are kept.
func archiveRetention(ctx context.Context, db *opsdb.Store, c config.ArchiveTarget, now time.Time) (map[string]string, error) {
	protected := map[string]string{}
	if c.RetentionWeeks == 0 && c.RetentionMonths == 0 {
		return protected, nil
	}
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	week := today.AddDate(0, 0, -int((today.Weekday()+6)%7)-7*(c.RetentionWeeks-1))
	month := today.AddDate(0, 1-c.RetentionMonths, 1-today.Day())
	from := week
	if month.Before(from) {
		from = month
	}
	target := archiveTarget(c)
	seen := map[string]bool{}
	err := db.WalkIDs(ctx, "archiveReceipt", from, now.Add(time.Millisecond), func(id string, at time.Time, data []byte) error {
		var r archiveReceipt
		if json.Unmarshal(data, &r) != nil || id != r.Target+r.Hash || at.UnixMilli() != r.At.UnixMilli() {
			return errors.New("повреждена запись архива, ротация остановлена")
		}
		if r.Target != target {
			return nil
		}
		year, num := at.ISOWeek()
		wk := fmt.Sprintf("%d-W%d", year, num)
		mo := at.Format("2006-01")
		if !at.Before(week) && !seen[wk] {
			protected[id] = "Неделя"
			seen[wk] = true
		}
		if !at.Before(month) && !seen[mo] {
			protected[id] = "Месяц"
			seen[mo] = true
		}
		return nil
	})
	return protected, err
}
