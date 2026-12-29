package web

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type departingUser struct{ Login, ID, Revision, HomeNode string }
type departure struct {
	Actor         service.EmployeeActor
	Approved, Due time.Time
	Items         []departingUser
}

// Consume a confirmed occurrence once. A crash or uncertain LDAP result must
// never trigger an automatic retry of account changes.
func (s *Server) runDepartures(ctx context.Context, db *opsdb.Store, now time.Time) {
	rows, e := db.List(ctx, "departures", time.Time{}, now, 20)
	if e != nil {
		return
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			return
		}
		var d departure
		if json.Unmarshal(r.Data, &d) != nil || len(d.Items) < 1 || len(d.Items) > 100 {
			continue
		}
		job := jobResult{Task: "offboard", Label: "Увольнение", Actor: d.Actor.Name, Started: time.Now().UTC(), Status: "running"}
		rev, e := db.ClaimJob(ctx, r, job.Started, job)
		if e != nil {
			continue
		}
		done := 0
		job.Status = "failed"
		for _, item := range d.Items {
			if !s.activeAdmin(ctx, d.Actor.ID) {
				break
			}
			plan, e := s.employees().ApplyScheduledOffboard(ctx, item.ID, item.Revision, d.Actor, d.Approved, d.Due)
			if e != nil || plan == nil || plan.State != "completed" {
				break
			}
			if item.HomeNode != "" {
				if _, e := s.applyHome(ctx, item.HomeNode, item.Login, "offboard", item.ID); e != nil {
					job.Result = "AD изменён. Проверьте домашнюю папку. "
					break
				}
			}
			done++
		}
		if done == len(d.Items) {
			job.Status = "ok"
		}
		job.Finished = time.Now().UTC()
		job.Result += fmt.Sprintf("Обработано %d из %d", done, len(d.Items))
		if done < len(d.Items) {
			job.Result += " · остановлено на " + d.Items[done].Login + " · проверьте журнал и актуальность плана"
		}
		_, _ = db.Put(ctx, "job", r.ID, rev, job.Finished, job)
	}
}
