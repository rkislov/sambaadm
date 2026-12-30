package web

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type absenceInput struct {
	Login, Kind, Deputy, Group string
	Start, End                 time.Time
}
type absence struct {
	absenceInput
	EmployeeID, Actor, Status string
	Grant                     accessRequest
}

func absenceCSV(raw string) ([]absenceInput, error) {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(raw, "\ufeff")))
	r.Comma = ';'
	head, e := r.Read()
	if e != nil || !slices.Equal(head, []string{"login", "kind", "start", "end", "deputy", "group"}) {
		return nil, errOperation
	}
	var list []absenceInput
	for {
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil || len(list) >= 100 {
			return nil, errOperation
		}
		start, e1 := time.Parse(time.RFC3339, row[2])
		end, e2 := time.Parse(time.RFC3339, row[3])
		if e1 != nil || e2 != nil {
			return nil, errOperation
		}
		list = append(list, absenceInput{row[0], row[1], row[4], row[5], start, end})
	}
	if len(list) == 0 {
		return nil, errOperation
	}
	return list, nil
}
func (s *Server) planAbsence(ctx context.Context, in absenceInput, a service.EmployeeActor, now time.Time) (absence, error) {
	var empty absence
	if !slices.Contains([]string{"leave", "trip"}, in.Kind) || !in.Start.Before(in.End) || in.End.Sub(in.Start) > 90*24*time.Hour || !in.End.After(now) || in.Start.After(now.AddDate(1, 0, 0)) || in.Login == "" || len(in.Login) > 128 || len(in.Deputy) > 128 || s.ldap == nil {
		return empty, errOperation
	}
	lookup := func(login string) (accessRequest, error) {
		row, e := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{Filter: "(&(objectClass=user)(!(objectClass=computer))(!(userAccountControl:1.2.840.113556.1.4.803:=2))(sAMAccountName=" + ldap.EscapeFilter(login) + "))", Attributes: []string{"objectGUID", "sAMAccountName"}})
		if e != nil || len(row.GetRawAttributeValue("objectGUID")) != 16 {
			return accessRequest{}, errOperation
		}
		return accessRequest{DN: row.DN, Login: row.GetAttributeValue("sAMAccountName"), UserID: hex.EncodeToString(row.GetRawAttributeValue("objectGUID")), Group: in.Group}, nil
	}
	owner, e := lookup(in.Login)
	if e != nil {
		return empty, e
	}
	item := absence{absenceInput: in, Actor: a.Name, EmployeeID: owner.UserID, Status: "scheduled"}
	if in.Deputy == "" && in.Group == "" {
		return item, nil
	}
	deputy, e := lookup(in.Deputy)
	if e != nil || owner.UserID == deputy.UserID {
		return empty, errOperation
	}
	if in.Group == "" {
		return item, nil
	}
	if s.cfg.Auth.ManagerApproval || !s.canReview(a.ID, nil, true, deputy) || !s.accessAllowed(in.Group) {
		return empty, errOperation
	}
	has, e := s.accessTarget(ctx, &owner, true)
	if e != nil || !has {
		return empty, errors.New("У сотрудника нет подтверждённого прямого членства в разрешённой группе")
	}
	deputy.GroupID = owner.GroupID
	if present, e := s.accessTarget(ctx, &deputy, true); e != nil || present {
		return empty, errors.New("Группа недоступна или замещающий уже состоит в ней")
	}
	deputy.ID = notificationDigest([]string{deputy.UserID, deputy.GroupID})
	deputy.Status = "pending"
	deputy.Until = in.End
	item.Grant = deputy
	return item, nil
}
func (s *Server) absences(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor, secure bool) (any, error) {
	now := time.Now().UTC()
	if in.Action == "" {
		rows, e := db.List(ctx, "absence", time.Time{}, now.AddDate(2, 0, 0), 500)
		if e != nil {
			return nil, e
		}
		groups := []string{}
		for _, g := range s.cfg.Auth.AccessGroups {
			if s.accessAllowed(g) && !s.cfg.Auth.ManagerApproval {
				groups = append(groups, g)
			}
		}
		return map[string]any{"Rows": rows, "Groups": groups}, nil
	}
	if !secure || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
		return nil, errors.New("Для кадровых операций требуются HTTPS и проверенный LDAPS")
	}
	if in.Action == "cancel" && in.Confirm {
		var item absence
		rev, e := db.Get(ctx, "absence", in.ID, &item)
		if e != nil || rev != in.Revision || item.Status != "scheduled" {
			return nil, opsdb.Conflict
		}
		item.Status = "cancelled"
		return db.Put(ctx, "absence", in.ID, rev, item.Start, item)
	}
	if in.Action != "preview" && in.Action != "book" {
		return nil, errOperation
	}
	inputs := []absenceInput{in.Absence}
	if in.File != "" {
		list, e := absenceCSV(in.File)
		if e != nil {
			return nil, errors.New("Проверьте CSV 1С и даты с часовым поясом")
		}
		inputs = list
	}
	var planned []absence
	for i, v := range inputs {
		item, e := s.planAbsence(ctx, v, a, now)
		if e != nil {
			return nil, fmt.Errorf("Запись %d · %w", i+1, e)
		}
		planned = append(planned, item)
	}
	hash := notificationDigest(planned)
	if in.Action == "preview" {
		return map[string]any{"Plans": planned, "Revision": hash}, nil
	}
	if !in.Confirm || in.Revision != hash {
		return nil, opsdb.Conflict
	}
	for i, item := range planned {
		id := notificationDigest([]string{item.EmployeeID, item.Start.UTC().Format(time.RFC3339Nano)})
		item.Grant.Reason = "Замещение " + id
		if _, e := db.Put(ctx, "absence", id, "", item.Start, item); e != nil {
			return nil, fmt.Errorf("Сохранено %d из %d. Проверьте календарь перед повтором", i, len(planned))
		}
	}
	return len(planned), nil
}
func (s *Server) runAbsences(ctx context.Context, db *opsdb.Store, now time.Time) {
	rows, e := db.List(ctx, "absence", now.Add(-91*24*time.Hour), now.Add(time.Millisecond), 10000)
	if e != nil {
		return
	}
	for _, r := range rows {
		var item absence
		if json.Unmarshal(r.Data, &item) != nil || item.Status != "scheduled" && item.Status != "active" {
			continue
		}
		if item.Status == "active" {
			if item.Group == "" {
				if now.Before(item.End) {
					continue
				}
				item.Status = "complete"
			} else {
				var q accessRequest
				if _, e := db.Get(ctx, "access", item.Grant.ID, &q); e != nil {
					continue
				}
				if q.Reason == item.Grant.Reason && (q.Status == "active" || q.Status == "revoking") {
					continue
				}
				item.Status = "complete"
			}
			_, _ = db.Put(ctx, "absence", r.ID, r.Revision, item.Start, item)
			continue
		}
		item.Status = "review"
		rev, e := db.Put(ctx, "absence", r.ID, r.Revision, item.Start, item)
		if e != nil {
			continue
		}
		if !now.Before(item.End) {
			item.Status = "expired"
		} else if item.Group == "" {
			item.Status = "active"
		} else if s.grantDeputy(ctx, db, item) == nil {
			item.Status = "active"
		}
		if _, err := db.Put(ctx, "absence", r.ID, rev, item.Start, item); err == nil && item.Status == "active" {
			_ = enqueueRules(ctx, db, []monitorEvent{{At: now, Kind: "absence", Key: item.Login, Message: "Начало замещения · " + item.Login}})
		}
	}
}
func (s *Server) grantDeputy(ctx context.Context, db *opsdb.Store, item absence) error {
	if s.cfg.Auth.ManagerApproval || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") || s.svcs == nil || s.svcs.Users == nil {
		return errOperation
	}
	q := item.Grant
	u, e := s.svcs.Users.SelfEntry(ctx, item.EmployeeID)
	if e != nil {
		return e
	}
	owner := accessRequest{UserID: item.EmployeeID, DN: u.DN, Group: q.Group, GroupID: q.GroupID}
	if has, e := s.accessTarget(ctx, &owner, true); e != nil || !has {
		return errOperation
	}
	var old accessRequest
	rev, e := db.Get(ctx, "access", q.ID, &old)
	if e != nil && !errors.Is(e, sql.ErrNoRows) || e == nil && old.Status != "revoked" && old.Status != "rejected" {
		return errOperation
	}
	q.Revision = rev
	return s.changeAccess(ctx, db, q, "approve", item.Actor, "scheduler")
}
