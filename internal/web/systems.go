package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
	"sambaadm/internal/version"
)

func (s *Server) validGroup(nodes []string) bool {
	allowed := s.fullBackupNodes()
	if len(nodes) == 0 || len(nodes) > 64 {
		return false
	}
	for i, n := range nodes {
		if !slices.Contains(allowed, n) || slices.Contains(nodes[:i], n) {
			return false
		}
	}
	return true
}
func (s *Server) systems(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (any, error) {
	switch in.Action {
	case "":
		groups, e := records(ctx, db, "group", 500)
		if e != nil {
			return nil, e
		}
		pending, e := db.List(ctx, "rollout", time.Time{}, time.Now().Add(48*time.Hour), 500)
		return map[string]any{"Nodes": s.fullBackupNodes(), "Options": service.FleetOptions(), "Groups": groups, "Pending": pending}, e
	case "cancel":
		if !in.Confirm {
			return nil, errOperation
		}
		return nil, db.Delete(ctx, "rollout", in.ID, in.Revision)
	case "later":
		if !in.Confirm || !in.At.After(time.Now()) || time.Until(in.At) > 24*time.Hour {
			return nil, errors.New("Укажите время в пределах следующих суток")
		}
		if !s.operations.fleet.TryLock() {
			return nil, errOperation
		}
		defer s.operations.fleet.Unlock()
		plan, ok := s.operations.plans[in.ID]
		if !ok || plan.Actor != actor || time.Now().After(plan.Expires) || !slices.Contains([]string{"package", "service", "repository"}, plan.Task.Action) {
			return nil, errors.New("Обновите план службы, пакета или репозитория")
		}
		plan.Expires = in.At.Add(15 * time.Minute)
		rev, e := db.Put(ctx, "rollout", in.ID, "", in.At, plan)
		if e == nil {
			delete(s.operations.plans, in.ID)
		}
		return rev, e
	case "group":
		if !s.validGroup(in.Nodes) || strings.TrimSpace(in.Label) == "" || len(in.Label) > 150 {
			return nil, errOperation
		}
		return db.Put(ctx, "group", uuid.NewString(), "", time.Now(), map[string]any{"Label": in.Label, "Nodes": in.Nodes})
	case "remove":
		return nil, db.Delete(ctx, "group", in.ID, in.Revision)
	case "inventory", "plan", "apply":
		raw, e := s.linuxFleet(ctx, opsInput{Action: in.Action, ID: in.ID, Confirm: in.Confirm, Task: in.Task, Wave: in.Wave, Nodes: in.Nodes}, actor)
		if e != nil {
			return nil, e
		}
		response := raw.(fleetResponse)
		if in.Action == "inventory" {
			for i := range response.Rows {
				row := &response.Rows[i]
				h, err := readHelperHealth(ctx, s.svcs.Helpers, row.Node)
				if err == nil {
					row.Version = h.Version
				}
			}
		}
		return response, nil
	}
	return nil, errOperation
}

type diagnosticNode struct {
	Dependencies               *service.FleetDependencies
	Controller                 bool
	ID                         int
	Registered, Online         bool
	Version                    string
	DNS, LDAP, LDAPS, Kerberos bool
}

func (s *Server) support(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	raw, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil {
		return nil, e
	}
	cfg := raw.(domainSnapshot).Settings
	switch in.Action {
	case "test":
		if !in.Confirm || !slices.Contains(cfg.Channels, in.Channel) {
			return nil, errOperation
		}
		if e := s.validateChannels(cfg); e != nil {
			return nil, e
		}
		ok := s.sendDomainAlert(ctx, cfg, in.Channel, "Проверка канала sambaadm", time.Now().UTC())
		_ = logRecord(ctx, db, "delivery", map[string]any{"Channel": in.Channel, "Test": ok})
		if !ok {
			return nil, errors.New("Не удалось отправить тестовое сообщение")
		}
		return "Сообщение отправлено", nil
	case "":
	default:
		return nil, errOperation
	}
	nodes, e := s.sambaAuditControllers(ctx)
	dcCount := len(nodes)
	catalog := e == nil && len(nodes) > 0
	for _, n := range s.fullBackupNodes() {
		if !slices.ContainsFunc(nodes, func(x string) bool { return strings.EqualFold(x, n) }) {
			nodes = append(nodes, n)
		}
	}
	checks := make([]diagnosticNode, len(nodes))
	probeNodes(len(nodes), func(i int) {
		n := nodes[i]
		d := diagnosticNode{ID: i + 1, Controller: i < dcCount}
		if s.svcs != nil && s.svcs.Helpers != nil && s.svcs.Helpers.Has(n) {
			d.Registered = true
			h, e := readHelperHealth(ctx, s.svcs.Helpers, n)
			if e == nil {
				d.Online = true
				var checks service.FleetDependencies
				if s.svcs.Helpers.Call(ctx, n, "fleet.dependencies", struct{}{}, &checks) == nil {
					d.Dependencies = &checks
				}
				if len(h.Version) < 40 && strings.Trim(h.Version, "0123456789.v-") == "" {
					d.Version = h.Version
				}
			}
		}
		var dc dcSnapshot
		if d.Controller && smtpHostname.MatchString(n) {
			dcPorts(ctx, n, s.cfg.LDAP.LDAPCAFile(), &dc)
		}
		d.DNS = dc.DNS
		d.LDAP = dc.LDAP
		d.Kerberos = dc.Kerberos
		d.LDAPS = dc.LDAPS
		checks[i] = d
	})
	return map[string]any{"Nodes": nodes, "Channels": cfg.Channels, "Report": map[string]any{"Version": version.Version, "Database": db.Driver, "Catalog": catalog, "Checks": checks, "At": time.Now().UTC()}}, nil
}

type policyDifference struct{ Path, Node, State string }

func comparePolicies(nodes []string, lists []map[string]string) ([]policyDifference, error) {
	if len(nodes) < 2 || len(lists) != len(nodes) {
		return nil, errors.New("Нужны два контроллера")
	}
	var diff []policyDifference
	for i, list := range lists {
		if len(list) == 0 {
			return nil, fmt.Errorf("SYSVOL недоступен на %s", nodes[i])
		}
		if i == 0 {
			continue
		}
		for path, hash := range lists[0] {
			if list[path] != hash {
				state := "изменён"
				if list[path] == "" {
					state = "отсутствует"
				}
				diff = append(diff, policyDifference{path, nodes[i], state})
			}
		}
		for path := range list {
			if lists[0][path] == "" {
				diff = append(diff, policyDifference{path, nodes[i], "дополнительный"})
			}
		}
	}
	slices.SortFunc(diff, func(a, b policyDifference) int { return strings.Compare(a.Path, b.Path) })
	return diff, nil
}
func (s *Server) compareSYSVOL(ctx context.Context, db *opsdb.Store) (string, error) {
	nodes, e := s.sambaAuditControllers(ctx)
	if e != nil || len(nodes) < 2 || s.svcs.Helpers == nil {
		return "", errors.New("Нужны два контроллера с helper")
	}
	slices.Sort(nodes)
	lists := make([]map[string]string, len(nodes))
	probeNodes(len(nodes), func(i int) {
		if s.svcs.Helpers.Call(ctx, nodes[i], "fleet.policies", struct{}{}, &lists[i]) != nil {
			lists[i] = nil
		}
	})
	diff, e := comparePolicies(nodes, lists)
	if e != nil {
		return "", e
	}
	message := fmt.Sprintf("SYSVOL · относительно %s различий: %d", nodes[0], len(diff))
	e = logRecord(ctx, db, "configuration", map[string]any{"Source": nodes[0], "Count": len(diff), "Differences": diff[:min(len(diff), 1000)]})
	if e != nil {
		return "", e
	}
	return message, trackIncident(ctx, db, monitorEvent{At: time.Now().UTC(), Key: "files", Kind: "sysvol", Message: message, Cleared: len(diff) == 0})
}

// Plans are consumed once. The helper also recalculates the revision against
// the actual package transaction or service state just before each change.
func (s *Server) rollouts(ctx context.Context, db *opsdb.Store, now time.Time) {
	rows, e := db.List(ctx, "rollout", time.Time{}, now, 20)
	if e != nil || len(rows) == 0 || !s.operations.fleet.TryLock() {
		return
	}
	defer s.operations.fleet.Unlock()
	for _, row := range rows {
		var p fleetPlan
		if json.Unmarshal(row.Data, &p) != nil || ctx.Err() != nil {
			continue
		}
		if db.Delete(ctx, "rollout", row.ID, row.Revision) != nil {
			continue
		}
		result := jobResult{Task: "rollout", Label: p.Task.Action + " " + p.Task.Target, Actor: p.Actor, Started: time.Now().UTC(), Status: "expired", Result: "Окно запуска истекло"}
		if time.Now().Before(p.Expires) {
			result.Status = "failed"
			result.Attempts = 1
			result.Result = "План не выполнен"
			c, stop := context.WithTimeout(ctx, 30*time.Minute)
			raw, e := s.executeFleet(c, opsInput{Action: "apply", Confirm: true}, p, s.fullBackupNodes(), p.Actor)
			stop()
			if e == nil {
				result.Status = "ok"
				result.Result = "Операция завершена"
				for _, item := range raw.(fleetResponse).Rows {
					if item.Error != "" {
						result.Status = "failed"
						result.Result = "Проверьте журнал изменений узла " + item.Node
						break
					}
				}
			}
		}
		result.Finished = time.Now().UTC()
		_ = logRecord(ctx, db, "job", result)
	}
}
