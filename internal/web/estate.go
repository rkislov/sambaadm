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

	"sambaadm/internal/opsdb"
)

type equipment struct {
	Vendor, Model, Serial, CPU string
	RAM                        uint64
}
type inventoryChange struct {
	At             time.Time
	Hardware       []string
	Added, Removed []string
	More           int
}

func changes(prev []inventoryChange, at time.Time, before, after equipment, old, latest []string) []inventoryChange {
	c := inventoryChange{At: at}
	for _, pair := range [][3]string{{"Производитель", before.Vendor, after.Vendor}, {"Модель", before.Model, after.Model}, {"Серийный номер", before.Serial, after.Serial}, {"CPU", before.CPU, after.CPU}, {"RAM", fmt.Sprint(before.RAM), fmt.Sprint(after.RAM)}} {
		if pair[1] != pair[2] {
			c.Hardware = append(c.Hardware, pair[0]+" · "+pair[1]+" → "+pair[2])
		}
	}
	diff := func(a, b []string) []string {
		present := map[string]bool{}
		for _, p := range b {
			present[p] = true
		}
		var out []string
		for _, p := range a {
			if !present[p] {
				present[p] = true
				if len(out) < 30 {
					out = append(out, p)
				} else {
					c.More++
				}
			}
		}
		return out
	}
	if old != nil && latest != nil {
		c.Added = diff(latest, old)
		c.Removed = diff(old, latest)
	}
	if len(c.Hardware)+len(c.Added)+len(c.Removed) == 0 {
		return prev
	}
	return append([]inventoryChange{c}, prev[:min(len(prev), 9)]...)
}

type policySetting struct {
	Scope, Key, Name, GPO string
	Priority              int
}
type estateRow struct {
	Node, Platform, OS, Model, Serial, Update, Match, Forbidden string
	At                                                          time.Time
	Programs, Changes                                           int
	Offline                                                     bool
}
type estateDetail struct {
	Admins                 []string
	UserAt                 time.Time
	Machine                bool
	Policies, UserPolicies []computerPolicy
	Settings               []policySetting
	User, GPResult, Policy string
	History                []inventoryChange
	Packages               []string
}

func (s *Server) estate(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	if in.Action == "inspect" {
		if in.Kind == "Windows" {
			var d windowsInventory
			_, e := db.Get(ctx, "windowsInventory", in.ID, &d)
			return estateDetail{Admins: d.Admins, UserAt: d.UserAt, Machine: d.Machine, Policies: d.Policies, UserPolicies: d.UserPolicies, Settings: d.Settings, User: d.User, History: d.History, Packages: d.Packages}, e
		}
		var d fleetSnapshot
		if _, e := db.Get(ctx, "device", in.ID, &d); e != nil {
			return nil, e
		}
		var out estateDetail
		if _, e := db.Get(ctx, "stationPolicy", in.ID, &out); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return nil, e
		}
		_, e := db.Get(ctx, "packageIndex", in.ID, &out.Packages)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return nil, e
		}
		return out, nil
	}
	if !slices.Contains([]string{"", "find", "excel"}, in.Action) || len(in.Filter.Package) > 150 || len(in.Filter.Text) > 150 {
		return nil, errOperation
	}
	search := strings.ToLower(strings.TrimSpace(in.Filter.Package))
	text := strings.ToLower(strings.TrimSpace(in.Filter.Text))
	now := time.Now().UTC()
	rows := []estateRow{}
	deny := s.cfg.Server.ForbiddenPackages
	add := func(row estateRow, packages []string) error {
		if !strings.Contains(strings.ToLower(strings.Join([]string{row.Node, row.OS, row.Model, row.Serial}, " ")), text) {
			return nil
		}
		row.Programs = len(packages)
		if packages == nil {
			row.Programs = -1
		}
		var blocked, matches []string
		for _, p := range packages {
			if search != "" && strings.Contains(strings.ToLower(p), search) && len(matches) < 5 {
				matches = append(matches, p)
			}
			for _, rule := range deny {
				name := strings.TrimSpace(rule)
				if name != "" && (strings.EqualFold(name, p) || strings.HasPrefix(strings.ToLower(p), strings.ToLower(name)+" ")) {
					if len(blocked) < 10 {
						blocked = append(blocked, p)
					}
					break
				}
			}
		}
		if search != "" && len(matches) == 0 {
			return nil
		}
		row.Forbidden = strings.Join(blocked, ", ")
		row.Match = strings.Join(matches, ", ")
		switch in.Filter.State {
		case "forbidden":
			if row.Forbidden == "" {
				return nil
			}
		case "updates":
			if row.Update != "Есть" {
				return nil
			}
		case "unknown":
			if row.Update != "Нет данных" {
				return nil
			}
		case "stale":
			if !row.Offline && !row.At.IsZero() && now.Sub(row.At) < 48*time.Hour {
				return nil
			}
		}
		if len(rows) >= 10000 {
			return errors.New("Больше 10 000 станций, уточните фильтр")
		}
		rows = append(rows, row)
		return nil
	}
	update := func(n int) string {
		if n < 0 {
			return "Нет данных"
		}
		if n > 0 {
			return "Есть"
		}
		return "Нет"
	}
	linux := map[string]fleetSnapshot{}
	walk := func(kind string, visit func(string, []byte) error) error {
		return db.WalkIDs(ctx, kind, time.Time{}, now.Add(time.Minute), func(id string, _ time.Time, raw []byte) error { return visit(id, raw) })
	}
	if e := walk("device", func(id string, b []byte) error {
		var d fleetSnapshot
		if json.Unmarshal(b, &d) != nil {
			return errOperation
		}

		linux[id] = d
		return nil
	}); e != nil {
		return nil, e
	}
	for _, node := range s.cfg.Server.Workstations {
		node = strings.ToLower(node)
		if _, ok := linux[node]; !ok {
			linux[node] = fleetSnapshot{Node: node, Updates: -1}
		}
	}
	fromLinux := func(d fleetSnapshot, list []string) error {
		return add(estateRow{Node: d.Node, Platform: "Linux", OS: d.OS, Model: d.Model, Serial: d.Serial, At: d.At, Offline: !d.OK, Update: update(d.Updates), Changes: d.ChangeCount}, list)
	}
	if e := walk("packageIndex", func(id string, b []byte) error {
		d, ok := linux[id]
		if !ok {
			return nil
		}
		var list []string
		if json.Unmarshal(b, &list) != nil {
			return errOperation
		}
		delete(linux, id)
		return fromLinux(d, list)
	}); e != nil {
		return nil, e
	}
	for _, d := range linux {
		if e := fromLinux(d, nil); e != nil {
			return nil, e
		}
	}
	if e := walk("windowsInventory", func(id string, b []byte) error {
		var d windowsInventory
		if json.Unmarshal(b, &d) != nil {
			return errOperation
		}
		count := -1
		if d.PendingUpdates != nil {
			count = *d.PendingUpdates
		}
		return add(estateRow{Node: id, Platform: "Windows", OS: d.OS, Model: d.Model, Serial: d.Serial, At: d.At, Update: update(count), Changes: len(d.History)}, d.Packages)
	}); e != nil {
		return nil, e
	}
	slices.SortFunc(rows, func(a, b estateRow) int { return strings.Compare(a.Node+a.Platform, b.Node+b.Platform) })
	if in.Action == "excel" {
		report := domainReport{Domain: dnsFromBaseDN(s.cfg.LDAP.BaseDN), Title: "Реестр станций", From: now, Until: now, Columns: []string{"Станция", "Платформа", "ОС", "Модель", "Серийный номер", "Снимок", "Ошибка опроса", "ПО", "Обновления доступны", "Совпадения", "Запрещено", "Изменений"}}
		for _, r := range rows {
			report.Rows = append(report.Rows, []string{r.Node, r.Platform, r.OS, r.Model, r.Serial, r.At.Format(time.RFC3339), fmt.Sprint(r.Offline), fmt.Sprint(r.Programs), r.Update, r.Match, r.Forbidden, fmt.Sprint(r.Changes)})
		}
		return report.file("xlsx")
	}
	return rows, nil
}
