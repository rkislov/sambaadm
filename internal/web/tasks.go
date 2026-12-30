package web

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/auth"
	"sambaadm/internal/opsdb"
)

type taskStatus struct {
	At                        time.Time
	Title, Actor, State, Path string
	Done, Total               int
}

func (s *Server) tasks(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (any, error) {
	if in.Action != "" {
		return nil, errOperation
	}
	out := []taskStatus{}
	rows, e := records(ctx, db, "job", 100)
	if e != nil {
		return nil, e
	}
	for _, r := range rows {
		var j jobResult
		if json.Unmarshal(r.Data, &j) == nil {
			out = append(out, taskStatus{At: r.At, Title: j.Label + " · " + j.Task, Actor: j.Actor, State: j.Status, Path: "/control/automation"})
		}
	}
	scheduled, e := records(ctx, db, "schedule", 500)
	if e != nil {
		return nil, e
	}
	for _, r := range scheduled {
		var j schedule
		if json.Unmarshal(r.Data, &j) == nil && j.Lease.After(time.Now()) {
			out = append(out, taskStatus{At: r.At, Title: j.Label + " · " + j.Kind, Actor: j.Actor, State: "running", Path: "/control/automation"})
		}
	}
	if filepath.IsAbs(s.cfg.Server.EnrollmentDir) {
		s.helperInstallMu.Lock()
		jobs, _, _, _, _, err := s.installPage(actor, 1, 25)
		s.helperInstallMu.Unlock()
		if err != nil {
			return nil, errOperation
		}
		for _, j := range jobs {
			t := taskStatus{At: j.Updated, Actor: j.Actor, State: j.Status, Path: "/settings/helpers", Title: "Helper", Total: len(j.Nodes)}
			for _, n := range j.Nodes {
				if slices.Contains([]string{"failed", "skipped", "complete"}, n.Phase) {
					t.Done++
				}
			}
			out = append(out, t)
		}
	}
	if filepath.IsAbs(s.cfg.Server.CertificateDir) {
		s.certRolloutMu.Lock()
		defer s.certRolloutMu.Unlock()
		files, _ := os.ReadDir(filepath.Join(s.cfg.Server.CertificateDir, "rollouts"))
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok {
				continue
			}
			j, e := s.loadCertificateRollout(id)
			if e != nil {
				continue
			}
			t := taskStatus{At: j.Updated, Actor: j.Actor, State: j.Status, Path: "/settings/certificates", Title: "LDAPS", Total: len(j.Nodes)}
			for _, n := range j.Nodes {
				if slices.Contains([]string{"installed", "verified", "complete", "error", "rolled-back"}, n.Phase) {
					t.Done++
				}
			}
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b taskStatus) int { return b.At.Compare(a.At) })
	return out, nil
}

func (s *Server) infraSearch(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	term := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("term")))
	if len([]rune(term)) < 2 || len(term) > 256 {
		writeJSON(w, 400, map[string]string{"error": "Проверьте запрос"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	type hit struct{ Title, Kind, URL string }
	out := []hit{}
	add := func(kind, name, url string) {
		if len(out) < 50 && strings.Contains(strings.ToLower(name), term) {
			out = append(out, hit{name, kind, url})
		}
	}
	partial := false
	for _, n := range s.fullBackupNodes() {
		add("helper", n, "/control/systems")
	}
	if raw, e := s.monitorDomain(ctx, opsInput{}, false); e == nil {
		for _, n := range raw.(domainSnapshot).Nodes {
			add("DC", n.Node+" · "+n.Site, "/control/map")
		}
	} else {
		partial = true
	}
	if s.svcs != nil && s.svcs.GPO != nil {
		list, e := s.svcs.GPO.List(ctx)
		partial = partial || e != nil
		for _, g := range list {
			add("GPO", g.DisplayName+" · "+g.GUID, "/gpo")
		}
	}
	if s.svcs != nil && s.svcs.Shares != nil {
		list, e := s.svcs.Shares.ListFileShares(ctx)
		partial = partial || e != nil
		for _, sh := range list {
			add("SMB", sh.Name, "/shares")
		}
	}
	if db, e := s.db(ctx); e == nil {
		for _, kind := range []string{"device", "clientCert", "incident", "windowsInventory", "job"} {
			if len(out) >= 50 {
				partial = true
				break
			}
			if kind == "windowsInventory" {
				ids, e := db.IDs(ctx, kind)
				for _, id := range ids {
					add("Windows", id, "/control/exchange")
					if len(out) >= 50 {
						break
					}
				}
				partial = partial || e != nil
				continue
			}
			rows, e := records(ctx, db, kind, 501)
			partial = partial || e != nil || len(rows) > 500
			for _, row := range rows[:min(len(rows), 500)] {
				var v struct{ Node, Serial, Name, OS, Model, Message, Label, Status string }
				if json.Unmarshal(row.Data, &v) != nil {
					partial = true
					continue
				}
				switch kind {
				case "device":
					add("Linux", strings.Join([]string{v.Node, v.Serial, v.OS, v.Model}, " · "), "/control/fleet")
				case "clientCert":
					add("Сертификат", v.Name+" · "+v.Serial, "/control/pki")
				case "incident":
					add("Инцидент", v.Message, "/control/incidents")
				case "job":
					add("Задание", v.Label+" · "+v.Status, "/control/history")
				}
			}
		}
	} else {
		partial = true
	}
	writeJSON(w, 200, map[string]any{"Items": out, "Partial": partial || len(out) >= 50})
}
