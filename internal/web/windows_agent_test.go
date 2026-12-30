package web

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/opsdb"
)

func TestRoadmapWindowsAgent(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	node := "win01.example.com"
	issue := controlInput{Action: "issueWindows", ID: node, Confirm: true}
	credential := func() string {
		result, e := s.exchange(ctx, db, issue, "admin")
		if e != nil {
			t.Fatal(e)
		}
		return result.(map[string]string)["Token"]
	}
	token := credential()
	state, e := s.exchange(ctx, db, controlInput{}, "admin")
	b, _ := json.Marshal(state)
	if e != nil || strings.Contains(string(b), token) || strings.Contains(fmt.Sprint(s.exchangeHosts()), node) {
		t.Fatal("credential leaked or enrollment granted management access")
	}
	agents := state.(map[string]any)["Agents"].(map[string]opsdb.IndexEntry)
	if _, e = s.exchange(ctx, db, issue, "admin"); e == nil {
		t.Fatal("silent rotation")
	}
	send := func(scheme, host, key, raw string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", scheme+"://panel/inventory/windows/"+host, strings.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), key) {
			t.Fatalf("HTTP %d, want %d", w.Code, want)
		}
	}
	file := func(at time.Time) string {
		return fmt.Sprintf(`{"Node":%q,"OS":"Windows 11","At":%q,"Policies":[{"Name":"Workstations","Status":"applied","Version":4}],"Source":"file"}`, node, at.Format(time.RFC3339))
	}
	now := time.Now().UTC()
	raw := file(now)
	send("http", node, token, raw, 404)
	send("https", "other.example.com", token, raw, 404)
	send("https", node, strings.Repeat("x", 64), raw, 404)
	send("https", node, token, strings.Replace(raw, node, "pc.example.com", 1), 400)
	send("https", node, token, strings.Replace(raw, "applied", "invented", 1), 400)
	send("https", node, token, file(now.Add(-25*time.Hour)), 400)
	send("https", node, token, file(now.Add(6*time.Minute)), 400)
	send("https", node, token, strings.Repeat("x", 1<<20+1), 413)
	send("https", node, token, raw, 204)
	send("https", node, token, raw, 409)
	issue.Revision = agents[node].Revision
	rotated := credential()
	send("https", node, token, raw, 404)
	send("https", node, rotated, file(now.Add(time.Second)), 204)
	issue.Action = "revokeWindows"
	if _, e = s.exchange(ctx, db, issue, "admin"); e == nil {
		t.Fatal("stale revision accepted")
	}
	active, e := db.Index(ctx, windowsAgentKind)
	if e != nil {
		t.Fatal(e)
	}
	issue.Revision = active[node].Revision
	if _, e = s.exchange(ctx, db, issue, "admin"); e != nil {
		t.Fatal(e)
	}
	send("https", node, rotated, raw, 404)
	var report windowsInventory
	if _, e = db.Get(ctx, "windowsInventory", node, &report); e != nil || report.Source != "agent" || len(report.Policies) != 1 || report.Policies[0].Version != 4 {
		t.Fatal("report missing after revoke", e)
	}
}
