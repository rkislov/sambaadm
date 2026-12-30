package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/config"
	"sambaadm/internal/service"
)

func TestRoadmapRetentionAndFleet(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 1, 7, 10, 0, 0, 0, time.UTC)
	c := config.ArchiveTarget{Directory: "/archive", RetentionDays: 1, RetentionWeeks: 2, RetentionMonths: 2}
	target := archiveTarget(c)
	for i, days := range []int{0, 1, 4, 7, 9, 36, 39} {
		at := now.AddDate(0, 0, -days)
		r := archiveReceipt{At: at, Target: target, Hash: fmt.Sprint(i)}
		if _, e = db.Put(ctx, "archiveReceipt", target+r.Hash, "", at, r); e != nil {
			t.Fatal(e)
		}
	}
	p, e := archiveRetention(ctx, db, c, now)
	if e != nil || len(p) != 3 || p[target+"0"] != "Месяц" || p[target+"2"] != "Неделя" || p[target+"3"] != "Месяц" {
		t.Fatal(e, p)
	}
	for _, d := range []fleetSnapshot{{Node: "a", At: now, OK: true, Reboot: true, Updates: 2}, {Node: "b", At: now.Add(-26 * time.Hour), LowSpace: true}, {Node: "c", At: now}, {Node: "retired", At: now}} {
		if _, e = db.Put(ctx, "device", d.Node, "", d.At, d); e != nil {
			t.Fatal(e)
		}
	}
	counts, e := fleetMetrics(ctx, db, []string{"A", "b", "c", "d"}, now)
	if e != nil || counts["configured"] != 4 || counts["reboot"] != 1 || counts["updates"] != 1 || counts["stale"] != 1 || counts["unknown"] != 1 || counts["unavailable"] != 1 || counts["low_disk"] != 0 {
		t.Fatal(counts, e)
	}
}
func TestRoadmapClientDeadlines(t *testing.T) {
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	m := monitorState{Incidents: map[string]string{}}
	m.At = time.Now()
	for i, days := range []int{1, 5, 20, 45} {
		id := fmt.Sprint(i)
		c := clientCertificate{Kind: "user", Name: "alice", Fingerprint: id, Until: m.At.AddDate(0, 0, days)}
		if i == 0 {
			c.Revoked = m.At
		}
		if i == 2 {
			c.Kind = "computer"
		}
		if _, e = db.Put(ctx, "clientCert", id, "", m.At, c); e != nil {
			t.Fatal(e)
		}
	}
	for range 2 {
		if e = clientCertificateAlerts(ctx, db, &m); e != nil {
			t.Fatal(e)
		}
	}
	if len(m.Events) != 2 || m.Incidents["certificate/client-7"] == "" || m.Incidents["certificate/client-30"] == "" {
		t.Fatal(m.Events)
	}
	b := personBatch{Rows: []personResult{{Login: "Alice"}}}
	if e = planRevocations(ctx, db, &b); e != nil || len(b.Rows[0].Certificates) != 2 || b.Rows[0].Certificates[0].revision == "" {
		t.Fatal(b, e)
	}
}
func TestRoadmapTelemetry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, format := range []string{"json-tls", "cef-tls"} {
		data := alertFrame(format, "Тест\nfield=1", now)
		_, msg, _ := strings.Cut(data, " ")
		if !strings.HasPrefix(data, fmt.Sprintf("%d <132>1 ", len(msg))) || strings.ContainsAny(data, "\r\n") {
			t.Fatal(data)
		}
	}
	m := monitorState{Incidents: map[string]string{}}
	m.Nodes = []dcSnapshot{{Node: "a", SRV: []string{"a"}}, {Node: "b", SRV: []string{"b"}}}
	m.inspectNodes()
	if m.Incidents["dns-srv/domain"] == "" {
		t.Fatal("mismatch not detected")
	}
	m.Nodes[0].SRV = nil
	m.inspectNodes()
	if m.Incidents["dns-srv/domain"] == "" {
		t.Fatal("missing response cleared incident")
	}
	m.Nodes[0].SRV = []string{"b"}
	m.inspectNodes()
	if m.Incidents["dns-srv/domain"] != "" {
		t.Fatal("incident not cleared")
	}
	l := service.ReplNeighbor{LastSuccess: now.Add(-3 * time.Minute).Format(time.RFC3339), Failures: 2}
	p := partitionAt("dc", l, now)
	if p.AgeSeconds == nil || *p.AgeSeconds != 180 || p.Failures != 2 {
		t.Fatal(p)
	}
	if partitionAt("dc", l, now.Add(-time.Hour)).AgeSeconds != nil {
		t.Fatal("future")
	}
}

func TestRoadmapExchange(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	node := "pc01.example.com"
	s.cfg.Server.Workstations = []string{node}
	token := strings.Repeat("b", 48)
	t.Setenv("SAMBAADM_ANSIBLE_TOKEN", token)
	for _, tc := range []struct {
		url, token string
		status     int
	}{{"https://a", "", 404}, {"http://a", token, 404}, {"https://a", token, 200}} {
		r := httptest.NewRequest("GET", tc.url+"/inventory/ansible", nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), token) || tc.status == 200 && !strings.Contains(w.Body.String(), node) {
			t.Fatal(w.Code)
		}
	}
	vms := `{"data":[{"name":"PC01","type":"qemu","vmid":11,"node":"pve"}]}`
	if m, e := proxmoxMatches(vms, []string{node, "pc01.test.org"}); e != nil || len(m) != 0 {
		t.Fatal(e, m)
	}
	if m, e := proxmoxMatches(vms, []string{node}); e != nil || len(m[node]) != 1 {
		t.Fatal(e, m)
	}
	win := "win.example.com"
	file := fmt.Sprintf(`{"Node":%q,"OS":"Windows 11","At":%q}`, win, time.Now().Format(time.RFC3339))
	if _, e = s.exchange(ctx, db, controlInput{Action: "windows", File: file, Confirm: true}, "test"); e != nil {
		t.Fatal(e)
	}
	if _, err := s.exchange(ctx, db, controlInput{Action: "windows", File: file, Confirm: true}, "test"); err == nil {
		t.Fatal("replayed Windows report")
	}
	if _, e = s.exchange(ctx, db, controlInput{Action: "glpi", Kind: "windows", ID: win}, "test"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.exchange(ctx, db, controlInput{Action: "zabbix", ID: win, Confirm: true}, "test"); e == nil {
		t.Fatal("untrusted host")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Method string
			Params struct{ Host string }
		}
		if r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&body) != nil || body.Method != "host.create" || body.Params.Host != node {
			http.Error(w, "bad", 400)
			return
		}
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"hostids":["12"]}}`)
	}))
	defer server.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	t.Setenv("SAMBAADM_ZABBIX_API", server.URL)
	t.Setenv("SAMBAADM_ZABBIX_TOKEN", token)
	t.Setenv("SAMBAADM_ZABBIX_GROUP_ID", "22")
	t.Setenv("SAMBAADM_ZABBIX_TEMPLATE_ID", "23")
	if _, e = s.exchange(ctx, db, controlInput{Action: "zabbix", ID: node, Confirm: true}, "test"); e != nil {
		t.Fatal(e)
	}
}
