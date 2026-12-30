package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func integrationPanel(t *testing.T, dir string) *Server {
	t.Helper()
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = dir
	s.cfg.Server.Metrics = true
	s.cfg.Server.MetricsTokenEnv = "TEST_SAMBAADM_ENV_TOKEN"
	s.cfg.Server.PublicURL = "https://panel.example.com:8443/"
	s.router = s.buildRouter()
	return s
}

func TestMonitoringIntegrations(t *testing.T) {
	dir := t.TempDir()
	s := integrationPanel(t, dir)
	env := strings.Repeat("x", 32)
	t.Setenv(s.cfg.Server.MetricsTokenEnv, env)
	admin, _ := s.sessions.Create("admin", "cn=admin", auth.RoleAdmin)
	hd, _ := s.sessions.Create("helpdesk", "cn=helpdesk", auth.RoleHelpdesk)
	const page = "/settings/integrations"
	call := func(sess *auth.Session, path, body string, csrf, tls bool, status int) string {
		t.Helper()
		method, origin := "GET", "https://local.test"
		if body != "" {
			method = "POST"
		}
		if !tls {
			origin = "http://local.test"
		}
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		if csrf {
			req.Header.Set(csrfHeader, sess.CSRFToken)
		}
		rec := httptest.NewRecorder()
		s.Router().ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s: got %d want %d", path, rec.Code, status)
		}
		if status == 200 && (rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), env)) {
			t.Fatal("cache or secret exposure")
		}
		if strings.Contains(path, "/download/") && status == 200 && !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") {
			t.Fatal("missing attachment")
		}
		return rec.Body.String()
	}
	call(hd, page, "", false, true, 403)
	call(hd, page+"/download/grafana.json?origin=https://example.com", "", false, true, 403)
	call(hd, page+"/token", "action=generate", true, true, 403)
	call(admin, page+"/token", "action=generate", false, true, 403)
	call(admin, page+"/token", "action=generate", true, false, 403)
	if body := call(admin, page, "", false, true, 200); !strings.Contains(body, "https://panel.example.com:8443") || !strings.Contains(body, "Сгенерировать токен") {
		t.Fatal("incomplete page")
	}
	if strings.Contains(call(admin, page, "", false, false, 200), "id=\"issue-key\"") {
		t.Fatal("offered insecure token")
	}
	s.cfg.Server.Metrics = false
	call(admin, page+"/token", "action=generate", true, true, 409)
	s.cfg.Server.Metrics = true
	change := func(action, id string) (string, string) {
		t.Helper()
		var result struct{ Token, ID string }
		if err := json.Unmarshal([]byte(call(admin, page+"/token", "action="+action+"&id="+id, true, true, 200)), &result); err != nil {
			t.Fatal(err)
		}
		return result.Token, result.ID
	}
	token, id := change("generate", "")
	if len(token) != 64 || id == "" {
		t.Fatal("no token")
	}
	info, err := os.Stat(s.metricsKeyPath())
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("bad permissions", err)
	}
	raw, err := os.ReadFile(s.metricsKeyPath())
	if err != nil || strings.Contains(string(raw), token) || strings.Contains(call(admin, page, "", false, true, 200), token) {
		t.Fatal("recoverable token")
	}
	call(admin, page+"/token", "action=generate", true, true, 409)
	call(admin, page+"/token", "action=rotate", true, true, 409)
	for _, name := range []string{"grafana.json", "zabbix.json", "prometheus.yml"} {
		data := call(admin, page+"/download/"+name+"?origin=https://monitor.example.com:8443", "", false, true, 200)
		if strings.Contains(data, token) || !strings.Contains(data, "monitor.example.com:8443") || strings.Contains(data, "panel.example.org") {
			t.Fatal(name)
		}
		if strings.HasSuffix(name, "json") && !json.Valid([]byte(data)) {
			t.Fatal(name)
		}
		if name == "grafana.json" && strings.Count(data, `instance=\"monitor.example.com:8443\"`) != 34 {
			t.Fatal("dashboard filters")
		}
	}
	for _, bad := range []string{"", "http://dc", "https://user@dc", "https://dc:99999", "https://dc/path", "https://dc?token", "https://dc#", "https://dc'", "https://dc\nother"} {
		call(admin, page+"/download/zabbix.json?origin="+url.QueryEscape(bad), "", false, true, 400)
	}
	call(admin, page+"/download/config.yaml?origin=https://dc", "", false, true, 400)
	restarted := integrationPanel(t, dir)
	probe := func(origin, key string, want int) {
		t.Helper()
		req := httptest.NewRequest("GET", origin+"/metrics/domain", nil)
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		restarted.Router().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("metrics got %d want %d", rec.Code, want)
		}
	}
	const origin = "https://local.test"
	probe("http://local.test", token, 401)
	probe(origin, token, 503)
	if err := saveHAJSON(filepath.Join(dir, "domain-monitor.json"), monitorState{domainSnapshot: domainSnapshot{At: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	probe(origin, token, 200)
	s.cfg.Server.MetricsHTTPListen = "127.0.0.1:9108"
	if body := call(admin, page, "", false, true, 200); !strings.Contains(body, "http://127.0.0.1:9108") {
		t.Fatal("missing HTTP listener")
	}
	for _, name := range []string{"grafana.json", "zabbix.json", "prometheus.yml"} {
		data := call(admin, page+"/download/"+name+"?origin=http://dc", "", false, true, 200)
		if name == "prometheus.yml" && (!strings.Contains(data, "scheme: http\n") || !strings.Contains(data, "dc:80")) || name == "zabbix.json" && !strings.Contains(data, `"http://dc"`) || name == "grafana.json" && (!strings.Contains(data, "dc:80") || !strings.Contains(data, "https://panel.example.com:8443/operations/health")) {
			t.Fatal(name, data)
		}
	}
	restarted.cfg.Server.MetricsHTTPListen = "127.0.0.1:9108"
	probe("http://local.test", token, 401)
	listener := httptest.NewServer(restarted.MetricsHTTPHandler())
	defer listener.Close()
	get := func(path, key string, status int) {
		t.Helper()
		req, err := http.NewRequest("GET", listener.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := listener.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatal(path, resp.StatusCode, status)
		}
	}
	for _, path := range []string{"/metrics", "/metrics/domain", "/metrics/domain?format=json"} {
		get(path, "", 401)
		get(path, token, 200)
		get(path, env, 200)
	}
	get("/settings/integrations", token, 404)
	get("/api/v1/control/history", token, 404)
	newToken, newID := change("rotate", id)
	probe(origin, token, 401)
	get("/metrics/domain", token, 401)
	get("/metrics/domain", newToken, 200)
	probe(origin, newToken, 200)
	call(admin, page+"/token", "action=revoke&id="+id, true, true, 409)
	change("revoke", newID)
	probe(origin, newToken, 401)
	get("/metrics/domain", newToken, 401)
	probe(origin, env, 200)
}

func TestMonitoringBrowser(t *testing.T) {
	if os.Getenv("SAMBAADM_MONITORING_BROWSER") != "1" {
		t.Skip("requires Playwright")
	}
	dir := t.TempDir()
	s := integrationPanel(t, dir)
	defer s.CloseOperations()
	if os.Getenv("SAMBAADM_RELEASE_GALLERY") != "" {
		db, err := s.db(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		put := func(kind, id string, delta time.Duration, v any) {
			t.Helper()
			if _, err := db.Put(t.Context(), kind, id, "*", now.Add(-delta), v); err != nil {
				t.Fatal(err)
			}
		}
		for i, x := range []struct{ trigger, action, subject, status, message string }{
			{"lock", "notify", "a.ivanov", "done", "Передано в настроенные каналы"},
			{"replication", "sysvol", "dc04.example.com", "done", "Проверено 4 контроллера"},
			{"certificate", "schedule", "dc01.example.com", "pending", "Продление LDAPS"},
			{"forbidden", "incident", "alt03.example.com", "done", "Открыт инцидент"},
		} {
			at := time.Duration(1+i) * time.Hour
			put("rule", fmt.Sprint(i), at, rule{Owner: "admin", Enabled: true, Trigger: x.trigger, Action: x.action})
			put("execution", fmt.Sprint(i), at, execution{Trigger: x.trigger, Action: x.action, Status: x.status, Subject: x.subject, Result: x.message, At: now.Add(-at)})
		}
		put("measure", "last", time.Minute, observedDelay{At: now.Add(-time.Minute), Seconds: map[string]float64{"dc01.example.com": 0, "dc02.example.com": 1.07, "dc03.example.com": 2.04, "dc04.example.com": 16.08}})
		put("partition", "dc04", time.Hour, partitionSample{Node: "dc04.example.com", Partner: "dc02.example.com", Partition: "DC=example,DC=com", Failures: 3, Result: "1722"})
		for i, kind := range []string{"lock", "privilege", "spray", "offhours"} {
			at := time.Duration(i+1) * time.Hour
			put("event", "review"+kind, at, monitorEvent{At: now.Add(-at), Kind: kind, Message: []string{"Заблокирована учётная запись a.ivanov", "Новый участник группы администраторов · svc.backup", "Неудачные входы с одного адреса · 12 учётных записей", "Вход вне рабочего времени · m.volkov"}[i]})
			put("clientCert", kind, at, clientCertificate{Name: []string{"win01.example.com", "alt02.example.com", "alt04.example.com", "win03.example.com"}[i], Kind: "computer", Until: now.AddDate(0, 0, []int{1, 12, 56, 70}[i])})
		}
		for i := 1; i <= 5; i++ {
			name := fmt.Sprintf("alt%02d.example.com", i)
			v := fleetRow{Node: name, Result: service.FleetResult{OS: "Альт " + []string{"p10", "p11"}[i%2], Model: "ThinkCentre M90", Packages: []string{"chrony 4.5", "gpupdate 0.12", "firefox 140"}, Updates: "0 upgraded,", GPResult: "Базовые настройки", Policy: "Result=success"}}
			if i == 3 {
				v.Result.Updates = "Inst firefox"
			}
			if e := saveFleetSnapshot(t.Context(), db, v, now.Add(-time.Duration(i)*time.Hour)); e != nil {
				t.Fatal(e)
			}
		}
		for i, person := range []string{"a.ivanov", "i.petrova", "s.orlov"} {
			start := time.Date(now.Year(), now.Month(), 4+i*8, 9, 0, 0, 0, time.UTC)
			item := absence{absenceInput: absenceInput{Login: person, Kind: []string{"leave", "trip", "leave"}[i], Deputy: []string{"m.volkov", "e.lebedeva", ""}[i], Start: start, End: start.Add(5 * 24 * time.Hour)}, Status: "scheduled"}
			if start.Before(now) {
				item.Status = "active"
			}
			if item.End.Before(now) {
				item.Status = "complete"
			}
			if _, e := db.Put(t.Context(), "absence", person, "", start, item); e != nil {
				t.Fatal(e)
			}
		}
		for dc := 1; dc <= 4; dc++ {
			for i := range 168 {
				sample := historicalSample{Node: fmt.Sprintf("dc%02d.example.com", dc), DNS: dc != 2 || i > 0, LDAP: dc != 4 || i > 1, Kerberos: dc != 4 || i > 0, Helper: dc != 3 || i > 2}
				if _, err = db.Put(t.Context(), "sample", fmt.Sprint(dc*1000+i), "", now.Add(-time.Duration(i)*time.Hour), sample); err != nil {
					t.Fatal(err)
				}
			}
		}
		for i, score := range []int{82, 95} {
			at := now.AddDate(0, 0, i*5-6)
			item := service.Assessment{At: at, Score: score, Checked: 100, Possible: 100, Findings: []service.Finding{
				{Name: "Запрещённое ПО", Advice: "Сверьте результаты инвентаризации за сутки и согласуйте удаление", Objects: []string{"pc07.example.com · example-package"}},
				{Name: "Обязательная подпись SMB", Advice: "Проверьте server signing и поддержку клиентами"},
				{Name: "Нет актуального срока LAPS", Advice: "Проверьте схему, доступ к атрибуту срока и применение политики"},
			}}
			if _, err = db.Put(t.Context(), "score", fmt.Sprint(i), "", at, item); err != nil {
				t.Fatal(err)
			}
		}
	}
	session, _ := s.sessions.Create("lab-admin", "cn=admin", auth.RoleAdmin)
	server := httptest.NewTLSServer(s.Router())
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../testdata/web/integrations.cjs")
	cmd.Env = append(os.Environ(), "PANEL_URL="+server.URL, "PANEL_SESSION="+session.ID, "PANEL_DIR="+dir)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
}
