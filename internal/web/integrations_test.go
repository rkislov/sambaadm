package web

import (
	"encoding/json"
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
		if name == "grafana.json" && strings.Count(data, `instance=\"monitor.example.com:8443\"`) != 12 {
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
	newToken, newID := change("rotate", id)
	probe(origin, token, 401)
	probe(origin, newToken, 200)
	call(admin, page+"/token", "action=revoke&id="+id, true, true, 409)
	change("revoke", newID)
	probe(origin, newToken, 401)
	probe(origin, env, 200)
}

func TestMonitoringBrowser(t *testing.T) {
	if os.Getenv("SAMBAADM_MONITORING_BROWSER") != "1" {
		t.Skip("requires Playwright")
	}
	dir := t.TempDir()
	s := integrationPanel(t, dir)
	session, _ := s.sessions.Create("lab-admin", "cn=admin", auth.RoleAdmin)
	server := httptest.NewTLSServer(s.Router())
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../testdata/web/integrations.cjs")
	cmd.Env = append(os.Environ(), "PANEL_URL="+server.URL, "PANEL_SESSION="+session.ID, "PANEL_DIR="+dir)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
}
