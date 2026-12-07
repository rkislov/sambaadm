package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sambaadm/internal/agent"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
	"strings"
	"testing"
)

func TestDFSRPermissionsCSRFAndPage(t *testing.T) {
	s := testWorkspaceServer(t)
	for _, role := range []auth.Role{auth.RoleReadonly, auth.RoleHelpdesk, auth.RoleAdmin} {
		session, _ := s.sessions.Create("tester", "CN=test", role)
		for _, op := range []string{"run", "configure", "stop"} {
			r := httptest.NewRequest("POST", "/api/v1/dfsr/"+op, strings.NewReader(`{"interval":60,"retryMin":5,"retryMax":300,"confirm":true}`))
			r.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
			r.Header.Set("X-CSRF-Token", session.CSRFToken)
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, r)
			if role != auth.RoleAdmin && w.Code != 403 {
				t.Fatalf("%s %s: %d", role, op, w.Code)
			}
			if role == auth.RoleAdmin && w.Code != 409 {
				t.Fatalf("expected unavailable helper: %d %s", w.Code, w.Body.String())
			}
		}
		r := httptest.NewRequest("GET", "/shares/dfsr", nil)
		r.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Репликация DFS-R") {
			t.Fatalf("page: %d %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), `id="dfsr-config"`) != (role == auth.RoleAdmin) {
			t.Fatal("mutation controls leaked")
		}
		r = httptest.NewRequest("POST", "/api/v1/dfsr/run", strings.NewReader(`{"confirm":true}`))
		r.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
		w = httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("CSRF missing was accepted")
		}
	}
}

func TestDFSRBrowserFixtures(t *testing.T) {
	dir := os.Getenv("SAMBAADM_DFSR_FIXTURE_DIR")
	if dir == "" {
		t.Skip("browser fixture harness only")
	}
	s := testWorkspaceServer(t)
	s.svcs = &service.Services{}
	s.svcs.Helpers = &agent.Client{Config: agent.Config{Nodes: []agent.Node{{Name: "dc1.example.test"}, {Name: "dc2.example.test"}}}}
	for _, role := range []auth.Role{auth.RoleReadonly, auth.RoleAdmin} {
		session, _ := s.sessions.Create("tester", "CN=test", role)
		r := httptest.NewRequest("GET", "/shares/dfsr", nil)
		r.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		if e := os.WriteFile(filepath.Join(dir, string(role)+".html"), w.Body.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
