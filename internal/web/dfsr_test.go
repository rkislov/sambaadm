package web

import (
	"net/http"
	"net/http/httptest"
	"sambaadm/internal/auth"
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
