package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"sambaadm/internal/auth"
	"sambaadm/internal/i18n"
	"sambaadm/internal/service"
)

func TestLAPSAccessAndConfirmation(t *testing.T) {
	s := testWorkspaceServer(t)
	for _, test := range []struct {
		role   auth.Role
		method string
		csrf   bool
		want   int
	}{
		{auth.RoleHelpdesk, http.MethodGet, false, http.StatusForbidden},
		{auth.RoleReadonly, http.MethodPost, true, http.StatusForbidden},
		{auth.RoleAdmin, http.MethodPost, false, http.StatusForbidden},
		{auth.RoleAdmin, http.MethodPost, true, http.StatusBadRequest},
	} {
		sess, err := s.sessions.Create("tester", "CN=tester", test.role)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"computer": {"PC-01$"}, "revision": {"revision"}, "mode": {"windows"}}
		if test.csrf {
			form.Set("csrf_token", sess.CSRFToken)
		}
		req := httptest.NewRequest(test.method, lapsPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		rec := httptest.NewRecorder()
		s.Router().ServeHTTP(rec, req)
		if rec.Code != test.want {
			t.Errorf("%s %s: got %d, want %d", test.role, test.method, rec.Code, test.want)
		}
	}
}

func TestLAPSRotationMenu(t *testing.T) {
	s := testWorkspaceServer(t)
	mode := service.LAPSMode{ID: "windows", Label: "Windows LAPS"}
	for _, test := range []struct {
		content    lapsPageContent
		wantAction bool
	}{
		{lapsPageContent{SchemaChecked: true}, false},
		{lapsPageContent{SchemaChecked: true, Modes: []service.LAPSMode{mode}, Computer: &service.LAPSComputer{
			Name: "PC-01$", Modes: []service.LAPSStatus{{LAPSMode: mode, Pending: true}},
		}}, false},
		{lapsPageContent{SchemaChecked: true, Modes: []service.LAPSMode{mode}, Computer: &service.LAPSComputer{
			Name: "PC-01$", Modes: []service.LAPSStatus{{LAPSMode: mode, Revision: "revision"}},
		}}, true},
	} {
		rec := httptest.NewRecorder()
		s.render(rec, "computers/laps.html", pageData{Role: auth.RoleAdmin, Lang: i18n.RU, CSRF: "example-token", Content: test.content})
		body := rec.Body.String()
		if strings.Contains(body, `name="confirm"`) != test.wantAction || !strings.Contains(body, "</html>") {
			t.Fatalf("unexpected rotation form or template error: %s", body)
		}
	}
}
