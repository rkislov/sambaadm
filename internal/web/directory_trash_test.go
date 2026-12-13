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

func TestDirectoryTrashAccess(t *testing.T) {
	s := testWorkspaceServer(t)
	router := s.Router()
	for _, test := range []struct {
		role   auth.Role
		method string
		csrf   bool
		want   int
	}{
		{auth.RoleReadonly, http.MethodGet, false, http.StatusForbidden},
		{auth.RoleHelpdesk, http.MethodPost, true, http.StatusForbidden},
		{auth.RoleAdmin, http.MethodPost, false, http.StatusForbidden},
		{auth.RoleAdmin, http.MethodPost, true, http.StatusBadRequest},
	} {
		sess, err := s.sessions.Create("tester", "CN=tester", test.role)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"guid": {"123"}, "revision": {"reviewed"}}
		if test.csrf {
			form.Set("csrf_token", sess.CSRFToken)
		}
		req := httptest.NewRequest(test.method, "/directory/trash", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != test.want {
			t.Errorf("%s %s: status %d, want %d", test.role, test.method, rec.Code, test.want)
		}
	}
}

func TestDirectoryTrashPreviewForm(t *testing.T) {
	s := testWorkspaceServer(t)
	rec := httptest.NewRecorder()
	object := service.DeletedDirectoryObject{GUID: "original-guid", Name: "Name <test>", OriginalDN: "CN=Name <test>,DC=sambaadm,DC=test", Account: true}
	s.render(rec, "directory/trash.html", pageData{
		Title: "Корзина каталога", Lang: i18n.RU, Role: auth.RoleAdmin, CSRF: "trash-csrf",
		Content: directoryTrashPage{
			Objects: []service.DeletedDirectoryObject{object},
			Plan:    &service.DirectoryTrashPlan{DeletedDirectoryObject: object, Revision: "reviewed-revision"},
		},
	})
	body := rec.Body.String()
	for _, want := range []string{"Name &lt;test&gt;", "original-guid", "reviewed-revision", "trash-csrf", `name="confirm"`, "отключённой"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}
