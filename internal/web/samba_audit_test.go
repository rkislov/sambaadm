package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sambaadm/internal/auth"
)

func TestSambaAuditRoutesRequireAdmin(t *testing.T) {
	s := testWorkspaceServer(t)
	for _, role := range []auth.Role{auth.RoleHelpdesk, auth.RoleReadonly} {
		session, _ := s.sessions.Create("reader", "CN=reader", role)
		for _, path := range []string{"/audit/samba", "/api/v1/audit/samba/config", "/api/v1/audit/samba/events?format=csv"} {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
			response := httptest.NewRecorder()
			s.Router().ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("%s %s gave %d", role, path, response.Code)
			}
		}
	}
	session, _ := s.sessions.Create("admin", "CN=admin", auth.RoleAdmin)
	request := httptest.NewRequest(http.MethodGet, "/audit/samba", nil)
	request.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
	response := httptest.NewRecorder()
	s.Router().ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "data-audit-filter") {
		t.Fatal(response.Code, response.Body)
	}
}

func TestAuditCSVProtectsSpreadsheetCells(t *testing.T) {
	for _, value := range []string{"=1+1", " +1", "@cmd", "-2", "\t=1"} {
		if got := auditCSVField(value); got != "'"+value {
			t.Fatalf("unsafe value %q", got)
		}
	}
	if got := auditCSVField("Alice"); got != "Alice" {
		t.Fatal(got)
	}
}
