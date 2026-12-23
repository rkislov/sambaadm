package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sambaadm/internal/auth"
)

func TestUserSecurityDashboardRoutes(t *testing.T) {
	s := testWorkspaceServer(t)
	for _, role := range []auth.Role{auth.RoleReadonly, auth.RoleHelpdesk, auth.RoleAdmin} {
		session, _ := s.sessions.Create("reader", "CN=reader", role)
		for _, path := range []string{"/users/security-dashboard", "/api/v1/user-security?days=0"} {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
			response := httptest.NewRecorder()
			s.Router().ServeHTTP(response, request)
			if path == "/users/security-dashboard" {
				if response.Code != 200 || !strings.Contains(response.Body.String(), "data-user-security") {
					t.Fatal(response.Code, response.Body)
				}
				if strings.Contains(response.Body.String(), `data-unlock="true"`) != auth.CanHelpdesk(role) {
					t.Fatal("unlock capability differs from RBAC")
				}
			} else if response.Code != 400 {
				t.Fatal(response.Code, response.Body)
			}
		}
	}
}
