package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sambaadm/internal/audit"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/service"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/auth"
	"sambaadm/internal/config"
)

func TestDirectoryTreeEscapedDNAndContainers(t *testing.T) {
	entries := []directoryEntry{
		{`CN=Smith\, Alice,OU=People,DC=example,DC=com`, "alice", "user"},
		{`CN=Bob,CN=Users,DC=EXAMPLE,DC=COM`, "bob", "user"},
		{`OU=People,DC=example,DC=com`, "People", "ou"},
		{`CN=Outside,DC=another,DC=com`, "outside", "user"},
		{`CN=App+UID=17,OU=People,DC=example,DC=com`, "app", "user"},
	}
	root, err := directoryTree("DC=example,DC=com", entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(root.Children) != 2 {
		t.Fatalf("expected OU and Users container: %+v", root.Children)
	}
	var people, users *DirectoryNode
	for _, n := range root.Children {
		if n.Kind == "ou" {
			people = n
		} else {
			users = n
		}
	}
	if people == nil || len(people.Children) != 2 || people.Children[0].Label != "alice" {
		t.Fatalf("escaped RDN was split or ordering is wrong: %+v", people)
	}
	if users == nil || len(users.Children) != 1 || users.Children[0].ParentDN != users.DN {
		t.Fatalf("standard Users container missing: %+v", users)
	}
	if people.Children[0].ObjectDN != entries[0].DN {
		t.Fatal("original DN not preserved")
	}
	if _, e := directoryTree("", nil); e == nil {
		t.Fatal("empty base DN accepted")
	}
	if _, e := directoryTree("DC=example,DC=com", []directoryEntry{{"invalid", "x", "user"}}); e == nil {
		t.Fatal("invalid entry accepted")
	}
}
func testWorkspaceServer(t *testing.T) *Server {
	t.Helper()
	s, e := New(Options{Config: &config.Config{LDAP: config.LDAPConfig{BaseDN: "DC=example,DC=com"}}, Sessions: auth.NewStore(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	return s
}

// Service pointers are intentionally nil: rejected requests must never reach a mutation.
func TestExtendedMutationsEnforceSessionRoleCSRFAndInput(t *testing.T) {
	routes := []struct{ method, path string }{
		{"PUT", "/api/v1/gpo/scope"}, {"PUT", "/api/v1/gpo/{00000000-0000-0000-0000-000000000001}/filter"}, {"POST", "/api/v1/shares/docs/permission-map/plan"}, {"POST", "/api/v1/shares/docs/permission-map/apply"}, {"POST", "/api/v1/shares/wizard"}, {"PUT", "/api/v1/samba/profile"},
		{"POST", "/api/v1/sites/links"}, {"PUT", "/api/v1/sites/links/WAN"}, {"DELETE", "/api/v1/sites/links/WAN"}, {"PUT", "/api/v1/sites/links/WAN/schedule"}, {"POST", "/api/v1/sites/controllers/DC2/move"}, {"PUT", "/api/v1/subnets/site"}, {"POST", "/api/v1/repl/connections"}, {"PUT", "/api/v1/repl/connections/manual-test"}, {"DELETE", "/api/v1/repl/connections/manual-test"}, {"POST", "/api/v1/repl/kcc"},
		{"PUT", "/api/v1/users/alice"},
		{"PUT", "/api/v1/gpo/{00000000-0000-0000-0000-000000000001}/alt-settings"},
		{"PUT", "/api/v1/gpo/{00000000-0000-0000-0000-000000000001}/scripts"},
		{"PUT", "/api/v1/gpo/{00000000-0000-0000-0000-000000000001}/drives"},
		{"POST", "/api/v1/gpo/{00000000-0000-0000-0000-000000000001}/scripts/maintenance"},
		{"POST", "/api/v1/users/alice/move"}, {"POST", "/api/v1/computers/pc/move"},
		{"POST", "/api/v1/groups/Finance/members"}, {"DELETE", "/api/v1/groups/Finance/members"},
		{"POST", "/api/v1/ou/move"}, {"POST", "/api/v1/subnets/delete"},
		{"POST", "/api/v1/certificates/rollouts"}, {"PUT", "/api/v1/domain/password-policy"}, {"POST", "/api/v1/domain/fsmo/seize"}, {"POST", "/api/v1/domain/level/raise"},
	}
	s := testWorkspaceServer(t)
	for _, route := range routes {
		for _, role := range []auth.Role{"", auth.RoleReadonly, auth.RoleHelpdesk, auth.RoleAdmin} {
			sess, _ := s.sessions.Create("test", "CN=test", role)
			for _, csrf := range []bool{false, true} {
				req := httptest.NewRequest(route.method, route.path, strings.NewReader("{}"))
				req.Header.Set("Content-Type", "application/json")
				if role != "" {
					req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
				}
				if csrf {
					req.Header.Set(csrfHeader, sess.CSRFToken)
				}
				rec := httptest.NewRecorder()
				s.Router().ServeHTTP(rec, req)
				expected := http.StatusForbidden
				if role == "" {
					expected = http.StatusUnauthorized
				} else if role == auth.RoleAdmin && csrf {
					expected = http.StatusBadRequest
				}
				if rec.Code != expected {
					t.Fatalf("%s %s role=%q csrf=%v got %d want %d: %s", route.method, route.path, role, csrf, rec.Code, expected, rec.Body.String())
				}
			}
		}
	}
}
func TestWorkspacePagesRenderWithoutLDAP(t *testing.T) {
	s := testWorkspaceServer(t)
	sess, _ := s.sessions.Create("test", "CN=test", auth.RoleAdmin)
	for _, path := range []string{"/users", "/groups", "/computers", "/ou", "/dns", "/gpo", "/domain", "/repl", "/sites", "/trusts", "/shares", "/printers"} {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		rec := httptest.NewRecorder()
		s.Router().ServeHTTP(rec, req)
		if rec.Code != 200 || (path != "/printers" && (!strings.Contains(rec.Body.String(), `data-module="`+path+`"`) || !strings.Contains(rec.Body.String(), "workspace.js"))) {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		if path == "/printers" && !strings.Contains(rec.Body.String(), `id="printing-console"`) {
			t.Fatal("missing CUPS panel")
		}
	}
}

// Called by testdata/web/workspace.cjs to render the real authenticated shell.
func TestWorkspaceBrowserFixtures(t *testing.T) {
	dir := os.Getenv("SAMBAADM_WEB_FIXTURE_DIR")
	if dir == "" {
		t.Skip("browser harness only")
	}
	s := testWorkspaceServer(t)
	loginRequest := httptest.NewRequest("GET", "/login", nil)
	loginResponse := httptest.NewRecorder()
	s.Router().ServeHTTP(loginResponse, loginRequest)
	if err := os.WriteFile(filepath.Join(dir, "login.html"), loginResponse.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.EnrollmentDir = filepath.Join(dir, "enrollment")
	s.cfg.LDAP.URI = "ldaps://dc1.example.org:636"
	s.svcs = service.NewWithOptions(ldapproto.NewClient(config.LDAPConfig{BaseDN: "DC=example,DC=com"}), nil, service.ServiceOptions{})
	for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleHelpdesk, auth.RoleReadonly, auth.RolePortal} {
		sess, _ := s.sessions.Create("fixture@example.com", "CN=fixture", role)
		for _, path := range []string{"", "me", "shares/new", "settings", "settings/helpers", "settings/certificates", "audit/samba", "diagnostics", "users/security-dashboard", "control/roles", "control/fleet", "control/tasks", "control/rights", "control/map", "control/recovery", "control/pki", "control/policies", "control/score", "control/incidents", "control/person", "control/people", "control/history", "control/automation", "control/support", "control/domains", "control/systems", "operations/health", "operations/linux", "operations/changes", "operations/alerts", "users", "groups", "computers", "ou", "dns", "dns/routing", "gpo", "domain", "sites", "repl", "trusts", "shares", "printers"} {
			if role == auth.RolePortal && path != "me" {
				continue
			}
			if (strings.HasPrefix(path, "control/") || strings.HasPrefix(path, "operations/") || path == "diagnostics" || path == "audit/samba" || path == "dns/routing" || strings.HasPrefix(path, "settings/")) && role != auth.RoleAdmin {
				continue
			}
			req := httptest.NewRequest("GET", "/"+path, nil)
			req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
			rec := httptest.NewRecorder()
			previousHelpers := s.svcs.Helpers
			if path == "printers" {
				s.svcs.Helpers = &agent.Client{Config: agent.Config{Nodes: []agent.Node{
					{Name: "print-01.example.com"}, {Name: "print-02.example.com"},
				}}}
			}
			s.Router().ServeHTTP(rec, req)
			s.svcs.Helpers = previousHelpers
			if rec.Code != 200 {
				t.Fatal(rec.Code)
			}
			if err := os.WriteFile(filepath.Join(dir, string(role)+"-"+strings.ReplaceAll(path, "/", "_")+".html"), rec.Body.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, auto := range []bool{false, true} {
		rec := httptest.NewRecorder()
		s.render(rec, "login.html", pageData{Lang: "ru", SSOEnabled: true, SSOAuto: auto})
		name := "sso-manual.html"
		if auto {
			name = "sso-auto.html"
		}
		if err := os.WriteFile(filepath.Join(dir, name), rec.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}

}

func TestNativeDNSRejectsMissingCredentialsWithoutFallback(t *testing.T) {
	s := testWorkspaceServer(t)
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	s.svcs = service.NewWithOptions(ldapproto.NewClient(config.LDAPConfig{URI: "ldaps://127.0.0.1:1", BaseDN: "DC=example,DC=com"}), logger, service.ServiceOptions{})
	sess, _ := s.sessions.Create("admin", "CN=admin", auth.RoleAdmin)
	req := httptest.NewRequest("PUT", "/api/v1/dns/zones/example.com/records", strings.NewReader(`{"name":"files","type":"A","oldData":"192.0.2.20","newData":"192.0.2.21"}`))
	req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
	req.Header.Set(csrfHeader, sess.CSRFToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Router().ServeHTTP(rec, req)
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), "credentials") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
