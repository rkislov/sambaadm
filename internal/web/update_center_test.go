package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func TestHelperUpdateSelection(t *testing.T) {
	for version, want := range map[string]bool{"": true, "v0.9.9": true, "0.62.0": true, "v0.63.0": false, "v0.64.0": false, "dev": false} {
		if _, got := helperVersionState(version, "v0.63.0"); got != want {
			t.Errorf("%q selectable=%v", version, got)
		}
	}
	s := testWorkspaceServer(t)
	dir := t.TempDir()
	s.cfg.Server.EnrollmentDir = dir
	cfg := agent.Config{PrivateKey: "/etc/sambaadm/signing.key", HostNode: "dc.example.com",
		Nodes: []agent.Node{{Name: "dc.example.com", Endpoint: "https://dc.example.com", Transport: "https"}}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "nodes.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.validateUpdateNodes([]string{"DC.EXAMPLE.COM"}); err != nil {
		t.Fatal(err)
	}
	for _, nodes := range [][]string{{"other.example.com"}, {"dc.example.com", "DC.EXAMPLE.COM"}} {
		if s.validateUpdateNodes(nodes) == nil {
			t.Fatal("unexpected target accepted", nodes)
		}
	}
	if err = os.Mkdir(filepath.Join(dir, "packages"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "packages", "sambaadm-helper-0.62.0-alt1.x86_64.rpm"), []byte("cached"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if data, err := s.previousHelper(ctx, "v0.62.0", "x86_64"); err != nil || string(data) != "cached" {
		t.Fatal("offline package unavailable", err)
	}
}

func TestUpdateScheduleAndLockoutPermissions(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	for _, tc := range []struct {
		role         auth.Role
		path, method string
		csrf         bool
		want         int
	}{
		{auth.RoleReadonly, "/users/lockouts?login=alice", "GET", false, 403},
		{auth.RoleHelpdesk, "/users/lockouts?login=alice&hours=-1", "GET", false, 400},
		{auth.RoleHelpdesk, "/settings/updates", "POST", true, 403},
		{auth.RoleAdmin, "/settings/updates", "POST", false, 403},
		{auth.RoleAdmin, "/settings/updates", "POST", true, 303},
	} {
		sess, _ := s.sessions.Create("reader", "cn=reader", tc.role)
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("action=schedule&target=on"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		if tc.csrf {
			req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, req)
		if w.Code != tc.want || s.scheduled() != (tc.want == 303) {
			t.Fatalf("%v %s got %d: %s", tc.role, tc.path, w.Code, w.Body)
		}
	}
	if err := s.setScheduled(false); err != nil || s.scheduled() {
		t.Fatal("monitor still enabled", err)
	}
}

func TestLockoutReport(t *testing.T) {
	domain := &service.DomainInfo{DNSRoot: "example.org", NetBIOS: "EXAMPLE"}
	for _, tc := range []struct {
		account, domain string
		want            bool
	}{
		{"ann", "EXAMPLE", true}, {"ANN@example.org", "", true}, {"EXAMPLE\\ann", "", true},
		{"anna", "EXAMPLE", false}, {"ann", "OTHER", false}, {"ann@other.org", "", false},
	} {
		if sameLogin(service.RODCAuthEvent{Account: tc.account, Domain: tc.domain}, "Ann", domain) != tc.want {
			t.Error(tc)
		}
	}
	now := time.Now().UTC()
	attempt := func(minutes int, client, status string) loginAttempt {
		return loginAttempt{RODCAuthEvent: service.RODCAuthEvent{Time: now.Add(time.Duration(minutes) * time.Minute), Status: status}, Address: auditAddress(client), Success: status == "NT_STATUS_OK"}
	}
	p := lockoutReport{Login: "ann", Locked: true, Hours: 24, Sources: []lockoutSource{
		{Node: "a", Attempts: []loginAttempt{attempt(-5, "ipv4:192.0.2.1:111", "NT_STATUS_WRONG_PASSWORD"), attempt(-3, "", "NT_STATUS_OK")}},
		{Node: "b", Attempts: []loginAttempt{attempt(-1, "ipv4:192.0.2.2:234", "NT_STATUS_ACCOUNT_LOCKED_OUT"), attempt(-4, "ipv4:192.0.2.1:222", "NT_STATUS_LOGON_FAILURE")}},
		{Node: "c", Status: "Журнал недоступен"},
	}}
	p.PasswordChanged = now.Add(-270 * time.Second)
	p.analyze(now)
	if p.AfterChange != 1 || len(p.Buckets) != 24 || p.Buckets[23].Failed != 3 || p.Buckets[23].OK != 1 || len(p.Origins) != 1 || p.Origins[0].AfterChange != 1 {
		t.Fatal(p)
	}
	if p.Total != 4 || p.Failures != 3 || p.Frequency != 2 || p.MostFrequent != "192.0.2.1" || !p.LastSuccess.Equal(now.Add(-3*time.Minute)) || p.Attempts[0].Status != "NT_STATUS_ACCOUNT_LOCKED_OUT" {
		t.Fatal(p)
	}
	s := testWorkspaceServer(t)
	for _, role := range []auth.Role{auth.RoleHelpdesk, auth.RoleAdmin} {
		var html strings.Builder
		if err := s.tmpl.ExecuteTemplate(&html, "users/lockouts.html", pageData{Role: role, Content: p}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(html.String(), "/audit/samba?account=") != (role == auth.RoleAdmin) || !strings.Contains(html.String(), "Журнал недоступен") {
			t.Fatal("unexpected diagnostics")
		}
	}
}
