package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"sambaadm/internal/auth"
	"sambaadm/internal/config"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/policy"
	"sambaadm/internal/service"
)

func TestFactorReplayConcurrentAndThrottle(t *testing.T) {
	ctx := t.Context()
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000100, 0).UTC()
	key := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	code, e := totp.GenerateCode(key, now)
	if e != nil {
		t.Fatal(e)
	}
	var n atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if acceptCode(ctx, db, "x", key, code, now) {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 || acceptCode(ctx, db, "x", key, code, now) {
		t.Fatal(n.Load())
	}
	for range 5 {
		if acceptCode(ctx, db, "y", key, "badbad", now) {
			t.Fatal("invalid code accepted")
		}
	}
	if acceptCode(ctx, db, "y", key, code, now) {
		t.Fatal("rate limit")
	}
	future := now.Add(5 * time.Minute)
	next, _ := totp.GenerateCode(key, future)
	if !acceptCode(ctx, db, "y", key, next, future) {
		t.Fatal("throttle not cleared")
	}
	s.cfg.Auth.TOTPEnv = "TEST_USER_FACTORS"
	s.cfg.Auth.TOTPRequired = "privileged"
	t.Setenv(s.cfg.Auth.TOTPEnv, fmt.Sprintf("{%q:%q}", strings.Repeat("a", 32), key))
	s.factorKeys, e = s.cfg.Auth.FactorKeys()
	if e != nil {
		t.Fatal(e)
	}
	other := strings.Repeat("b", 32)
	if s.secondFactor(ctx, other, auth.RoleAdmin, "", false) || !s.secondFactor(ctx, other, auth.RoleReadonly, "", false) || s.secondFactor(ctx, other, auth.RoleReadonly, "", true) {
		t.Fatal("role gate")
	}
}
func TestOffhoursAndDistributedFailures(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.OfficeHours = "09:00-18:00"
	s.cfg.Server.Timezone = "Europe/Moscow"
	m := monitorState{Incidents: map[string]string{}, Critical: map[string][]string{}}
	m.Nodes = []dcSnapshot{{Node: "a"}, {Node: "b"}}
	m.At = time.Date(2026, 1, 12, 16, 5, 0, 0, time.UTC)
	logs := []service.RODCAuthReport{{Status: "available"}, {Status: "available"}}
	for i := range 5 {
		logs[i%2].Events = append(logs[i%2].Events, service.RODCAuthEvent{Time: m.At, Account: fmt.Sprint(i), Client: fmt.Sprintf("ipv4:192.0.2.1:%d", 100+i), Status: "NT_STATUS_LOGON_FAILURE"})
	}
	logs[0].Events = append(logs[0].Events, service.RODCAuthEvent{Time: m.At, Account: "Alice", PasswordType: "NTLMv1", Status: "NT_STATUS_OK"}, service.RODCAuthEvent{Time: m.At, Account: "PC$", Authentication: "NTLM", Status: "NT_STATUS_OK"})
	s.analyzeLogins(&m, logs, m.At.Add(-15*time.Minute))
	if len(m.Incidents) != 3 || m.Incidents["spray/192.0.2.1"] == "" {
		t.Fatal(m.Incidents)
	}
	logs[1].Truncated = true
	s.analyzeLogins(&m, logs, m.At.Add(time.Minute))
	if len(m.Incidents) != 3 {
		t.Fatal("partial report cleared incidents")
	}
	logs[1].Truncated = false
	s.analyzeLogins(&m, logs, m.At.Add(time.Minute))
	if len(m.Incidents) != 0 {
		t.Fatal(m.Incidents)
	}
	m.Events = nil
	m.groupChanges("group", []string{"A", "b"})
	m.groupChanges("group", []string{"a", "c"})
	if len(m.Events) != 2 {
		t.Fatal(m.Events)
	}
}
func TestApprovalBoundaries(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	defer s.CloseOperations()
	const team = "OU=Staff,DC=example,DC=com"
	const resource = "CN=Files,OU=Resources,DC=example,DC=com"
	s.cfg.Auth.Roles.Admins = []string{testAdminDN}
	s.cfg.Auth.AccessGroups = []string{testAdminDN, testHelpdeskDN, resource}
	s.cfg.Auth.Delegations = []config.Delegation{{Group: testHelpdeskDN, OU: team}}
	if !s.accessAllowed(resource) || s.accessAllowed(testHelpdeskDN) || s.accessAllowed(testAdminDN) || s.accessAllowed("CN=other") {
		t.Fatal("allowlist")
	}
	q := accessRequest{ID: "first", DN: "CN=a,OU=Ops," + team, UserID: "one", Status: "pending"}
	roles := []string{testHelpdeskDN}
	if !s.canReview("two", roles, false, q) || s.canReview("one", roles, true, q) || s.canReview("two", nil, false, q) {
		t.Fatal("review")
	}
	q.DN = "CN=a,OU=OtherStaff,DC=example,DC=com"
	if s.canReview("two", roles, false, q) {
		t.Fatal("unrelated OU")
	}
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = saveRequest(ctx, db, &q); e != nil {
		t.Fatal(e)
	}
	if e = s.changeAccess(ctx, db, q, "reject", "manager", ""); e != nil {
		t.Fatal(e)
	}
	if e = saveRequest(ctx, db, &q); !errors.Is(e, opsdb.Conflict) {
		t.Fatal(e)
	}
	rows, e := db.List(ctx, "access", time.Time{}, time.Now(), 50)
	if e != nil || len(rows) != 0 {
		t.Fatal("rejected in expiry queue")
	}
	q = accessRequest{ID: "granted", Status: "active", Until: time.Now().Add(-time.Hour)}
	if e = saveRequest(ctx, db, &q); e != nil {
		t.Fatal(e)
	}
	rows, e = db.List(ctx, "access", time.Time{}, time.Now(), 50)
	if e != nil || len(rows) != 1 {
		t.Fatal("expiry queue")
	}
}
func TestRuleProjectionAndSnapshot(t *testing.T) {
	sh := []service.Share{{Name: "r", ValidUsers: "@\"Domain Users\" @Other", WriteList: "alice", GuestOK: true}}
	if n := len(shareRules(sh, "alice", []service.UserGroup{{Name: "Domain Users"}})); n != 2 {
		t.Fatal(n)
	}
	if n := len(shareRules(sh, "other", nil)); n != 0 {
		t.Fatal(n)
	}
	rows := shareRules(sh, "", nil)
	if len(rows) != 4 || !rows[0].Risk || !rows[1].Risk {
		t.Fatal(rows)
	}
	v, e := freezePolicy("g", "a", &service.ALTPolicy{Scope: "Machine", Settings: []service.ALTSetting{{Definition: policy.Definition{ID: "x"}, Values: map[string]any{"port": 123}}}})
	if e != nil || string(v.Settings["x"].Values["port"]) != "123" {
		t.Fatal(v, e)
	}
}
func TestExternalCSRBoundToNodeAndKey(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.CertificateDir = filepath.Join(t.TempDir(), "ca")
	ca, key, raw, e := s.localCertificateAuthority()
	if e != nil {
		t.Fatal(e)
	}
	name := "dc.example.org"
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, k)
	if e != nil {
		t.Fatal(e)
	}
	state := &service.CertificateDeployState{CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})}
	job := &certificateRollout{Status: "awaiting-ca", Created: time.Now(), CA: raw, Nodes: []certificateRolloutNode{{Node: name, State: state}}}
	for _, tc := range []struct {
		name  string
		pub   *ecdsa.PublicKey
		valid bool
	}{{"other.example.org", &k.PublicKey, false}, {name, &key.PublicKey, false}, {name, &k.PublicKey, true}} {
		leaf, e := signLDAPCertificate(ca, key, tc.name, tc.pub, 1)
		if e != nil {
			t.Fatal(e)
		}
		if e = importIssued(job, ca, map[string]string{name: string(leaf)}); (e == nil) != tc.valid {
			t.Fatal(tc.name, e)
		}
	}
}
func TestArchiveReadback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := config.ArchiveTarget{Directory: dir}
	raw := []byte("snapshot")
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	r := archiveReceipt{Hash: hash, Name: "sambaadm-" + hash + ".json", Target: archiveTarget(c)}
	for range 2 {
		if e := archiveIO(t.Context(), c, r, raw, false); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(dir, r.Name), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if archiveIO(t.Context(), c, r, raw, false) == nil {
		t.Fatal("corrupt file accepted")
	}
	r.Name = "../other"
	if archiveIO(t.Context(), c, r, nil, true) == nil {
		t.Fatal("bad name accepted")
	}
}

func TestPortalSessionBoundaries(t *testing.T) {
	s := testWorkspaceServer(t)
	sess, e := s.sessions.Create("test", "CN=Test", auth.RolePortal)
	if e != nil {
		t.Fatal(e)
	}
	for path, want := range map[string]int{"/": 303, "/me": 200, "/users": 403, "/settings": 403, "/control/map": 403, "/api/v1/users": 403, "/api/v1/infra-search": 403, "/api/v1/me/access": 403} {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		rr := httptest.NewRecorder()
		s.Router().ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("%s %d", path, rr.Code)
		}
		if path == "/me" && strings.Contains(rr.Body.String(), "data-domain-search") {
			t.Error("portal showed admin navigation")
		}
	}
}
