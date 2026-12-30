package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sambaadm/internal/config"
	ldapproto "sambaadm/internal/ldap"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
	"sambaadm/internal/audit"
	"sambaadm/internal/auth"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/pki"
	"sambaadm/internal/service"
)

func TestControlAccess(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	defer s.CloseOperations()
	for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleHelpdesk, auth.RoleReadonly} {
		sess, _ := s.sessions.Create("admin", "CN=test", role)
		for section := range controlPages {
			for _, method := range []string{"GET", "POST"} {
				if role == auth.RoleAdmin && method == "GET" && section == "person" {
					continue
				}
				req := httptest.NewRequest(method, "/api/v1/control/"+section, strings.NewReader(`{"Action":"test"}`))
				req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
				rr := httptest.NewRecorder()
				s.Router().ServeHTTP(rr, req)
				want := 403
				if method == "GET" && role == auth.RoleAdmin {
					want = 200
				}
				if rr.Code != want {
					t.Fatalf("%v %v %v %d %v", role, section, method, rr.Code, rr.Body)
				}
			}
		}
	}
}
func TestControlRecords(t *testing.T) {
	ctx := t.Context()
	db, e := opsdb.Open(ctx, t.TempDir(), "example.org", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	evt := monitorEvent{Kind: "lock", Key: "user", Message: "locked", At: time.Now()}
	if e = trackIncident(ctx, db, evt); e != nil {
		t.Fatal(e)
	}
	rows, e := records(ctx, db, "incident", 10)
	if e != nil || len(rows) != 1 {
		t.Fatal(e, rows)
	}
	in := controlInput{Action: "edit", ID: rows[0].ID, Revision: rows[0].Revision, Status: "working", Owner: "admin", Priority: "normal", Comment: "checking"}
	if _, e = incidentAction(ctx, db, in, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = incidentAction(ctx, db, in, "other"); !errors.Is(e, opsdb.Conflict) {
		t.Fatal(e)
	}
	evt.Cleared = true
	if e = trackIncident(ctx, db, evt); e != nil {
		t.Fatal(e)
	}
	var item incident
	if _, e = db.Get(ctx, "incident", in.ID, &item); e != nil || item.Status != "closed" || item.Owner != "admin" || len(item.Notes) != 3 {
		t.Fatal(e, item)
	}
}
func TestControlImport(t *testing.T) {
	csv := func(v string) ([]personRow, error) {
		return parsePeople(base64.StdEncoding.EncodeToString([]byte(v)), "csv", personRow{Department: "IT"})
	}
	for _, v := range []string{"employeeID\n0123\n0123", "employeeID\n12345678901234567", "login,password\na,b", "login\na\nA", "login,mail\na,=formula", "login,login\na,b", "mail\na"} {
		if _, e := csv(v); e == nil {
			t.Fatal(v)
		}
	}
	rows, e := csv("\ufefflogin;ou\na;OU=Test,DC=example,DC=org")
	if e != nil || len(rows) != 1 || rows[0].Department != "IT" || rows[0].OU == "" {
		t.Fatal(e, rows)
	}
	file := excelize.NewFile()
	defer file.Close()
	file.SetCellValue("Sheet1", "A1", "login")
	file.SetCellValue("Sheet1", "A2", "user")
	data, e := file.WriteToBuffer()
	if e != nil {
		t.Fatal(e)
	}
	rows, e = parsePeople(base64.StdEncoding.EncodeToString(data.Bytes()), "xlsx", personRow{})
	if e != nil || len(rows) != 1 || rows[0].Login != "user" {
		t.Fatal(e, rows)
	}
}
func TestControlSchedule(t *testing.T) {
	ctx := t.Context()
	db, e := opsdb.Open(ctx, t.TempDir(), "example.org", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	j := schedule{Cron: "0 6 1 * *", Kind: "backup", Timeout: 300, Retries: 1}
	if _, e = parseSchedule(j); e == nil {
		t.Fatal("write retry accepted")
	}
	j.Kind = "sysvol"
	j.Enabled = true
	j.Lease = time.Now().Add(-time.Minute)
	if _, e = db.Put(ctx, "schedule", "one", "", time.Now(), j); e != nil {
		t.Fatal(e)
	}
	s := testWorkspaceServer(t)
	for range 2 {
		s.due(ctx, db, time.Now().UTC())
	}
	rows, e := records(ctx, db, "job", 10)
	if e != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Data), "interrupted") {
		t.Fatal(e, rows)
	}
	_, e = s.scheduleAPI(ctx, db, controlInput{Action: "create", Schedule: j}, service.EmployeeActor{})
	if e == nil {
		t.Fatal("no confirmation")
	}
	diff, e := comparePolicies([]string{"a", "b"}, []map[string]string{{"a": "1", "b": "2"}, {"a": "2", "c": "2"}})
	if e != nil || len(diff) != 3 {
		t.Fatal(e, diff)
	}
}
func TestControlMetricsUnknown(t *testing.T) {
	for name, want := range map[string]string{"degraded": "0", "healthy": "1", "no-partners": "2", "unverified": "3", "unknown": "4"} {
		var b strings.Builder
		writeDCMetrics(&b, "example.org", nodeMetrics{Node: "dc01", drs: name})
		if got := b.String(); got != `sambaadm_drs_status{domain="example.org",dc="dc01"} `+want+"\n" {
			t.Fatal(got)
		}
	}
}

func TestControlMetrics(t *testing.T) {
	s := testWorkspaceServer(t)
	dir := t.TempDir()
	s.cfg.Server.SettingsDir = dir
	s.cfg.Server.Metrics = true
	s.router = s.buildRouter()
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	s.cfg.Server.MetricsTokenEnv = "TEST_METRICS_TOKEN"
	token := strings.Repeat("x", 32)
	t.Setenv(s.cfg.Server.MetricsTokenEnv, token)
	dynamicTCP := 3
	state := monitorState{domainSnapshot: domainSnapshot{At: time.Now().UTC(), Counts: map[string]int{"locked": 2}, Nodes: []dcSnapshot{{Node: "dc.example.org", Helper: "test", SYSVOL: "abc", Replication: "degraded", DynamicTCP: &dynamicTCP, Listeners: []service.DCListener{{Network: "tcp", Port: 445, Service: "SMB", Open: true}, {Network: "udp", Port: 389, Service: "CLDAP"}}, Links: []service.ReplNeighbor{{Direction: "inbound", Partner: "dc02", Partition: "DC=example,DC=org", Result: "1722", Failures: 4, LastSuccess: "2026-01-01T00:00:00Z"}}}}, Settings: monitorSettings{Email: "secret"}}}
	if e := saveHAJSON(filepath.Join(dir, "domain-monitor.json"), state); e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		suffix, token string
		status        int
	}{{"", "", 401}, {"", token, 200}, {"?format=json", token, 200}} {
		req := httptest.NewRequest("GET", "/metrics/domain"+test.suffix, nil)
		req.Header.Set("Authorization", "Bearer "+test.token)
		rr := httptest.NewRecorder()
		s.Router().ServeHTTP(rr, req)
		if rr.Code != test.status || strings.Contains(rr.Body.String(), "secret") {
			t.Fatal(rr.Code, rr.Body)
		}
		if test.suffix == "" && test.status == 200 {
			for _, line := range []string{`sambaadm_samba_dynamic_tcp_listeners{domain="example.org",dc="dc.example.org"} 3`, `sambaadm_drs_status{domain="example.org",dc="dc.example.org"} 0`, `partner="dc02",partition="DC=example,DC=org"} 1722`, `partition="DC=example,DC=org"} 4`, `sambaadm_drs_last_success_timestamp_seconds`, `sambaadm_samba_tcp_listening{domain="example.org",dc="dc.example.org",port="445",service="SMB"} 1`, `port="389",service="CLDAP"} 0`} {
				if !strings.Contains(rr.Body.String(), line) {
					t.Fatal(line, rr.Body.String())
				}
			}
		}
		if test.suffix != "" && strings.Contains(rr.Body.String(), "dc02") {
			t.Fatal("Prometheus-only details leaked into JSON")
		}
		if test.suffix != "" && !json.Valid(rr.Body.Bytes()) {
			t.Fatal(rr.Body)
		}
		if test.suffix == "" && test.status == 200 && !strings.Contains(rr.Body.String(), "sambaadm_locked_users") {
			t.Fatal(rr.Body)
		}
	}
}

func TestIntegrationControlPeople(t *testing.T) {
	if os.Getenv("SAMBAADM_IT") != "1" || os.Getenv("SAMBAADM_IT_MUTATE") != "SAMBAADM.TEST" {
		t.Skip("requires disposable Samba lab")
	}
	s := testWorkspaceServer(t)
	s.cfg.LDAP = config.LDAPConfig{URI: os.Getenv("SAMBAADM_IT_URI"), BaseDN: "DC=sambaadm,DC=test", Bind: config.BindConfig{User: os.Getenv("SAMBAADM_IT_USER"), Type: "simple", PasswordEnv: "SAMBAADM_PASSWORD"}}
	s.ldap = ldapproto.NewServiceClient(s.cfg.LDAP, s.cfg.BindPassword)
	defer s.ldap.Close()
	s.cfg.Server.SettingsDir = t.TempDir()
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	s.audit = logger
	s.svcs = service.NewWithOptions(s.ldap, s.audit, service.ServiceOptions{Username: s.cfg.LDAP.Bind.User, Password: s.cfg.BindPassword})
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer s.CloseOperations()
	actor := service.EmployeeActor{Name: "test", DN: "CN=test", ID: "test"}
	login := "itbatch" + time.Now().Format("150405")
	defer s.svcs.Users.Delete(ctx, login, "test", "")
	run := func(kind, dep string) {
		csvLogin := login
		if kind != "join" {
			csvLogin = ""
		}
		input := controlInput{Action: "preview", Kind: kind, File: base64.StdEncoding.EncodeToString([]byte("login;employeeID;department\n" + csvLogin + ";" + login + ";" + dep)), Format: "csv"}
		raw, e := s.people(ctx, db, input, actor)
		if e != nil {
			t.Fatal(e)
		}
		b := raw.(*personBatch)
		if b.ID == "" {
			t.Fatal(b.Rows)
		}
		apply := controlInput{Action: "apply", Confirm: true, ID: b.ID}
		if _, e = s.people(ctx, db, apply, service.EmployeeActor{Name: "other"}); e == nil {
			t.Fatal("another actor used a plan")
		}
		raw, e = s.people(ctx, db, apply, actor)
		if e != nil {
			t.Fatal(e)
		}
		item := raw.(*personBatch).Rows[0]
		if item.Error != "" || item.Plan == nil || item.Plan.State != "completed" {
			t.Fatal(item.Error, item.Plan)
		}
		if _, e = s.people(ctx, db, apply, actor); e == nil {
			t.Fatal("plan reused")
		}
		u, e := s.svcs.Users.Show(ctx, login)
		if e != nil || u.Enabled || dep != "" && u.Department != dep {
			t.Fatal(e, u)
		}
	}
	run("join", "IT")
	run("transfer", "QA")
	if _, e := s.person(ctx, login); e != nil {
		t.Fatal(e)
	}
	run("offboard", "")
	// A second disposable account exercises the delayed path including stale and
	// future approvals; the scheduled workflow uses the same LDAP assertions.
	login += "b"
	run("join", "IT")
	defer s.svcs.Users.Delete(ctx, login, "test", "")
	svc := s.employees()
	plan, e := previewPerson(ctx, svc, actor, "offboard", personRow{Login: login})
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	for _, at := range []time.Time{now.Add(time.Hour), now.Add(-time.Hour)} {
		if _, e = svc.ApplyScheduledOffboard(ctx, plan.ID, plan.Revision, actor, now, at); e == nil {
			t.Fatal("invalid job window")
		}
	}
	if _, e = svc.ApplyScheduledOffboard(ctx, plan.ID, plan.Revision, actor, now, now); e != nil {
		t.Fatal(e)
	}
	if _, e = svc.ApplyScheduledOffboard(ctx, plan.ID, plan.Revision, actor, now, now); e == nil {
		t.Fatal("replayed departure")
	}
}

func TestIntegrationTemporaryGrant(t *testing.T) {
	if os.Getenv("SAMBAADM_IT") != "1" || os.Getenv("SAMBAADM_IT_MUTATE") != "SAMBAADM.TEST" {
		t.Skip("requires disposable Samba lab")
	}
	s := testWorkspaceServer(t)
	s.cfg.LDAP = config.LDAPConfig{URI: os.Getenv("SAMBAADM_IT_URI"), BaseDN: "DC=sambaadm,DC=test", Bind: config.BindConfig{User: os.Getenv("SAMBAADM_IT_USER"), Type: "simple", PasswordEnv: "SAMBAADM_PASSWORD"}}
	s.ldap = ldapproto.NewServiceClient(s.cfg.LDAP, s.cfg.BindPassword)
	defer s.ldap.Close()
	s.cfg.Server.SettingsDir = t.TempDir()
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	s.audit = logger
	s.svcs = service.NewWithOptions(s.ldap, s.audit, service.ServiceOptions{Username: s.cfg.LDAP.Bind.User, Password: s.cfg.BindPassword})
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer s.CloseOperations()
	login := "grant" + time.Now().Format("150405")
	g, e := s.svcs.Groups.Create(ctx, service.CreateGroupInput{Name: login + "group", Scope: "global", Category: "security"}, "test", "")
	if e != nil {
		t.Fatal(e)
	}
	defer s.svcs.Groups.Delete(ctx, g.SAMAccountName, "test", "")
	ou, e := s.svcs.OU.Create(ctx, service.CreateOUInput{Name: login + "staff"}, "test", "")
	if e != nil {
		t.Fatal(e)
	}
	defer s.svcs.OU.Delete(ctx, ou.DN, "test", "")
	u, e := s.svcs.Users.Create(ctx, service.CreateUserInput{Login: login, Password: "Only-For-Lab-9!" + login, Enabled: true}, "test", "")
	if e != nil {
		t.Fatal(e)
	}
	defer s.svcs.Users.Delete(ctx, login, "test", "")
	s.cfg.Auth.Roles.Admins = []string{"CN=Domain Admins,CN=Users," + s.cfg.LDAP.BaseDN}
	s.cfg.Auth.AccessGroups = []string{g.DN}
	dn, _, guid, e := s.resolveLoginIdentity(ctx, s.ldap, u.SAMAccountName)
	if e != nil || len(guid) != 32 {
		t.Fatal(e, guid)
	}
	q := accessRequest{UserID: guid, ID: "case", Login: login, DN: dn, Group: g.DN, Status: "pending", Days: 1}
	if present, e := s.accessTarget(ctx, &q, true); present || e != nil {
		t.Fatal(present, e)
	}
	if e = saveRequest(ctx, db, &q); e != nil {
		t.Fatal(e)
	}
	if e = s.changeAccess(ctx, db, q, "approve", "test", ""); e != nil {
		t.Fatal(e)
	}
	if present, e := s.accessTarget(ctx, &q, false); !present || e != nil {
		t.Fatal("not granted", e)
	}
	// Exercise scoped delegation through a real Samba AD group without changing the owner.
	deputy := login + "sub"
	if _, e := s.svcs.Users.Create(ctx, service.CreateUserInput{Login: deputy, Password: "Only-For-Lab-9!" + deputy, Enabled: true}, "test", ""); e != nil {
		t.Fatal(e)
	}
	defer s.svcs.Users.Delete(ctx, deputy, "test", "")
	now := time.Now().UTC()
	request := controlInput{Action: "preview", Absence: absenceInput{Login: login, Kind: "trip", Deputy: deputy, Group: g.DN, Start: now.Add(-time.Minute), End: now.Add(time.Hour)}}
	actor := service.EmployeeActor{ID: "lab-admin", Name: "test"}
	plan, e := s.absences(ctx, db, request, actor, true)
	if e != nil {
		t.Fatal(e)
	}
	request.Revision = plan.(map[string]any)["Revision"].(string)
	request.Action = "book"
	request.Confirm = true
	if _, e = s.absences(ctx, db, request, actor, true); e != nil {
		t.Fatal(e)
	}
	s.runAbsences(ctx, db, now)
	grant := plan.(map[string]any)["Plans"].([]absence)[0].Grant
	if ok, e := s.accessTarget(ctx, &grant, false); e != nil || !ok {
		t.Fatal("temporary deputy", e)
	}
	s.expireAccess(ctx, db, now.Add(2*time.Hour))
	if ok, e := s.accessTarget(ctx, &grant, false); e != nil || ok {
		t.Fatal("deputy retained membership", e)
	}
	if ok, e := s.accessTarget(ctx, &q, false); e != nil || !ok {
		t.Fatal("owner lost membership", e)
	}
	s.cfg.Server.CertificateDir = filepath.Join(t.TempDir(), "authority")
	if _, _, _, _, e := pki.AuthorityForYears(s.cfg.Server.CertificateDir, 2, false); e != nil {
		t.Fatal(e)
	}
	for _, format := range []string{"", "xlsx", "pdf"} {
		v, e := s.riskReview(ctx, db, controlInput{Action: "review", Days: 90, Format: format})
		if e != nil {
			t.Fatal("risk review", e)
		}
		if format != "" && len(v.([]byte)) < 100 {
			t.Fatal("empty report", format)
		}
	}
	policyName := "Trust-" + login
	if _, e := s.svcs.GPO.Create(ctx, policyName, "test", ""); e != nil {
		t.Fatal(e)
	}
	defer s.svcs.GPO.Delete(ctx, policyName, "test", "")
	root := controlInput{Kind: "local", ID: policyName}
	v, e := s.rootPolicy(ctx, root, actor)
	if e != nil {
		t.Fatal(e)
	}
	root.Confirm = true
	root.Revision = v.(map[string]any)["Revision"].(string)
	if _, e = s.rootPolicy(ctx, root, actor); e == nil {
		t.Fatal("empty fingerprint")
	}
	root.Label = v.(map[string]any)["SHA256"].(string)
	if _, e = s.rootPolicy(ctx, root, actor); e != nil {
		t.Fatal(e)
	}
	if _, e = s.rootPolicy(ctx, root, actor); e == nil {
		t.Fatal("duplicate trust policy")
	}
	// Check actual LDAP membership, the GUID binding, the portal API boundary,
	// and fresh membership on every request.
	s.cfg.Auth.ControlRoles = true
	if _, e = s.roleGroup(ctx, g.DN); e == nil {
		t.Fatal("requestable group used as delegated role")
	}
	s.cfg.Auth.AccessGroups = nil
	groupGUID, e := s.roleGroup(ctx, g.DN)
	if e != nil {
		t.Fatal(e)
	}
	role := sectionRole{Group: g.DN, GUID: groupGUID, Until: time.Now().Add(time.Hour), Sections: []string{"fleet"}}
	if _, e = db.Put(ctx, "sectionRole", "lab", "", time.Now(), role); e != nil {
		t.Fatal(e)
	}
	sess, e := s.sessions.Create(login, dn, auth.RolePortal)
	if e != nil {
		t.Fatal(e)
	}
	sess.ObjectGUID = guid
	checkPortal := func(action string, want int) {
		req := httptest.NewRequest(http.MethodPost, "https://localhost/api/v1/control/fleet", strings.NewReader(`{"Action":"`+action+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: sess.ID})
		rr := httptest.NewRecorder()
		s.Router().ServeHTTP(rr, req)
		if rr.Code != want {
			t.Fatalf("portal %s got %d want %d: %.200s", action, rr.Code, want, rr.Body.String())
		}
	}
	checkPortal("filter", 200)
	checkPortal("wake", 403)
	checkPortal("saveFilter", 403)
	checkPortal("journal", 403)
	// Only in this disposable server, treat the lab group as administrators.
	oldAdmins := s.cfg.Auth.Roles.Admins
	s.cfg.Auth.Roles.Admins = []string{g.DN}
	s.cfg.Auth.DualFleet = true
	reviewer, e := s.svcs.Users.Create(ctx, service.CreateUserInput{Login: login + "r", Password: "Only-For-Lab-9!" + login + "r", Enabled: true}, "test", "")
	if e != nil {
		t.Fatal(e)
	}
	defer s.svcs.Users.Delete(ctx, reviewer.SAMAccountName, "test", "")
	if e = s.svcs.Groups.AddMember(ctx, g.SAMAccountName, reviewer.DN, "test", ""); e != nil {
		t.Fatal(e)
	}
	_, _, second, e := s.resolveLoginIdentity(ctx, s.ldap, reviewer.SAMAccountName)
	if e != nil {
		t.Fatal(e)
	}
	s.operations.plans = map[string]fleetPlan{"lab": {Initiator: guid, Actor: login, Expires: time.Now().Add(time.Minute)}}
	approval := controlInput{ID: "lab", Action: "approve", Confirm: true}
	if _, e = s.reviewFleet(ctx, approval, service.EmployeeActor{ID: guid}); e == nil {
		t.Fatal("self approval")
	}
	if _, e = s.reviewFleet(ctx, approval, service.EmployeeActor{ID: second, Name: reviewer.SAMAccountName}); e != nil {
		t.Fatal(e)
	}
	if !s.approvedFleet(ctx, s.operations.plans["lab"]) {
		t.Fatal("two verified admins")
	}
	if e = s.svcs.Groups.RemoveMember(ctx, g.SAMAccountName, reviewer.DN, "test", ""); e != nil {
		t.Fatal(e)
	}
	if s.approvedFleet(ctx, s.operations.plans["lab"]) {
		t.Fatal("removed reviewer")
	}
	s.cfg.Auth.Roles.Admins = oldAdmins
	s.cfg.Auth.DualFleet = false
	s.cfg.Auth.AccessGroups = []string{g.DN}
	checkPortal("filter", 403)
	s.cfg.Auth.AccessGroups = nil
	if e = s.svcs.Users.Move(ctx, login, ou.DN, "test", ""); e != nil {
		t.Fatal(e)
	}
	if e = s.svcs.Users.Disable(ctx, login, "test", ""); e != nil {
		t.Fatal(e)
	}
	checkPortal("filter", 403)
	s.cfg.Auth.AccessGroups = []string{g.DN}
	s.expireAccess(ctx, db, time.Now().Add(25*time.Hour))
	if present, e := s.accessTarget(ctx, &q, false); present || e != nil {
		t.Fatal("not revoked", e)
	}
	var final accessRequest
	if _, e = db.Get(ctx, "access", q.ID, &final); e != nil || final.Status != "revoked" {
		t.Fatal(e, final)
	}
}
