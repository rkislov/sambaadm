package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sambaadm/internal/agent"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/audit"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func TestOperationsRequireAdminAndCSRF(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	for _, role := range []auth.Role{auth.RoleReadonly, auth.RoleHelpdesk, auth.RoleAdmin} {
		session, _ := s.sessions.Create("test", "CN=test", role)
		for _, section := range []string{"health", "alerts", "changes", "linux"} {
			for _, method := range []string{"GET", "POST"} {
				r := httptest.NewRequest(method, "/api/v1/operations/"+section, strings.NewReader(`{"Action":"scan"}`))
				r.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: session.ID})
				w := httptest.NewRecorder()
				s.Router().ServeHTTP(w, r)
				if method == "POST" || role != auth.RoleAdmin {
					if w.Code != 403 {
						t.Fatalf("%s %s %s %d", section, role, method, w.Code)
					}
				} else if section != "changes" && w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
			}
		}
	}
}

func TestDomainMonitorPersistenceAndChannelValidation(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	ctx := context.Background()
	if _, e := s.monitorDomain(ctx, opsInput{Action: "scan"}, true); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(s.cfg.Server.SettingsDir, "domain-monitor.json")
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("monitor active by default")
	}
	t.Setenv("SAMBAADM_WEBHOOK_URL", "http://example.org")
	if s.validateChannels(monitorSettings{Days: 30, Channels: []string{"webhook"}}) == nil {
		t.Fatal("cleartext webhook")
	}
	if _, e := s.monitorDomain(ctx, opsInput{Action: "save", Settings: monitorSettings{Days: 7, Enabled: true}}, false); e != nil {
		t.Fatal(e)
	}
	if _, e := s.monitorDomain(ctx, opsInput{Action: "scan"}, true); e != nil {
		t.Fatal(e)
	}
	out, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil || out.(domainSnapshot).At.IsZero() || len(out.(domainSnapshot).Warnings) == 0 || out.(domainSnapshot).Settings.Days != 7 {
		t.Fatal(e, out)
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal(e, info)
	}
}

func TestMonitorTransitionsAndRetention(t *testing.T) {
	m := monitorState{Incidents: map[string]string{}}
	m.At = time.Now()
	m.Trends = map[string][]service.HostSample{"retired": {{Time: m.At.AddDate(0, 0, -31).UnixMilli()}}}
	m.Nodes = []dcSnapshot{{Node: "dc", Helper: "dev", Replication: "degraded", DNS: true, LDAPS: true, LDAP: true, Kerberos: true, Sample: service.HostSample{Time: 123}}}
	m.inspectNodes()
	m.inspectNodes()
	if len(m.Events) != 1 || len(m.Trends) != 1 || len(m.Trends["dc"]) != 1 {
		t.Fatal(m)
	}
	m.Nodes[0].Replication = "healthy"
	m.inspectNodes()
	if len(m.Events) != 2 || len(m.Incidents) != 0 {
		t.Fatal(m)
	}
	report := &service.UserSecurityDashboard{Rows: []service.UserSecurityRow{{Login: "ann", Lockout: "locked", Categories: []string{"admins"}}}}
	m.accounts(report)
	m.accounts(report)
	if len(m.Events) != 3 {
		t.Fatal(m.Events)
	}
	m.accounts(&service.UserSecurityDashboard{Warnings: map[string]string{"admins": "unavailable"}})
	if len(m.Events) != 3 {
		t.Fatal("false admin removal")
	}
	report.Rows[0].Categories = nil
	m.accounts(report)
	if len(m.Events) != 4 || m.Events[3].Kind != "admins" {
		t.Fatal(m.Events)
	}
}

func TestChangesOnlyFromServerJournal(t *testing.T) {
	s := testWorkspaceServer(t)
	l, e := audit.New(filepath.Join(t.TempDir(), "history"))
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	s.audit = l
	l.Log(audit.Event{Actor: "admin", Action: "user.update", Target: "CN=a", Result: "success", Details: service.DirectoryDelta{GUID: "abc", Revision: "1", Changes: []service.FieldChange{{Field: "title", Before: "old", After: "new"}}}})
	l.Log(audit.Event{Action: "user.password", Target: "CN=a", Result: "success"})
	data, e := s.directoryHistory(context.Background(), opsInput{}, "", "")
	if e != nil {
		t.Fatal(e)
	}
	rows := data.([]historyItem)
	if len(rows) != 1 || !rows[0].Restore || rows[0].Changes[0].Before != "old" {
		t.Fatal(rows)
	}
	for _, in := range []opsInput{{Action: "restore", ID: rows[0].ID}, {Action: "restore", Confirm: true, ID: "client-supplied"}} {
		if _, e = s.directoryHistory(context.Background(), in, "", ""); e != errOperation {
			t.Fatal(e)
		}
	}
}

type trapper struct {
	*bytes.Reader
	sent bytes.Buffer
}

func (t *trapper) Write(p []byte) (int, error) { return t.sent.Write(p) }
func TestDomainZabbixAcknowledgement(t *testing.T) {
	for _, success := range []bool{false, true} {
		info := "processed: 0; failed: 1;"
		if success {
			info = "processed: 1; failed: 0;"
		}
		answer := []byte(`{"response":"success","info":"` + info + `"}`)
		header := binary.LittleEndian.AppendUint64([]byte("ZBXD\x01"), uint64(len(answer)))
		receiver := &trapper{Reader: bytes.NewReader(append(header, answer...))}
		if zabbixAlert(receiver, "host", "message") != success || !strings.Contains(receiver.sent.String(), "sambaadm.alert") {
			t.Fatal("trapper response")
		}
	}
}

func TestFleetSignedPlanBoundToActorAndTask(t *testing.T) {
	dir := t.TempDir()
	key, pub, ca := filepath.Join(dir, "private"), filepath.Join(dir, "public"), filepath.Join(dir, "ca")
	if err := agent.GenerateKey(key, pub); err != nil {
		t.Fatal(err)
	}
	const node = "dc.example.org"
	verifier, err := agent.NewVerifier(node, []string{pub})
	if err != nil {
		t.Fatal(err)
	}
	applied := make(chan service.FleetInput, 2)
	endpoint := httptest.NewTLSServer(agent.API(verifier, func(_ context.Context, method string, raw json.RawMessage) (any, error) {
		var in service.FleetInput
		if e := json.Unmarshal(raw, &in); e != nil {
			return nil, e
		}
		if method == "fleet.apply" {
			applied <- in
		}
		return service.FleetResult{Revision: "helper-snapshot"}, nil
	}))
	defer endpoint.Close()
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpoint.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	s := testWorkspaceServer(t)
	s.svcs = &service.Services{Helpers: &agent.Client{Config: agent.Config{PrivateKey: key, HostNode: node, Nodes: []agent.Node{{Name: node, Transport: "https", Endpoint: endpoint.URL, CACert: ca}}}}}
	ctx := context.Background()
	task := service.FleetInput{Action: "banner", Value: "Example"}
	plan, err := s.linuxFleet(ctx, opsInput{Action: "plan", Nodes: []string{node}, Task: task}, "admin")
	if err != nil || plan.(fleetResponse).ID == "" {
		t.Fatal(err, plan)
	}
	input := opsInput{Action: "apply", Confirm: true, ID: plan.(fleetResponse).ID, Task: service.FleetInput{Action: "service"}}
	if _, err = s.linuxFleet(ctx, input, "other"); err == nil {
		t.Fatal("plan accepted for another actor")
	}
	result, err := s.linuxFleet(ctx, input, "admin")
	if err != nil || result.(fleetResponse).Rows[0].Error != "" {
		t.Fatal(err, result)
	}
	task.Revision = "helper-snapshot"
	if len(applied) != 1 || <-applied != task {
		t.Fatal("client changed approved plan")
	}
	if _, err = s.linuxFleet(ctx, input, "admin"); err == nil {
		t.Fatal("replayed plan")
	}
	s.cfg.Server.SettingsDir = dir
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	db, err := s.db(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.CloseOperations()
	task = service.FleetInput{Action: "package", Target: "chrony"}
	plan, err = s.systems(ctx, db, controlInput{Action: "plan", Task: task, Nodes: []string{node}, Wave: 1}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	when := time.Now().UTC().Add(time.Minute)
	later := controlInput{Action: "later", At: when, ID: plan.(fleetResponse).ID, Confirm: true}
	if _, err = s.systems(ctx, db, later, "other"); err == nil {
		t.Fatal("unauthorized schedule")
	}
	if _, err = s.systems(ctx, db, later, "admin"); err != nil {
		t.Fatal(err)
	}
	s.due(ctx, db, time.Now().UTC())
	if len(applied) != 0 {
		t.Fatal("early rollout")
	}
	for range 2 {
		s.due(ctx, db, when.Add(time.Second))
	}
	task.Revision = "helper-snapshot"
	if len(applied) != 1 || <-applied != task {
		t.Fatal("expected exactly one approved rollout")
	}
	rows, err := records(ctx, db, "job", 10)
	if err != nil || len(rows) != 1 {
		t.Fatal(err, rows)
	}
	j := schedule{Kind: "inventory", Nodes: []string{node}, Cron: "0 * * * *", Timeout: 30, Enabled: true, Actor: "admin"}
	if _, err = db.Put(ctx, "schedule", "inventory", "", time.Now(), j); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s.due(ctx, db, time.Now().UTC())
	}
	rows, err = records(ctx, db, "job", 10)
	if err != nil || len(rows) != 2 {
		t.Fatal(err, rows)
	}

}
