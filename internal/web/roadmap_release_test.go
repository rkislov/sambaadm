package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func TestRoadmapTokens(t *testing.T) {
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	a, _ := s.sessions.Create("admin", "cn=a", auth.RoleAdmin)
	send := func(slot, days string, want int) string {
		req := httptest.NewRequest("POST", "https://local/settings/integrations/token", strings.NewReader(url.Values{"action": {"generate"}, "slot": {slot}, "days": {days}}.Encode()))
		req.AddCookie(&http.Cookie{Name: "sambaadm_session", Value: a.ID})
		req.Header.Set(csrfHeader, a.CSRFToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(w.Code)
		}
		var v struct{ Token string }
		json.Unmarshal(w.Body.Bytes(), &v)
		return v.Token
	}
	send("zabbix", "0", 400)
	send("other", "30", 400)
	for _, slot := range []string{"zabbix", "prometheus"} {
		token := send(slot, "30", 200)
		key, e := s.metricsKey(slot)
		if e != nil || time.Until(key.Expires) < 29*24*time.Hour {
			t.Fatal(e)
		}
		for _, jsonFormat := range []bool{false, true} {
			path := "https://local/metrics/domain"
			if jsonFormat {
				path += "?format=json"
			}
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			id, ok := s.authorizeMetrics(req)
			if ok != (jsonFormat == (slot == "zabbix")) {
				t.Fatal("scope", slot)
			}
			if ok {
				s.recordRead(req, id)
			}
		}
		key.Expires = time.Now().Add(-time.Hour)
		if err := saveHAJSON(s.slotPath(slot), key); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "https://local/metrics/domain", nil)
		if slot == "zabbix" {
			req.URL.RawQuery = "format=json"
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if _, ok := s.authorizeMetrics(req); ok {
			t.Fatal("expired")
		}
	}
	db, _ := s.db(t.Context())
	reads, e := records(t.Context(), db, "metricUse", 10)
	if e != nil || len(reads) != 2 {
		t.Fatal(e, len(reads))
	}
}
func TestRoadmapReports(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for i := range 3 {
		_, e = db.Put(ctx, "sample", fmt.Sprint(i), "", time.Now().Add(-time.Duration(i+1)*time.Hour), historicalSample{Node: "dc01", DNS: i != 1, LDAP: true})
		if e != nil {
			t.Fatal(e)
		}
	}
	r, e := s.makeReport(ctx, db, "sla", 1, "dc01")
	if e != nil || len(r.Rows) != 1 || r.Rows[0][2] != "66.67%" || r.Rows[0][3] != "100.00%" {
		t.Fatal(e, r)
	}
	if _, e = s.makeReport(ctx, db, "sla", 0, ""); e == nil {
		t.Fatal("invalid duration")
	}
	if e = logRecord(ctx, db, "score", service.Assessment{Score: 80, At: time.Now(), Findings: []service.Finding{{Name: "LAPS", Objects: []string{"=1+1"}}}}); e != nil {
		t.Fatal(e)
	}
	r, e = s.makeReport(ctx, db, "security", 7, "LAPS")
	if e != nil || len(r.Rows) != 2 {
		t.Fatal(e, r)
	}
	if r.selectColumns("1,1") == nil || r.selectColumns("-1") == nil || r.selectColumns("3") == nil {
		t.Fatal("invalid columns accepted")
	}
	view := r
	view.Rows = append([][]string(nil), r.Rows...)
	if e = view.selectColumns("2,0"); e != nil || len(view.Columns) != 2 || view.Rows[1][0] != "=1+1" {
		t.Fatal(e, view)
	}
	pdf, e := r.file("pdf")
	if e != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatal(e)
	}
	xlsx, e := r.file("xlsx")
	if e != nil {
		t.Fatal(e)
	}
	book, e := excelize.OpenReader(bytes.NewReader(xlsx))
	if e != nil {
		t.Fatal(e)
	}
	defer book.Close()
	if formula, _ := book.GetCellFormula(book.GetSheetName(0), "C5"); formula != "" {
		t.Fatal("formula injection")
	}
	raw := haMailMessage("from@example.org", haMailDelivery{To: "to@example.org", Event: haNotification{Type: "domain-alert", Node: "report", At: time.Now()}}, "id", "")
	m, e := mail.ReadMessage(bytes.NewReader(reportMessage(raw, map[string][]byte{"pdf": pdf, "xlsx": xlsx})))
	if e != nil {
		t.Fatal(e)
	}
	_, params, e := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if e != nil {
		t.Fatal(e)
	}
	reader := multipart.NewReader(m.Body, params["boundary"])
	for _, name := range []string{"", "sambaadm.pdf", "sambaadm.xlsx"} {
		part, e := reader.NextPart()
		if e != nil || part.FileName() != name {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(part)
		if len(b) == 0 {
			t.Fatal(name)
		}
	}
}
func TestRoadmapConnectors(t *testing.T) {
	var hit int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock-only" {
			t.Error("wrong token")
		}
		hit++
		var v map[string]any
		if r.Method == "POST" {
			if e := json.NewDecoder(r.Body).Decode(&v); e != nil {
				t.Error(e)
				return
			}
		}
		switch r.URL.Path {
		case "/zabbix":
			if v["method"] != "configuration.import" || !strings.Contains(fmt.Sprint(v["params"]), "triggers") {
				t.Error("Zabbix request")
			}
			fmt.Fprint(w, `{"id":1,"result":true}`)
		case "/grafana":
			if !strings.Contains(fmt.Sprint(v["spec"]), "prom-123") {
				t.Error("Grafana source")
			}
			json.NewEncoder(w).Encode(map[string]any{"metadata": v["metadata"]})
		case "/hr":
			fmt.Fprint(w, "login;title\nalice;ИТ\n")
		case "/pki":
			fmt.Fprint(w, `{"id":"job","issued":{"dc":"bad certificate"}}`)
		default:
			http.Redirect(w, r, "/hr", 302)
		}
	}))
	defer srv.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	t.Setenv("SAMBAADM_GRAFANA_DATASOURCE", "prom-123")
	for _, name := range []string{"GRAFANA", "ZABBIX", "HR", "PKI", "REDIRECT"} {
		t.Setenv("SAMBAADM_"+name+"_API", srv.URL+"/"+strings.ToLower(name))
		t.Setenv("SAMBAADM_"+name+"_TOKEN", "mock-only")
	}
	for _, name := range []string{"grafana", "zabbix"} {
		if e := importMonitoring(t.Context(), name, "https://dc.example.org"); e != nil {
			t.Fatal(e)
		}
	}
	if data, e := connector(t.Context(), "HR", nil); e != nil || !strings.Contains(string(data), "alice") {
		t.Fatal(e)
	}
	if _, e := connector(t.Context(), "REDIRECT", nil); e == nil {
		t.Fatal("redirect followed")
	}
	job := &certificateRollout{Status: "awaiting-ca", ID: "job", Created: time.Now(), Nodes: []certificateRolloutNode{{Node: "dc", State: &service.CertificateDeployState{CSR: []byte("test-csr")}}}}
	issued, e := issueViaGateway(t.Context(), job)
	if e != nil || issued["dc"] != "bad certificate" {
		t.Fatal(issued, e)
	}
	job.ID = "other"
	if _, e := issueViaGateway(t.Context(), job); e == nil {
		t.Fatal("mismatched id")
	}
	job.Created = time.Now().Add(-2 * time.Hour)
	if _, e := issueViaGateway(t.Context(), job); e == nil {
		t.Fatal("expired job")
	}
	if hit != 6 {
		t.Fatal(hit)
	}
}

func TestRoadmapLoad(t *testing.T) {
	if os.Getenv("SAMBAADM_REPORT_LOAD") != "1" {
		t.Skip("opt-in volume test")
	}
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	at := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 100000; i++ {
		if _, e := db.Put(t.Context(), "sample", fmt.Sprint(i), "", at, historicalSample{Node: fmt.Sprintf("dc%03d", i%100), LDAP: true}); e != nil {
			t.Fatal(e)
		}
	}
	start := time.Now()
	r, e := s.makeReport(t.Context(), db, "sla", 1, "")
	if e != nil || len(r.Rows) != 100 || r.Rows[0][1] != "1000" {
		t.Fatal(e)
	}
	t.Log("100000 samples, 100 nodes, report duration", time.Since(start))
}

func TestRoadmapPromotion(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	dir := s.cfg.Server.SettingsDir
	if e := promoteMonitor(ctx, db, dir); e != nil {
		t.Fatal(e)
	}
	s.cfg.Server.StandbySync = true
	if e = s.setScheduled(true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.monitorDomain(ctx, opsInput{Action: "save", Settings: monitorSettings{Days: 12}}, false); e != nil {
		t.Fatal(e)
	}
	other := t.TempDir()
	if e = promoteMonitor(ctx, db, other); e != nil {
		t.Fatal(e)
	}
	s.cfg.Server.StandbySync = false
	s.cfg.Server.SettingsDir = other
	if !s.scheduled() {
		t.Fatal("missing update flag after promotion")
	}
	v, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil || v.(domainSnapshot).Settings.Days != 12 {
		t.Fatal(v, e)
	}
	now := time.Now()
	for _, host := range []string{"active", "passive", "stale"} {
		at := now
		if host == "stale" {
			at = now.Add(-time.Minute)
		}
		if _, e = db.Put(ctx, "passiveNode", host, "*", at, activeNode{host, at}); e != nil {
			t.Fatal(e)
		}
	}
	if peers := passiveNodes(ctx, db, &activeNode{"active", now}, now); len(peers) != 1 || peers[0].Host != "passive" {
		t.Fatal(peers)
	}
}

func TestRoadmapPostgres(t *testing.T) {
	const env = "SAMBAADM_TEST_PG_DSN"
	if os.Getenv(env) == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	realm := fmt.Sprintf("dc=test%d,dc=example", time.Now().UnixNano())
	setup := func() *Server {
		s := integrationPanel(t, t.TempDir())
		s.cfg.Server.OperationsDSNEnv = env
		s.cfg.LDAP.BaseDN = realm
		s.cfg.Server.Standby = true
		s.cfg.Server.StandbySync = true
		return s
	}
	s, other := setup(), setup()
	defer s.CloseOperations()
	defer other.CloseOperations()
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	leader, e := WaitForLeadership(ctx, s.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if leader != nil {
			leader.Close()
		}
	}()
	if _, e = s.monitorDomain(ctx, opsInput{Action: "save", Settings: monitorSettings{Days: 85}}, false); e != nil {
		t.Fatal(e)
	}
	if e = s.setScheduled(true); e != nil {
		t.Fatal(e)
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if l, err := WaitForLeadership(c, other.cfg); l != nil || err != context.DeadlineExceeded {
		t.Fatal("standby", err)
	}
	db, e := s.db(ctx)
	if e != nil || len(passiveNodes(ctx, db, nil, time.Now())) != 1 {
		t.Fatal("heartbeat", e)
	}
	leader.Close()
	leader, e = WaitForLeadership(ctx, other.cfg)
	if e != nil {
		t.Fatal(e)
	}
	if !other.scheduled() {
		t.Fatal("standby did not restore update schedule")
	}
	other.cfg.Server.StandbySync = false
	raw, e := other.monitorDomain(ctx, opsInput{}, false)
	if e != nil || raw.(domainSnapshot).Settings.Days != 85 {
		t.Fatal(raw, e)
	}
}

func TestRoadmapHandoff(t *testing.T) {
	groups := []service.EmployeeRef{{Name: "Domain Users", Primary: true}, {Name: "finance-printer"}, {Name: "other"}}
	got := resourceGroups(groups, []string{"Domain Users", "Finance-Printer"})
	if len(got) != 1 || got[0].Name != "finance-printer" {
		t.Fatal(got)
	}
	if len(resourceGroups(groups, nil)) != 0 {
		t.Fatal("empty allowlist")
	}
}
