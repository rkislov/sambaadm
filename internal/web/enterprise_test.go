package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
	"sambaadm/internal/config"
	"sambaadm/internal/service"
)

func TestEnterpriseScopes(t *testing.T) {
	now := time.Now()
	role := sectionRole{Group: "CN=Team,DC=test", Until: now.Add(time.Hour), Sections: []string{"fleet"}}
	groups := []string{"cn=team,dc=test"}
	if !allowedSection(role, groups, "fleet", now) || allowedSection(role, groups, "systems", now) || allowedSection(role, nil, "fleet", now) || allowedSection(role, groups, "fleet", role.Until) {
		t.Fatal("role limits")
	}
	for _, path := range []string{"/control/systems", "/api/v1/control/roles", "/control/fleet/other", "/control/people", "/control/../systems"} {
		if roleSection(path) != "" {
			t.Fatal(path)
		}
	}
	if roleSection("/api/v1/control/fleet") != "fleet" {
		t.Fatal("fleet missing")
	}
	for k, actions := range sectionActions {
		if controlPages[k] == "" {
			t.Fatal(k)
		}
		for _, a := range actions {
			switch a {
			case "filter", "device", "inspect", "live", "read":
			default:
				t.Fatal("write permission", k, a)
			}
		}
	}
	s := testWorkspaceServer(t)
	s.cfg.Auth.DualFleet = true
	p := fleetPlan{Initiator: "one", Approver: "one"}
	if s.approvedFleet(t.Context(), p) {
		t.Fatal("self approval")
	}
	if _, e := s.reviewFleet(t.Context(), controlInput{Action: "approve", Confirm: true}, service.EmployeeActor{ID: "two"}); e == nil {
		t.Fatal("unverified approval")
	}
}
func TestEnterpriseDevices(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	defer s.CloseOperations()
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	row := fleetRow{Node: "pc.example.org", Version: "v1", Result: service.FleetResult{OS: "ALT p11", Model: "Desktop", Updates: "Inst foo\nInst bar", Packages: []string{"foo 2.0"}, Disk: 100, FreeDisk: 9, RebootMarker: true}}
	if e = saveFleetSnapshot(ctx, db, row, now); e != nil {
		t.Fatal(e)
	}
	s.cfg.Server.Workstations = []string{row.Node}
	s.cfg.Server.ForbiddenPackages = []string{"foo", "bar"}
	overview, e := s.fleetOverview(ctx, db, controlInput{Filter: fleetFilter{State: "forbidden"}})
	if e != nil {
		t.Fatal(e)
	}
	devices := overview.(map[string]any)["Devices"].([]fleetDevice)
	if len(devices) != 1 || len(devices[0].Forbidden) != 1 || devices[0].Forbidden[0] != "foo" {
		t.Fatal(devices)
	}
	var v fleetDevice
	if _, e = db.Get(ctx, "device", row.Node, &v.fleetSnapshot); e != nil {
		t.Fatal(e)
	}
	if fleetState(v, now) != "missing" || v.Updates != 2 {
		t.Fatal(v)
	}
	v.Registered = true
	v.DN = "CN=pc,OU=Test,DC=example,DC=org"
	if fleetState(v, now) != "online" || fleetState(v, now.Add(25*time.Hour)) != "stale" {
		t.Fatal(v)
	}
	for _, k := range []string{"low", "updates", "reboot"} {
		if !matchStation(v, fleetFilter{State: k, OU: "ou=test", OS: "p11", Text: "desktop"}) {
			t.Fatal(k)
		}
	}
	if matchStation(v, fleetFilter{OU: "OU=Other"}) {
		t.Fatal(v)
	}
	row.Error = "offline"
	row.Result = service.FleetResult{}
	if e = saveFleetSnapshot(ctx, db, row, now); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Get(ctx, "device", row.Node, &v.fleetSnapshot); e != nil || fleetState(v, now) != "offline" || v.Model != "Desktop" {
		t.Fatal(v, e)
	}
	w := config.WakeTarget{MAC: "02:11:22:33:44:55", Destination: "192.168.1.255"}
	b, dst, e := magicPacket(w)
	if e != nil || dst.Port != 9 || len(b) != 102 || !bytes.Equal(b[6:], bytes.Repeat([]byte{2, 17, 34, 51, 68, 85}, 16)) {
		t.Fatal(e)
	}
	w.Destination = "203.0.113.1"
	if _, _, e = magicPacket(w); e == nil {
		t.Fatal("public destination")
	}
	if !schedulableFleet(service.FleetInput{Action: "station", Target: "upgrade"}) || schedulableFleet(service.FleetInput{Action: "station", Target: "poweroff"}) {
		t.Fatal("schedule restrictions")
	}
}
func TestEnterpriseReports(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.SettingsDir = t.TempDir()
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	defer s.CloseOperations()
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "test.csv")
	s.cfg.Server.HRInbox = path
	if e = os.WriteFile(path, []byte("login;department\nfirst;IT\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"Новый файл", "не изменился"} {
		msg, e := s.job(ctx, db, schedule{Kind: "hr"})
		if e != nil || !strings.Contains(msg, want) {
			t.Fatal(msg, e)
		}
	}
	if e = os.WriteFile(path, []byte("login;password\nfirst;bad"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.job(ctx, db, schedule{Kind: "hr"}); e == nil {
		t.Fatal("unsafe HR file")
	}
	if e = os.Symlink(path, path+"2"); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = readInbox(path + "2"); e == nil {
		t.Fatal("symlink allowed")
	}
	for _, host := range []string{"one", "one", "two"} {
		if e = heartbeat(ctx, db, host, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	records, e := records(ctx, db, "activeHistory", 10)
	if e != nil || len(records) != 2 {
		t.Fatal(records, e)
	}
}
func TestEnterpriseTemplate(t *testing.T) {
	b := `{"Schema":"sambaadm.alt.v1","Scope":"Machine","Settings":{"one":{"Key":"key","Digest":"test","State":"disabled"}}}`
	v, e := portablePolicy(b, "admin")
	if e != nil || v.Revision != "" || v.Actor != "admin" || v.ID == "" {
		t.Fatal(v, e)
	}
	for _, bad := range []string{b + b, strings.Replace(b, "disabled", "other", 1), strings.Replace(b, "Schema", "Actor", 1), strings.Replace(b, "Machine", "Computer", 1)} {
		if _, e = portablePolicy(bad, "admin"); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}
func TestEnterpriseTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "trust.pem")
	if e := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	m := config.TLSMonitor{Name: "lab", Address: srv.Listener.Addr().String(), CAFile: path}
	item, e := probeTLS(t.Context(), m)
	if e != nil || item.Hash == "" || item.Name != "lab" {
		t.Fatal(item, e)
	}
	m.CAFile = ""
	if _, e = probeTLS(t.Context(), m); e == nil {
		t.Fatal("untrusted accepted")
	}
	m.CRLFile = path
	m.OCSPFile = path
	if status := revocation(m, srv.Certificate(), &x509.Certificate{}, nil, time.Now()); !strings.Contains(status, "CRL не проверен") || !strings.Contains(status, "OCSP не проверен") {
		t.Fatal(status)
	}
	item.Until = time.Now().Add(13 * 24 * time.Hour)
	if !strings.Contains(certificateSummary(map[string]any{"Items": []certificateItem{item}}), "14 дн.") {
		t.Fatal(item)
	}
}
func TestEnterpriseRenewal(t *testing.T) {
	allow := []string{"dc1.example.org", "dc2.example.org"}
	if _, e := renewalNodes(allow, []string{"DC2.EXAMPLE.ORG", "dc1.example.org"}); e != nil {
		t.Fatal(e)
	}
	for _, found := range [][]string{nil, allow[:1], {allow[0], allow[0]}, {allow[0], "new.example.org"}} {
		if _, e := renewalNodes(allow, found); e == nil {
			t.Fatal(found)
		}
	}
	s := testWorkspaceServer(t)
	if _, e := s.renewLDAPS(t.Context(), nil, schedule{Timeout: 3600}); e == nil {
		t.Fatal("renewal not explicitly configured")
	}
	if _, e := parseSchedule(schedule{Kind: "renew-ldaps", Cron: "0 2 * * *", Timeout: 3600, Retries: 1}); e == nil {
		t.Fatal("renewal retry allowed")
	}
}
func TestEnterpriseRevocation(t *testing.T) {
	now := time.Now().UTC()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(42)}
	revoked := now.Add(-time.Hour)
	list, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: c.SerialNumber, RevocationTime: revoked}}}, ca, key)
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.TLSMonitor{CRLFile: filepath.Join(t.TempDir(), "list.crl")}
	if e = os.WriteFile(cfg.CRLFile, list, 0600); e != nil {
		t.Fatal(e)
	}
	resp, e := ocsp.CreateResponse(ca, ca, ocsp.Response{SerialNumber: c.SerialNumber, Status: ocsp.Revoked, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: revoked}, key)
	if e != nil {
		t.Fatal(e)
	}
	responder := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/ocsp-request" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(resp)
	}))
	defer responder.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = responder.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	t.Setenv("SAMBAADM_OCSP_URL", responder.URL)
	if status, e := checkClientOCSP(t.Context(), c, ca); e != nil || status != "Отозван по OCSP" {
		t.Fatal(e, status)
	}
	if status := revocation(cfg, c, ca, resp, now); status != "Отозван по CRL · Отозван по OCSP" {
		t.Fatal(status)
	}
	if status := revocation(cfg, c, ca, resp, now.Add(2*time.Hour)); status != "CRL не проверен · OCSP не проверен" {
		t.Fatal(status)
	}
}
