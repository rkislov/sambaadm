package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sambaadm/internal/pki"
	"testing"
	"time"

	"github.com/google/uuid"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

func TestRoadmapPropagation(t *testing.T) {
	for _, test := range []struct {
		name     string
		versions [2][]uint64
		ok       bool
	}{
		{"both", [2][]uint64{{1, 2, 2}, {1, 1, 2}}, true},
		{"different-start", [2][]uint64{{1}, {2}}, false},
		{"competing", [2][]uint64{{1, 2}, {1, 3}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			var calls [2]int
			v, e := watchChange(ctx, []string{"a", "b"}, func(i int) (uint64, error) { k := calls[i]; calls[i]++; return test.versions[i][k], nil }, time.Millisecond)
			if test.ok != (e == nil) || e == nil && (len(v.Seconds) != 2 || v.Seconds["a"] != 0 || v.Seconds["b"] <= 0 || v.Version != 2) {
				t.Fatal(v, e)
			}
		})
	}
}

func TestRoadmapRuleApproval(t *testing.T) {
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	author := service.EmployeeActor{Name: "one", ID: "01"}
	create := controlInput{Action: "save", Kind: "replication", Status: "incident", Confirm: true}
	if _, e = s.playbooks(ctx, db, create, author, false); e == nil {
		t.Fatal("http")
	}
	if _, e = s.playbooks(ctx, db, create, author, true); e != nil {
		t.Fatal(e)
	}
	j := schedule{Enabled: true, Kind: "backup", Label: "test", Nodes: []string{"dc1"}, Next: time.Now().Add(time.Hour)}
	if _, e = db.Put(ctx, "schedule", "bk", "", time.Now(), j); e != nil {
		t.Fatal(e)
	}
	create.Status = "schedule"
	create.ID = "bk"
	if _, e = s.playbooks(ctx, db, create, author, true); e != nil {
		t.Fatal(e)
	}
	at := time.Now().UTC()
	for range 2 {
		if e = enqueueRules(ctx, db, []monitorEvent{{At: at, Kind: "replication", Key: "DC"}, {At: at, Kind: "replication", Key: "xx", Cleared: true}}); e != nil {
			t.Fatal(e)
		}
		s.runRules(ctx, db, at)
	}
	runs, e := records(ctx, db, "execution", 50)
	if e != nil || len(runs) != 2 {
		t.Fatal(runs, e)
	}
	var pending opsdb.Record
	for _, row := range runs {
		var x execution
		if json.Unmarshal(row.Data, &x) != nil {
			t.Fatal()
		}
		if x.Status == "pending" {
			pending = row
		} else if x.Status != "done" {
			t.Fatal(x)
		}
	}
	approve := controlInput{Action: "approve", ID: pending.ID, Revision: pending.Revision, Confirm: true}
	if _, e = s.playbooks(ctx, db, approve, author, true); e == nil {
		t.Fatal("self approval")
	}
	peer := service.EmployeeActor{Name: "two", ID: "02"}
	if _, e = s.playbooks(ctx, db, approve, peer, true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.playbooks(ctx, db, approve, peer, true); e == nil {
		t.Fatal("replay")
	}
	if _, e = db.Get(ctx, "schedule", "bk", &j); e != nil || j.Next.After(time.Now()) {
		t.Fatal(j, e)
	}
}

func TestRoadmapDrillAndStandby(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s := integrationPanel(t, dir)
	defer s.CloseOperations()
	s.cfg.LDAP.BaseDN = "DC=example,DC=org"
	s.cfg.Server.Archive.Directory = t.TempDir()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	b := service.ObjectBackup{Format: "sambaadm-objects-v1", ID: uuid.NewString(), BaseDN: s.cfg.LDAP.BaseDN, Objects: []service.ObjectBackupEntry{{DN: "CN=a,DC=example,DC=org", GUID: "123456781234567890abcdef12345678"}}}
	raw, _ := json.Marshal(b)
	payload, _ := json.Marshal(map[string]any{"sha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "snapshot": json.RawMessage(raw)})
	hash := fmt.Sprintf("%x", sha256.Sum256(payload))
	r := archiveReceipt{Name: "sambaadm-" + hash + ".json", Backup: b.ID, Hash: hash, At: time.Now(), Target: archiveTarget(s.cfg.Server.Archive)}
	if _, e = db.Put(ctx, "archiveReceipt", "r", "", r.At, r); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(s.cfg.Server.Archive.Directory, r.Name)
	if e = os.WriteFile(path, payload, 0600); e != nil {
		t.Fatal(e)
	}
	if v, e := s.rehearsal(ctx, db, ""); e != nil || v.Objects != 1 {
		t.Fatal(v, e)
	}
	if e = os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.rehearsal(ctx, db, "r"); e == nil {
		t.Fatal("tampered")
	}
	mail := haMailState{Config: haMailConfig{haSMTPConfig: haSMTPConfig{Host: "mail.example.org", Port: 587, Security: "starttls"}}, Outbox: map[string]haMailDelivery{"old": {}}}
	if e = saveHAJSON(filepath.Join(dir, "ha-mail.json"), mail); e != nil {
		t.Fatal(e)
	}
	if e = mirrorSettings(ctx, db, dir, false); e != nil {
		t.Fatal(e)
	}
	dest := t.TempDir()
	if e = mirrorSettings(ctx, db, dest, true); e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile(filepath.Join(dest, "ha-mail.json"))
	var copy haMailState
	if e != nil || json.Unmarshal(raw, &copy) != nil || len(copy.Outbox) > 0 || copy.Config.Host != "mail.example.org" {
		t.Fatal(e)
	}
	t.Setenv("SAMBAADM_ALLOW_HANDOVER", "1")
	s.cfg.Server.Standby = true
	s.cfg.Server.StandbySync = true
	ch := s.EnableHandover()
	host, _ := os.Hostname()
	now := time.Now()
	if e = heartbeat(ctx, db, host, now); e != nil {
		t.Fatal(e)
	}
	for key, data := range map[string]any{"passiveConfig": standbyProfile(s.cfg), "passiveNode": activeNode{"second", now}} {
		if _, e = db.Put(ctx, key, "second", "", now, data); e != nil {
			t.Fatal(e)
		}
	}
	a := service.EmployeeActor{ID: "admin", Name: "admin"}
	in := controlInput{Action: "handover", ID: "second"}
	v, e := s.handoverRequest(ctx, db, in, a)
	if e != nil {
		t.Fatal(e)
	}
	in.Revision = v.(map[string]string)["Revision"]
	in.Confirm = true
	if _, e = s.handoverRequest(ctx, db, in, a); e == nil {
		t.Fatal("missing host confirmation")
	}
	in.Label = host
	if _, e = s.handoverRequest(ctx, db, in, a); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ch:
	default:
		t.Fatal("no signal")
	}
	if _, e = s.handoverRequest(ctx, db, in, a); e == nil {
		t.Fatal("replay")
	}
}

func TestRoadmapOversight(t *testing.T) {
	a := policyVersion{Settings: map[string]policyValue{"k": {Label: "lab", State: "enabled"}}}
	b := policyVersion{Settings: map[string]policyValue{"k": {Label: "lab", State: "disabled"}}}
	if len(compareADMX(a, b)) != 1 || len(compareADMX(a, a)) != 0 {
		t.Fatal("delta")
	}
	checks := auditPermissions([]service.GPFilterACE{{SID: "S-1-1-0", Mask: 0x40000}, {SID: "S-1-5-11", Mask: 0x100}, {Type: 1, Mask: 0x40000}})
	if len(checks) != 1 || checks[0].Category != "Широкие права записи" {
		t.Fatal(checks)
	}
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	ctx := t.Context()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	item := windowsInventory{At: now.Add(-time.Hour), Node: "pc.example.org", OS: "Windows", User: "alice", UserAt: now.Add(-time.Hour), UserPolicies: []computerPolicy{{Name: "Office", Status: "applied"}}}
	if e = saveWindows(ctx, db, item, now); e != nil {
		t.Fatal(e)
	}
	machine := windowsInventory{At: now, Node: item.Node, OS: item.OS, Machine: true, Certificates: []deviceCertificate{{"test", "root", now.Add(5 * 24 * time.Hour)}}}
	if e = saveWindows(ctx, db, machine, now); e != nil {
		t.Fatal(e)
	}
	v, e := s.estate(ctx, db, controlInput{Action: "inspect", ID: item.Node, Kind: "Windows"})
	if e != nil || v.(estateDetail).User != "alice" || !v.(estateDetail).UserAt.Equal(item.At) {
		t.Fatal(v, e)
	}
	v, e = s.calendarPKI(ctx, db, controlInput{}, service.EmployeeActor{}, true)
	if e != nil || v.(map[string]any)["Rows"].([]lifecycleCert)[0].State != "До 7 дн." {
		t.Fatal(v, e)
	}
}

func TestRoadmapOfflineRevocationList(t *testing.T) {
	ca, key, _, err := pki.LoadAuthority(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	raw, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(171), RevocationTime: now.Add(-2 * time.Hour)}}}, ca, key)
	if e != nil {
		t.Fatal(e)
	}
	data := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: raw}))
	if got, e := fullCRL(ca, data, now); e != nil || !got["ab"] {
		t.Fatal(got, e)
	}
	if _, e = fullCRL(ca, data, now.Add(2*time.Hour)); e == nil {
		t.Fatal("expired list")
	}
	if _, e = fullCRL(ca, data+data, now); e == nil {
		t.Fatal("mixed lists")
	}
}
