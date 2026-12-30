package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

func TestRoadmapEstate(t *testing.T) {
	ctx := t.Context()
	s := integrationPanel(t, t.TempDir())
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	s.cfg.Server.ForbiddenPackages = []string{"tool"}
	r := fleetRow{Node: "alt.lab.example"}
	r.Result.GPResult = "policy-alt"
	r.Result.Packages = []string{"tool 1"}
	if e = saveFleetSnapshot(ctx, db, r, now.Add(-time.Hour)); e != nil {
		t.Fatal(e)
	}
	r.Result.Packages = []string{"tool 2"}
	if e = saveFleetSnapshot(ctx, db, r, now); e != nil {
		t.Fatal(e)
	}
	item := windowsInventory{At: now.Add(-time.Hour), Node: "pc.lab.example", OS: "Windows", Packages: []string{"toolbox 1"}, History: []inventoryChange{{More: 99}}, Settings: []policySetting{{"user", "k", "n", "g", 2}}}
	parse := func() (windowsInventory, error) { b, _ := json.Marshal(item); return parseWindows(string(b), now) }
	first, e := parse()
	if e != nil || len(first.History) != 0 {
		t.Fatal(e, first)
	}
	if e = saveWindows(ctx, db, first, now); e != nil {
		t.Fatal(e)
	}
	item.Settings[0].Priority = 0
	if _, e = parse(); e == nil {
		t.Fatal("zero precedence")
	}
	item.Settings[0].Priority = 1
	item.CPU = "new"
	item.At = now
	n := 2
	item.PendingUpdates = &n
	if e = saveWindows(ctx, db, item, now); e != nil {
		t.Fatal(e)
	}
	for state, want := range map[string]string{"forbidden": r.Node, "unknown": r.Node, "updates": item.Node} {
		v, e := s.estate(ctx, db, controlInput{Filter: fleetFilter{State: state, Package: "TOOL"}})
		if e != nil {
			t.Fatal(e)
		}
		rows := v.([]estateRow)
		if len(rows) != 1 || rows[0].Node != want || rows[0].Changes != 1 {
			t.Fatal(state, rows)
		}
		d, e := s.estate(ctx, db, controlInput{Action: "inspect", ID: want, Kind: rows[0].Platform})
		if e != nil {
			t.Fatal(e)
		}
		detail := d.(estateDetail)
		if len(detail.History) != 1 || detail.History[0].More != 0 {
			t.Fatal(detail)
		}
		if want == r.Node && (detail.GPResult != "policy-alt" || detail.History[0].Removed[0] != "tool 1") {
			t.Fatal(detail)
		}
	}
}

func TestRoadmapContinuity(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s := integrationPanel(t, dir)
	defer s.CloseOperations()
	db, e := s.db(ctx)
	if e != nil {
		t.Fatal(e)
	}
	before := standbyProfile(s.cfg)
	s.cfg.Server.Workstations = []string{"x.lab.example"}
	if standbyProfile(s.cfg) == before {
		t.Fatal("profile mismatch ignored")
	}
	if e = seedMetricKeys(ctx, db, s.cfg); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	s.cfg.Server.Archive.Directory = dir
	raw := []byte("snapshot")
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	receipt := archiveReceipt{Name: "sambaadm-" + hash + ".json", Hash: hash, Target: archiveTarget(s.cfg.Server.Archive)}
	if _, e = db.Put(ctx, "archiveReceipt", "copy", "", now, receipt); e != nil {
		t.Fatal(e)
	}
	for i, data := range [][]byte{raw, []byte("broken")} {
		if e = os.WriteFile(filepath.Join(dir, receipt.Name), data, 0600); e != nil {
			t.Fatal(e)
		}
		if e = s.verifyReceipt(ctx, db, "copy"); (e == nil) != (i == 0) {
			t.Fatal(i, e)
		}
	}
	node := dcSnapshot{Node: "dc.lab.example", LDAP: true, Kerberos: true, DNS: true, Replication: "no-partners"}
	snap := domainSnapshot{At: now, Nodes: []dcSnapshot{node}, Roles: []service.FSMORole{{Role: "PDC", Owner: "CN=NTDS Settings,CN=DC,CN=Servers"}}}
	if got := diagnoseOwners(snap, now); len(got) != 7 || got[2].State != "В норме" || got[0].State != "Нет данных" {
		t.Fatal(got)
	}
	if diagnoseOwners(snap, now.Add(time.Hour))[2].State != "Устаревший снимок" {
		t.Fatal("stale")
	}
}

func TestRoadmapLegacy(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, e := opsdb.Open(ctx, dir, "DC=lab,DC=example", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now().UTC()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if e = json.NewEncoder(gz).Encode(opsdb.Record{Kind: "event", ID: "test", Revision: "r1", At: now, Data: json.RawMessage("{}")}); e != nil {
		t.Fatal(e)
	}
	if e = gz.Close(); e != nil {
		t.Fatal(e)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))
	run := func(confirm string) error { _, e := db.ImportLegacy(ctx, "event", b.Bytes(), confirm); return e }
	if run(hash) == nil {
		t.Fatal("unapproved")
	}
	for _, dn := range []string{"DC=other", "DC=lab,DC=example"} {
		data := fmt.Sprintf("{%q:{\"Kind\":\"event\",\"BaseDN\":%q}}", hash, dn)
		if e = os.WriteFile(filepath.Join(dir, "legacy-archives.json"), []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
		if dn == "DC=other" && run(hash) == nil {
			t.Fatal("other realm")
		}
	}
	if e = run(""); e != nil {
		t.Fatal(e)
	}
	if run("stale") == nil {
		t.Fatal("stale revision")
	}
	if e = run(hash); e != nil {
		t.Fatal(e)
	}
	if run(hash) == nil {
		t.Fatal("duplicate")
	}
	if rows, _, e := db.SearchArchive(ctx, "event", now.Add(-time.Hour), now.Add(time.Hour), ""); e != nil || len(rows) != 1 {
		t.Fatal(rows, e)
	}
}

func TestRoadmapMetricsAndCSV(t *testing.T) {
	var b strings.Builder
	v := 54.5
	writeDCMetrics(&b, "lab.example", nodeMetrics{Node: "dc", sample: service.HostSample{CPU: &v}, auth: &[2]int{3, 4}, units: []service.ServiceUnit{{ID: "ad", State: "failed"}, {ID: "dns", State: "unknown"}}})
	if !strings.Contains(b.String(), "sambaadm_dc_cpu_percent") || !strings.Contains(b.String(), "service=\"ad\"} 0") || strings.Contains(b.String(), "service=\"dns\"") || strings.Contains(b.String(), "memory_percent") || !strings.Contains(b.String(), "result=\"failure\"} 4") {
		t.Fatal(b.String())
	}
	head := "login;kind;start;end;deputy;group\n"
	row := "a;trip;2027-01-05T05:00:00Z;2027-01-05T10:00:00Z;b;\n"
	if items, e := absenceCSV("\ufeff" + head + row); e != nil || len(items) != 1 || items[0].Deputy != "b" {
		t.Fatal(e, items)
	}
	for _, bad := range []string{head, head + "a;b", head + strings.Repeat(row, 101), head + strings.Replace(row, "Z;", ";", 1)} {
		if _, e := absenceCSV(bad); e == nil {
			t.Fatal("malformed csv")
		}
	}
}
