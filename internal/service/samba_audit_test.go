package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSambaAuditConfigPreservesUnrelatedParameters(t *testing.T) {
	original := "# initial\n[global]\n  realm = TEST.LOCAL\n  log level = 1 \\\n    winbind:3 auth_json_audit:5@/var/log/samba/old.log\n  logging = syslog\n# retain comment\n[share]\n path = /srv/share\n"
	current, err := currentAuditLogLevel([]byte(original), "1")
	if err != nil || current != "1 winbind:3 auth_json_audit:5@/var/log/samba/old.log" {
		t.Fatal(current, err)
	}
	level := auditLogLevel(current, defaultSambaAuditFile)
	backend := auditFileBackend("syslog file@1")
	updated, err := auditSambaConfig([]byte(original), level, backend)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"realm = TEST.LOCAL", "winbind:3", "auth_json_audit:5@" + defaultSambaAuditFile,
		"dsdb_json_audit:5@" + defaultSambaAuditFile, "logging = syslog file", "# retain comment", "[share]\n path = /srv/share"} {
		if !strings.Contains(string(updated), want) {
			t.Fatalf("missing %q in %s", want, updated)
		}
	}
	if strings.Contains(string(updated), "old.log") || strings.Contains(string(updated), "logging = syslog\n") || strings.Count(string(updated), "log level =") != 1 {
		t.Fatal(string(updated))
	}
	repeated, err := auditSambaConfig(updated, auditLogLevel(level, defaultSambaAuditFile), auditFileBackend(backend))
	if err != nil || string(repeated) != string(updated) {
		t.Fatal("configuration is not idempotent", err)
	}
	for _, invalid := range []string{"[global]\ninclude = /etc/samba/extra.conf", "[global]\n[global]", "[share]\npath=/srv"} {
		if _, err := auditSambaConfig([]byte(invalid), level, backend); err == nil {
			t.Fatal("accepted unsupported configuration", invalid)
		}
	}
}

func TestSambaAuditSearchPagesAndExcludesAttributeValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	var records strings.Builder
	for i := 0; i < 1201; i++ {
		fmt.Fprintf(&records, `{"timestamp":"2026-12-01T10:00:00Z","type":"Authentication","Authentication":{"clientAccount":"Alice","remoteAddress":"192.0.2.1","status":"NT_STATUS_OK","serviceDescription":"Kerberos","authDescription":"%d"}}`+"\n", i)
	}
	records.WriteString(`{"timestamp":"2026-12-01T10:00:00Z","type":"dsdbChange","dsdbChange":{"userSid":"S-1-5-21-1","dn":"CN=Alice","statusCode":0,"attributes":{"unicodePwd":"private-value"}}}` + "\n")
	if err := os.WriteFile(path, []byte(records.String()), 0600); err != nil {
		t.Fatal(err)
	}
	input := SambaAuditRead{Filter: SambaAuditFilter{Account: "ALICE", Client: "192.0.2.1", Result: "success"}}
	count := 0
	for {
		page, err := readSambaAuditPage(t.Context(), "dc.example.com", path, input)
		if err != nil {
			t.Fatal(err)
		}
		count += len(page.Events)
		if page.Next == nil {
			break
		}
		input.Cursor = page.Next
	}
	if count != 1201 {
		t.Fatalf("read %d records, want 1201", count)
	}
	page, err := readSambaAuditPage(t.Context(), "dc.example.com", path, SambaAuditRead{Filter: SambaAuditFilter{Type: "dsdbChange"}})
	if err != nil {
		t.Fatal(err)
	}
	for page.Next != nil {
		page, err = readSambaAuditPage(t.Context(), "dc.example.com", path, SambaAuditRead{Filter: SambaAuditFilter{Type: "dsdbChange"}, Cursor: page.Next})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(page.Events) != 1 || page.Events[0].Target != "CN=Alice" || page.Events[0].Result != "success" {
		t.Fatal(page)
	}
	encoded, err := json.Marshal(page.Events)
	if err != nil || strings.Contains(string(encoded), "private-value") {
		t.Fatal("attribute value was exported", err)
	}
	if err = os.WriteFile(path, []byte("new file"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readSambaAuditPage(t.Context(), "dc.example.com", path, input); err == nil {
		t.Fatal("truncated source accepted")
	}
}
