package web

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"sambaadm/internal/config"
)

// The real SDK talks TLS to an isolated bucket stub. Production still uses
// the system trust store. The stub implements only single-part object I/O.
func TestArchiveS3RoundTrip(t *testing.T) {
	raw := []byte("{\"objects\":[]}")
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	receipt := archiveReceipt{Name: "sambaadm-" + hash + ".json", Hash: hash}
	var mu sync.Mutex
	var stored []byte
	var corrupt bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.TLS == nil || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-access/") {
			t.Error("unsigned or insecure request")
			w.WriteHeader(403)
			return
		}
		if r.URL.Query().Has("location") {
			io.WriteString(w, "<LocationConstraint>us-east-1</LocationConstraint>")
			return
		}
		if r.URL.Path != "/snapshots/"+receipt.Name {
			t.Errorf("path %q", r.URL.Path)
			w.WriteHeader(400)
			return
		}
		switch r.Method {
		case "PUT":
			data, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(data, raw) {
				t.Errorf("bad upload %v, %d bytes", err, len(data))
			}
			stored = data
			w.Header().Set("ETag", "\"example\"")
			w.WriteHeader(200)
		case "GET", "HEAD":
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Length", fmt.Sprint(len(stored)))
			w.Header().Set("ETag", "\"example\"")
			if corrupt {
				stored[0] ^= 1
			}
			if r.Method == "GET" {
				w.Write(stored)
			}
		case "DELETE":
			stored = nil
			w.WriteHeader(204)
		default:
			t.Errorf("method %s", r.Method)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	c := config.ArchiveTarget{Endpoint: strings.TrimPrefix(server.URL, "https://"), Bucket: "snapshots", AccessEnv: "TEST_S3_KEY", SecretEnv: "TEST_S3_SECRET"}
	t.Setenv(c.AccessEnv, "test-access")
	t.Setenv(c.SecretEnv, "test-secret")
	client, err := archiveClient(c, server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	if err = archiveS3(t.Context(), client, c.Bucket, receipt, raw, false); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	corrupt = true
	mu.Unlock()
	if err = archiveS3(t.Context(), client, c.Bucket, receipt, raw, false); err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("expected integrity error, got %v", err)
	}
	if err = archiveS3(t.Context(), client, c.Bucket, receipt, nil, true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if stored != nil {
		t.Fatal("object still present")
	}
}
