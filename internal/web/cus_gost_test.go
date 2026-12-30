package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sambaadm/internal/service"
)

func TestRoadmapCUS(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.CertificateDir = filepath.Join(t.TempDir(), "ca")
	ca, key, _, e := s.localCertificateAuthority()
	if e != nil {
		t.Fatal(e)
	}
	nodeKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	const node = "dc.example.org"
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: node}, DNSNames: []string{node}}, nodeKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := signLDAPCertificate(ca, key, node, &nodeKey.PublicKey, 1)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := oneCertificate(leaf)
	if e != nil {
		t.Fatal(e)
	}
	job := &certificateRollout{Status: "awaiting-ca", Created: time.Now(), CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), Nodes: []certificateRolloutNode{{Node: node, State: &service.CertificateDeployState{CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})}}}}
	path := filepath.Join(t.TempDir(), "issuer.crl")
	publish := func(revoked bool) {
		now := time.Now()
		r := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
		if revoked {
			r.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: cert.SerialNumber, RevocationTime: now.Add(-2 * time.Hour)}}
		}
		data, e := x509.CreateRevocationList(rand.Reader, r, ca, key)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	publish(false)
	token := strings.Repeat("a", 64)
	var attempt atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Profile string `json:"profile"`
			CSR     []byte `json:"csr"`
		}
		if r.Method != "POST" || r.URL.Path != "/api/v1/requests" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&body) != nil || body.Profile != "ldaps" || !bytes.Equal(body.CSR, csr) {
			t.Error("wrong enrollment request")
			http.Error(w, "bad", 400)
			return
		}
		id := fmt.Sprintf("%x", sha256.Sum256(csr))
		state := "issued"
		switch attempt.Add(1) {
		case 1:
			state = "pending"
		case 2:
			state = "rejected"
		case 3:
			id = "other"
		}
		json.NewEncoder(w).Encode(map[string]any{"id": id, "state": state, "certificate": cert.Raw})
	}))
	defer server.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	t.Setenv("SAMBAADM_CUS_GOST_API", server.URL+"/api/v1/requests")
	t.Setenv("SAMBAADM_CUS_GOST_NODES", fmt.Sprintf(`{"dc.example.org":{"profile":"ldaps","token":"%s"}}`, token))
	t.Setenv("SAMBAADM_CUS_GOST_CRL", path)
	states := map[string]string{}
	for _, want := range []string{"pending", "rejected"} {
		if m, e := cusRequests(t.Context(), job, ca, states); e != nil || len(m) != 0 || states[node] != want {
			t.Fatal(states, e)
		}
	}
	if _, e := cusRequests(t.Context(), job, ca, states); e == nil {
		t.Fatal("wrong request id")
	}
	publish(true)
	if _, e := cusRequests(t.Context(), job, ca, states); e == nil {
		t.Fatal("revoked")
	}
	publish(false)
	job.Issuer = "LAB"
	if _, e := cusRequests(t.Context(), job, ca, states); e == nil {
		t.Fatal("unconfigured issuer")
	}
	t.Setenv("SAMBAADM_CUS_GOST_ISSUERS", "LAB,SECOND")
	for _, key := range []string{"API", "NODES", "CRL"} {
		t.Setenv("SAMBAADM_CUS_GOST_LAB_"+key, os.Getenv("SAMBAADM_CUS_GOST_"+key))
		t.Setenv("SAMBAADM_CUS_GOST_"+key, "")
	}
	issued, e := cusRequests(t.Context(), job, ca, states)
	if e != nil || importIssued(job, ca, issued) != nil || job.Status != "planned" {
		t.Fatal(e, states)
	}
}
