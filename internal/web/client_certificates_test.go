package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func TestRoadmapClientCertificate(t *testing.T) {
	s := testWorkspaceServer(t)
	s.cfg.Server.CertificateDir = filepath.Join(t.TempDir(), "ca")
	ca, key, _, e := s.localCertificateAuthority()
	if e != nil {
		t.Fatal(e)
	}
	node, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	subject := pkix.Name{CommonName: "alice"}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, node)
	if e != nil {
		t.Fatal(e)
	}
	raw := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	if _, e := clientRequest("bob", raw); e == nil {
		t.Fatal("different user")
	}
	req, e := clientRequest("alice", raw)
	if e != nil {
		t.Fatal(e)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(17), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), Subject: subject, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	verify := func(want bool) {
		t.Helper()
		der, e := x509.CreateCertificate(rand.Reader, &template, ca, &node.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := verifyClient(ca, req, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
		if want != (e == nil) || want && cert.Name != "alice" {
			t.Fatal(cert, e)
		}
	}
	verify(true)
	template.DNSNames = []string{"example.org"}
	verify(false)
	template.DNSNames = nil
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	verify(false)
}
