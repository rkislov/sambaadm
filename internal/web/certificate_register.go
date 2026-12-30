package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"
)

func oneCertificate(raw []byte) (*x509.Certificate, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, errOperation
	}
	return x509.ParseCertificate(b.Bytes)
}
func (s *Server) externalAuthority() (*x509.Certificate, []byte, error) {
	return s.issuerAuthority("")
}
func (s *Server) issuerAuthority(name string) (*x509.Certificate, []byte, error) {
	path := s.cfg.Server.ExternalCA
	if name != "" {
		prefix := issuerPrefix(name)
		if prefix == "" {
			return nil, nil, errOperation
		}
		path = os.Getenv(prefix + "_CA")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, nil, errOperation
	}
	ca, e := oneCertificate(raw)
	if e != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(ca.NotBefore) || time.Now().After(ca.NotAfter) {
		return nil, nil, errOperation
	}
	return ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), nil
}
func importIssued(job *certificateRollout, ca *x509.Certificate, issued map[string]string) error {
	if job.Status != "awaiting-ca" || time.Since(job.Created) > time.Hour || len(issued) != len(job.Nodes) || len(issued) == 0 {
		return errOperation
	}
	trusted, e := oneCertificate(job.CA)
	if e != nil || !trusted.Equal(ca) {
		return errOperation
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	nodes := append([]certificateRolloutNode(nil), job.Nodes...)
	for i, n := range nodes {
		if n.State == nil {
			return errOperation
		}
		block, _ := pem.Decode(n.State.CSR)
		if block == nil {
			return errOperation
		}
		csr, e := x509.ParseCertificateRequest(block.Bytes)
		if e != nil || csr.CheckSignature() != nil {
			return errOperation
		}
		cert, e := oneCertificate([]byte(issued[n.Node]))
		if e != nil || cert.IsCA || !bytes.Equal(cert.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			return errOperation
		}
		if _, e = cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: n.Node}); e != nil {
			return errOperation
		}
		nodes[i].Certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		nodes[i].Expires = cert.NotAfter
	}
	job.Nodes = nodes
	job.Status = "planned"
	return nil
}

type certificateItem struct {
	Name, Subject, Issuer, Hash, Status string
	Until                               time.Time
}

func (s *Server) certificateRegister(ctx context.Context, in controlInput) (any, error) {
	if in.Action != "" {
		return nil, errOperation
	}
	var items []certificateItem
	var warnings []string
	for name, path := range map[string]string{"HTTPS": s.cfg.Server.TLS.Cert, "УЦ организации": s.cfg.Server.ExternalCA, "LDAP CA": s.cfg.LDAP.LDAPCAFile()} {
		if path == "" {
			continue
		}
		raw, e := os.ReadFile(path)
		found := false
		for len(raw) > 0 && e == nil {
			b, rest := pem.Decode(raw)
			if b == nil {
				break
			}
			raw = rest
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				break
			}
			found = true
			items = append(items, certificateItem{Name: name, Subject: c.Subject.String(), Issuer: c.Issuer.String(), Until: c.NotAfter, Hash: fmt.Sprintf("%x", sha256.Sum256(c.Raw))})
		}
		if !found {
			warnings = append(warnings, name+" · сертификат не прочитан")
		}
	}
	for _, name := range cusIssuers() {
		ca, _, err := s.issuerAuthority(name)
		if err != nil {
			warnings = append(warnings, name+" · проверьте УЦ")
			continue
		}
		items = append(items, certificateItem{Name: "ЦУС-ГОСТ · " + name, Subject: ca.Subject.String(), Issuer: ca.Issuer.String(), Until: ca.NotAfter, Hash: fmt.Sprintf("%x", sha256.Sum256(ca.Raw))})
	}
	monitors := s.cfg.Server.TLSMonitors
	data := make([]certificateItem, len(monitors))
	probeNodes(len(monitors), func(i int) {
		if item, e := probeTLS(ctx, monitors[i]); e == nil {
			data[i] = item
		}
	})
	for i, item := range data {
		if item.Name == "" {
			warnings = append(warnings, monitors[i].Name+" · проверьте доступность, имя, срок и цепочку TLS")
			continue
		}
		items = append(items, item)
	}
	snap, e := s.monitorDomain(ctx, opsInput{}, false)
	if e == nil {
		d := snap.(domainSnapshot)
		for _, n := range d.Nodes {
			if n.Certificate == nil {
				warnings = append(warnings, n.Node+" · нет сведений LDAPS")
				continue
			}
			items = append(items, certificateItem{Name: "LDAPS", Subject: n.Node, Until: *n.Certificate})
		}
		if d.At.IsZero() || time.Since(d.At) > 24*time.Hour {
			warnings = append(warnings, "Обновите снимок на карте домена")
		}
	} else {
		warnings = append(warnings, "Мониторинг недоступен")
	}
	return map[string]any{"OCSP": os.Getenv("SAMBAADM_OCSP_URL") != "", "Issuers": cusIssuers(), "Items": items, "Warnings": warnings, "External": s.cfg.Server.ExternalCA != "", "CUS": os.Getenv("SAMBAADM_CUS_GOST_API") != ""}, nil
}
