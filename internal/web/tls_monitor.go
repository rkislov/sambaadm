package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
	"sambaadm/internal/config"
)

func readRegular(path string, max int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > max {
		return nil, errOperation
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errOperation
	}
	defer f.Close()
	if now, e := f.Stat(); e != nil || !os.SameFile(st, now) {
		return nil, errOperation
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) != st.Size() {
		return nil, errOperation
	}
	return b, nil
}
func describeCert(name string, c *x509.Certificate) certificateItem {
	return certificateItem{Name: name, Subject: c.Subject.String(), Issuer: c.Issuer.String(), Until: c.NotAfter, Hash: fmt.Sprintf("%x", sha256.Sum256(c.Raw))}
}
func revocation(m config.TLSMonitor, c, issuer *x509.Certificate, staple []byte, now time.Time) string {
	var states []string
	if m.CRLFile != "" {
		status := "CRL не проверен"
		if b, e := readRegular(m.CRLFile, 16<<20); e == nil {
			if p, _ := pem.Decode(b); p != nil {
				b = p.Bytes
			}
			if crl, e := x509.ParseRevocationList(b); e == nil && bytes.Equal(crl.RawIssuer, issuer.RawSubject) && crl.CheckSignatureFrom(issuer) == nil && !crl.ThisUpdate.After(now) && crl.NextUpdate.After(now) {
				status = "Серийный номер отсутствует в CRL"
				for _, entry := range crl.RevokedCertificateEntries {
					if entry.SerialNumber.Cmp(c.SerialNumber) == 0 {
						status = "Отозван по CRL"
						break
					}
				}
			}
		}
		states = append(states, status)
	}
	if m.OCSPFile != "" || len(staple) > 0 {
		if m.OCSPFile != "" {
			staple, _ = readRegular(m.OCSPFile, 1<<20)
		}
		status := "OCSP не проверен"
		if resp, e := ocsp.ParseResponseForCert(staple, c, issuer); e == nil && !resp.ThisUpdate.After(now) && resp.NextUpdate.After(now) && !resp.ProducedAt.After(now.Add(time.Minute)) {
			valid := resp.Certificate == nil || resp.Certificate.Equal(issuer)
			if !valid {
				_, e := resp.Certificate.Verify(x509.VerifyOptions{Roots: issuerPool(issuer), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}})
				valid = e == nil
			}
			if valid {
				switch resp.Status {
				case ocsp.Good:
					status = "OCSP Good"
				case ocsp.Revoked:
					status = "Отозван по OCSP"
				}
			}
		}
		states = append(states, status)
	}
	if len(states) == 0 {
		return "Отзыв не проверялся"
	}
	return strings.Join(states, " · ")
}
func issuerPool(c *x509.Certificate) *x509.CertPool { p := x509.NewCertPool(); p.AddCert(c); return p }
func probeTLS(ctx context.Context, m config.TLSMonitor) (certificateItem, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if m.CAFile != "" {
		b, e := readRegular(m.CAFile, 4<<20)
		cfg.RootCAs = x509.NewCertPool()
		if e != nil || !cfg.RootCAs.AppendCertsFromPEM(b) {
			return certificateItem{}, errOperation
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, e := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", m.Address)
	if e != nil {
		return certificateItem{}, e
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	chain := st.VerifiedChains[0]
	item := describeCert(m.Name, chain[0])
	item.Status = "TLS проверен · Отзыв не проверялся"
	if len(chain) > 1 {
		item.Status = "TLS проверен · " + revocation(m, chain[0], chain[1], st.OCSPResponse, time.Now())
	}
	return item, nil
}
func certificateSummary(raw map[string]any) string {
	messages, _ := raw["Warnings"].([]string)
	items, _ := raw["Items"].([]certificateItem)
	for _, v := range items {
		name := v.Name
		if name == "LDAPS" {
			name += " " + v.Subject
		}
		for _, d := range []int{0, 7, 14, 30, 60, 90} {
			if time.Until(v.Until) <= time.Duration(d)*24*time.Hour {
				messages = append(messages, fmt.Sprintf("%s · до %s (порог %d дн.)", name, v.Until.Format("02.01.2006"), d))
				break
			}
		}
		if strings.Contains(v.Status, "Отозван") || strings.Contains(v.Status, "не проверен") {
			messages = append(messages, name+" · "+v.Status)
		}
	}
	return fmt.Sprintf("Сертификатов %d · предупреждений %d. %s", len(items), len(messages), strings.Join(messages, ". "))
}
