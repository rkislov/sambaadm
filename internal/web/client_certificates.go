package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
)

type clientCertificate struct {
	Kind, Name, Serial, Fingerprint, PEM, Actor string
	Until, Revoked                              time.Time
}

// A deliberately narrow test profile. The subject is a single AD name.
// Never forward an arbitrary upload or private key to the signing service.
func clientRequest(name, raw string) (*x509.CertificateRequest, error) {
	const label = "CERTIFICATE REQUEST"
	if name == "" || len(name) > 253 || len(raw) > 32768 || !strings.HasPrefix(strings.TrimSpace(raw), "-----BEGIN "+label+"-----") {
		return nil, errOperation
	}
	block, tail := pem.Decode([]byte(raw))
	if block == nil || block.Type != label || len(bytes.TrimSpace(tail)) != 0 {
		return nil, errOperation
	}
	req, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || req.CheckSignature() != nil || len(req.Extensions) != 0 || len(req.Subject.Names) != 1 || req.Subject.CommonName != name || len(req.Attributes) != 0 {
		return nil, errOperation
	}
	return req, nil
}

func verifyClient(ca *x509.Certificate, req *x509.CertificateRequest, raw string) (clientCertificate, error) {
	var out clientCertificate
	c, e := oneCertificate([]byte(raw))
	if e != nil || c.IsCA || !bytes.Equal(c.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) || !bytes.Equal(req.RawSubject, c.RawSubject) || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(c.UnknownExtKeyUsage) != 0 || c.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return out, errOperation
	}
	for _, ext := range c.Extensions {
		if ext.Id.String() == "2.5.29.17" {
			return out, errOperation
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, e = c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return out, errOperation
	}
	out.Name = c.Subject.CommonName
	out.Until = c.NotAfter
	out.Serial = c.SerialNumber.Text(16)
	out.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(c.Raw))
	out.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	return out, nil
}

func (s *Server) clientPKI(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (any, error) {
	if in.Action == "clients" {
		return records(ctx, db, "clientCert", 250)
	}
	if !in.Confirm {
		return nil, errOperation
	}
	ca, _, e := s.externalAuthority()
	if e != nil {
		return nil, e
	}
	if in.Action == "revoke" {
		var cert clientCertificate
		rev, e := db.Get(ctx, "clientCert", in.ID, &cert)
		if e != nil || rev != in.Revision || cert.Fingerprint != in.ID || !cert.Revoked.IsZero() {
			return nil, opsdb.Conflict
		}
		c, e := oneCertificate([]byte(cert.PEM))
		if e != nil || c.CheckSignatureFrom(ca) != nil {
			return nil, errOperation
		}
		raw, e := connector(ctx, "PKI", map[string]string{"operation": "revoke", "id": in.ID, "serial": cert.Serial})
		if e != nil {
			return nil, e
		}
		var reply struct {
			ID      string
			Revoked bool
		}
		if json.Unmarshal(raw, &reply) != nil || reply.ID != in.ID || !reply.Revoked {
			return nil, errors.New("Шлюз не подтвердил отзыв")
		}
		cert.Revoked = time.Now().UTC()
		return db.Put(ctx, "clientCert", in.ID, rev, cert.Revoked, cert)
	}
	if in.Action != "issue" && in.Action != "register" {
		return nil, errOperation
	}
	req, e := clientRequest(in.Login, in.File)
	if e != nil {
		return nil, errors.New("Нужен подписанный CSR в PEM с единственным CN по имени объекта, без расширений")
	}
	if s.ldap == nil {
		return nil, errOperation
	}
	field, filter := "sAMAccountName", "(objectCategory=person)(objectClass=user)"
	switch in.Kind {
	case "computer":
		field, filter = "dNSHostName", "(objectClass=computer)"
	case "user":
	default:
		return nil, errOperation
	}
	rows, e := s.ldap.Search(ctx, ldapproto.SearchOptions{Filter: "(&" + filter + "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(" + field + "=" + ldap.EscapeFilter(in.Login) + "))", Attributes: []string{field}})
	if e != nil || len(rows) != 1 || rows[0].GetEqualFoldAttributeValue(field) != in.Login {
		return nil, errors.New("Проверьте точное имя активного объекта AD")
	}
	raw := in.Certificate
	if in.Action == "issue" {
		id := fmt.Sprintf("%x", sha256.Sum256(req.Raw))
		data, e := connector(ctx, "PKI", map[string]string{"operation": "issue", "kind": in.Kind, "id": id, "name": in.Login, "csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.Raw}))})
		if e != nil {
			return nil, e
		}
		var reply struct{ ID, Certificate string }
		if json.Unmarshal(data, &reply) != nil || reply.ID != id {
			return nil, errOperation
		}
		raw = reply.Certificate
	}
	cert, e := verifyClient(ca, req, raw)
	if e != nil {
		return nil, errors.New("Проверьте УЦ, CN, соответствие CSR и назначение clientAuth без SAN")
	}
	cert.Actor, cert.Kind = actor, in.Kind
	_, e = db.Put(ctx, "clientCert", cert.Fingerprint, "", time.Now(), cert)
	return cert, e
}
