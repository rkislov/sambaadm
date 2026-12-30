package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// See rkislov/PKI-GOST internal/deployment/protocol.go. The enrollment
// endpoint deduplicates by SHA-256 of the original DER request.
type cusAccount struct{ Profile, Token string }
type cusRequest struct {
	Profile string `json:"profile"`
	CSR     []byte `json:"csr"`
}
type cusStatus struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Certificate []byte `json:"certificate"`
}

var issuerName = regexp.MustCompile("^[A-Z][A-Z0-9_]{0,23}$")

func cusIssuers() []string {
	var names []string
	for _, v := range strings.Split(os.Getenv("SAMBAADM_CUS_GOST_ISSUERS"), ",") {
		name := strings.TrimSpace(v)
		if issuerName.MatchString(name) && !slices.Contains(names, name) && len(names) < 16 {
			names = append(names, name)
		}
	}
	return names
}
func issuerPrefix(name string) string {
	if name == "" {
		return "SAMBAADM_CUS_GOST"
	}
	if !slices.Contains(cusIssuers(), name) {
		return ""
	}
	return "SAMBAADM_CUS_GOST_" + name
}
func cusRequests(ctx context.Context, job *certificateRollout, ca *x509.Certificate, states map[string]string) (map[string]string, error) {
	if job.Status != "awaiting-ca" || len(job.Nodes) == 0 || time.Since(job.Created) > time.Hour {
		return nil, errOperation
	}
	trusted, e := oneCertificate(job.CA)
	if e != nil || !trusted.Equal(ca) {
		return nil, errOperation
	}
	prefix := issuerPrefix(job.Issuer)
	if prefix == "" {
		return nil, errOperation
	}
	var accounts map[string]cusAccount
	if json.Unmarshal([]byte(os.Getenv(prefix+"_NODES")), &accounts) != nil {
		return nil, errors.New("Укажите профили и машинные токены SAMBAADM_CUS_GOST_NODES")
	}
	raw, e := readRegular(os.Getenv(prefix+"_CRL"), 16<<20)
	if e != nil {
		return nil, errors.New("Укажите локальный файл полного CRL издателя в SAMBAADM_CUS_GOST_CRL")
	}
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	crl, e := x509.ParseRevocationList(raw)
	now := time.Now()
	if e != nil || !bytes.Equal(crl.RawIssuer, ca.RawSubject) || crl.CheckSignatureFrom(ca) != nil || crl.ThisUpdate.After(now) || !crl.NextUpdate.After(now) {
		return nil, errors.New("Проверьте издателя, подпись и срок CRL ЦУС-ГОСТ")
	}
	for _, ext := range crl.Extensions {
		if ext.Critical || ext.Id.String() == "2.5.29.27" || ext.Id.String() == "2.5.29.28" {
			return nil, errors.New("Нужен полный CRL без ограничения области")
		}
	}
	revoked := map[string]bool{}
	for _, entry := range crl.RevokedCertificateEntries {
		revoked[entry.SerialNumber.String()] = true
	}
	requests := map[string]cusRequest{}
	tokens := map[string]bool{}
	for _, n := range job.Nodes {
		account := accounts[n.Node]
		token, e := hex.DecodeString(account.Token)
		if e != nil || len(token) != 32 || tokens[account.Token] || !datasourceID.MatchString(account.Profile) || n.State == nil {
			return nil, fmt.Errorf("Проверьте профиль и отдельный машинный токен для %s", n.Node)
		}
		tokens[account.Token] = true
		block, rest := pem.Decode(n.State.CSR)
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errOperation
		}
		csr, e := x509.ParseCertificateRequest(block.Bytes)
		if e != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != n.Node || len(csr.DNSNames) != 1 || csr.DNSNames[0] != n.Node || len(csr.IPAddresses)+len(csr.URIs)+len(csr.EmailAddresses) > 0 {
			return nil, errOperation
		}
		requests[n.Node] = cusRequest{account.Profile, csr.Raw}
	}
	issued := map[string]string{}
	for _, n := range job.Nodes {
		req := requests[n.Node]
		data, e := integrationRequest(ctx, prefix, accounts[n.Node].Token, req)
		if e != nil {
			return nil, fmt.Errorf("%s · проверьте очередь ЦУС-ГОСТ и подключение HTTPS", n.Node)
		}
		var status cusStatus
		if json.Unmarshal(data, &status) != nil || status.ID != fmt.Sprintf("%x", sha256.Sum256(req.CSR)) {
			return nil, fmt.Errorf("Не совпадает идентификатор заявки для %s", n.Node)
		}
		switch status.State {
		case "pending", "rejected":
		case "issued":
			leaf, e := x509.ParseCertificate(status.Certificate)
			if e != nil {
				leaf, e = oneCertificate(status.Certificate)
			}
			if e != nil || leaf.CheckSignatureFrom(ca) != nil || revoked[leaf.SerialNumber.String()] || leaf.Subject.CommonName != n.Node || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != n.Node || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) > 0 {
				return nil, fmt.Errorf("Проверьте сертификат и статус отзыва для %s", n.Node)
			}
			issued[n.Node] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
		default:
			return nil, errOperation
		}
		states[n.Node] = status.State
	}
	// The caller verifies the complete set with importIssued before saving it.
	return issued, nil
}
