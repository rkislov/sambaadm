package web

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"sambaadm/internal/opsdb"
)

func fullCRL(ca *x509.Certificate, input string, now time.Time) (map[string]bool, error) {
	block, tail := pem.Decode([]byte(input))
	if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(tail)) != 0 || !strings.HasPrefix(strings.TrimSpace(input), "-----BEGIN X509 CRL-----") {
		return nil, errors.New("Укажите один полный CRL в PEM")
	}
	list, e := x509.ParseRevocationList(block.Bytes)
	if e != nil || !bytes.Equal(list.RawIssuer, ca.RawSubject) || list.CheckSignatureFrom(ca) != nil || now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		return nil, errors.New("Проверьте подпись, издателя и срок CRL")
	}
	for _, ext := range list.Extensions {
		if ext.Critical || ext.Id.String() == "2.5.27.27" || ext.Id.String() == "2.5.27.28" {
			return nil, errors.New("Нужен прямой полный CRL без ограничений области")
		}
	}
	revoked := map[string]bool{}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ex := range entry.Extensions {
			if ex.Critical || ex.Id.String() == "2.5.29.29" {
				return nil, errOperation
			}
		}
		revoked[entry.SerialNumber.Text(16)] = true
	}
	return revoked, nil
}

type renewalRow struct{ ID, Revision, CSR, Certificate string }

func (s *Server) renewClients(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (map[string]string, error) {
	if in.Kind != "gateway" && in.Kind != "file" {
		return nil, errOperation
	}
	var rows []renewalRow
	dec := json.NewDecoder(strings.NewReader(strings.TrimPrefix(in.File, "\ufeff")))
	dec.DisallowUnknownFields()
	if dec.Decode(&rows) != nil || dec.Decode(new(any)) != io.EOF || len(rows) == 0 || len(rows) > 25 {
		return nil, errors.New("Нужен JSON от 1 до 25 заявок с новым CSR")
	}
	ca, _, e := s.externalAuthority()
	if e != nil {
		return nil, e
	}
	plans := map[string]controlInput{}
	for _, r := range rows {
		var old clientCertificate
		rev, e := db.Get(ctx, "clientCert", r.ID, &old)
		if e != nil || rev != r.Revision || old.Fingerprint != r.ID || !old.Revoked.IsZero() || plans[r.ID].Action != "" {
			return nil, opsdb.Conflict
		}
		prior, e := oneCertificate([]byte(old.PEM))
		if e != nil || prior.CheckSignatureFrom(ca) != nil {
			return nil, errOperation
		}
		req, e := clientRequest(old.Name, r.CSR)
		if e != nil || bytes.Equal(req.RawSubjectPublicKeyInfo, prior.RawSubjectPublicKeyInfo) {
			return nil, errors.New("Нужен новый ключ и подписанный CSR с прежним CN")
		}
		input := controlInput{Kind: old.Kind, Login: old.Name, Action: "issue", File: r.CSR, Confirm: true}
		if in.Kind == "file" {
			next, e := verifyClient(ca, req, r.Certificate)
			if e != nil || !next.Until.After(old.Until) {
				return nil, errors.New("Сертификат не соответствует запросу или не продлевает срок")
			}
			input.Action = "register"
			input.Certificate = r.Certificate
		} else if r.Certificate != "" {
			return nil, errOperation
		}
		plans[r.ID] = input
	}
	results := map[string]string{}
	for _, r := range rows {
		var current clientCertificate
		rev, e := db.Get(ctx, "clientCert", r.ID, &current)
		if e != nil || rev != r.Revision {
			results[r.ID] = "Состояние изменилось"
			break
		}
		v, e := s.clientPKI(ctx, db, plans[r.ID], actor)
		if e != nil {
			results[r.ID] = "Ошибка · " + e.Error()
			break
		}
		next := v.(clientCertificate)
		results[r.ID] = fmt.Sprintf("Зарегистрирован %s до %s", next.Fingerprint, next.Until.Format(time.RFC3339))
		if !next.Until.After(current.Until) {
			results[r.ID] += " · срок не увеличился, проверьте шлюз"
			break
		}
	}
	return results, nil
}
