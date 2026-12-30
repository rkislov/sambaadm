package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/pki"
)

// Require an exact inventory match. Neither discovery nor a scheduled job
// can opt a newly promoted controller into an unattended restart.
func renewalNodes(allow, found []string) ([]string, error) {
	if len(found) < 2 || len(found) > 64 || len(allow) != len(found) {
		return nil, errOperation
	}
	allow = slices.Clone(allow)
	found = slices.Clone(found)
	for i := range found {
		allow[i] = strings.ToLower(allow[i])
		found[i] = strings.ToLower(found[i])
	}
	slices.Sort(allow)
	slices.Sort(found)
	for i, node := range found {
		if !enrollmentDNS(node) || node != allow[i] || i > 0 && node == found[i-1] {
			return nil, errOperation
		}
	}
	return found, nil
}

func (s *Server) renewLDAPS(ctx context.Context, db *opsdb.Store, j schedule) (string, error) {
	if len(s.cfg.Server.RenewLDAPS) < 2 || (j.Kind != "renew-external" && s.cfg.Server.ExternalCA != "") || s.svcs == nil || s.svcs.Sites == nil || j.Retries != 0 || j.Timeout < 3600 {
		return "Проверьте разрешённые DC и выбранный УЦ", errOperation
	}
	if !s.certRolloutMu.TryLock() {
		return "Идёт другое развёртывание", errOperation
	}
	job, client, msg, err := s.prepareRenewal(ctx, db, j)
	s.certRolloutMu.Unlock()
	if err != nil || job == nil {
		return msg, err
	}
	// The existing rollout checks helper journals, stages trust on all nodes,
	// verifies port 636 after each restart and stops at the first discrepancy.
	s.runCertificateRollout(job, client)
	if job.Status != "complete" {
		return "Продление остановлено. Проверьте журнал " + job.ID, errOperation
	}
	return "LDAPS продлён · " + job.ID, nil
}
func (s *Server) prepareRenewal(ctx context.Context, db *opsdb.Store, j schedule) (*certificateRollout, *agent.Client, string, error) {
	fail := func(msg string) (*certificateRollout, *agent.Client, string, error) {
		return nil, nil, msg, errOperation
	}
	if len(s.certRolloutActive) > 0 {
		return fail("Идёт другое развёртывание")
	}
	var previous string
	rev, e := db.Get(ctx, "ldaps", "last", &previous)
	if e == nil {
		last, e := s.loadCertificateRollout(previous)
		if e != nil || last.Status != "complete" {
			return fail("Проверьте предыдущее продление и завершите его вручную · " + previous)
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return fail("Журнал недоступен")
	}
	inventory := func() ([]string, error) {
		dcs, e := s.svcs.Sites.Controllers(ctx)
		if e != nil {
			return nil, e
		}
		var found []string
		for _, dc := range dcs {
			found = append(found, dc.DNS)
		}
		return renewalNodes(s.cfg.Server.RenewLDAPS, found)
	}
	nodes, e := inventory()
	if e != nil {
		return fail("Состав контроллеров отличается от server.renew_ldaps")
	}
	client, e := s.certificateHelpers()
	if e != nil {
		return fail("Проверьте регистрацию helper")
	}
	external := j.Kind == "renew-external"
	var ca *x509.Certificate
	var key *ecdsa.PrivateKey
	var raw []byte
	var issuer string
	if external {
		issuer = os.Getenv("SAMBAADM_RENEW_ISSUER")
		if issuer == "" {
			return fail("Укажите SAMBAADM_RENEW_ISSUER")
		}
		if issuer == "gateway" {
			issuer = ""
		}
		ca, raw, e = s.issuerAuthority(issuer)
	} else {
		s.certMu.Lock()
		ca, key, raw, e = pki.LoadAuthority(s.cfg.Server.CertificateDir)
		s.certMu.Unlock()
	}
	if e != nil || time.Until(ca.NotAfter) < 60*24*time.Hour || !external && time.Until(ca.NotAfter) < 370*24*time.Hour {
		return fail("Проверьте срок и настройки УЦ")
	}
	dial := tls.Dialer{Config: &tls.Config{RootCAs: issuerPool(ca), MinVersion: tls.VersionTLS12}}
	job := &certificateRollout{Inventory: nodes, Actor: j.Actor, ID: certificateRolloutID(), Created: time.Now(), Status: "planned", CA: raw, Years: 1}
	for _, node := range nodes {
		if !client.Has(node) {
			return fail("Нет helper · " + node)
		}
		request, cancel := context.WithTimeout(ctx, 6*time.Second)
		conn, e := dial.DialContext(request, "tcp", net.JoinHostPort(node, "636"))
		cancel()
		if e != nil {
			return fail("Не удалось подтвердить действующий LDAPS выбранного УЦ · " + node)
		}
		leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
		conn.Close()
		if leaf.CheckSignatureFrom(ca) != nil {
			return fail("Другой издатель · " + node)
		}
		if time.Until(leaf.NotAfter) <= 30*24*time.Hour {
			job.Nodes = append(job.Nodes, certificateRolloutNode{Node: node, Phase: "pending"})
		}
	}
	if len(job.Nodes) == 0 {
		return nil, nil, "Продление пока не требуется", nil
	}
	if external {
		job.Issuer = issuer
		job.Status = "awaiting-ca"
	}
	prepareCertificates(ctx, job, client, ca, key, external)
	if external && job.Status == "awaiting-ca" {
		if e = s.saveCertificateRollout(job); e != nil {
			return fail("Не удалось сохранить CSR")
		}
		if _, e = db.Put(ctx, "ldaps", "last", rev, time.Now(), job.ID); e != nil {
			return fail("Конфликт продления")
		}
		if e = externalRenewal(ctx, job, ca); e != nil {
			return fail("Автопродление остановлено. Сверьте заявку " + job.ID + " · " + e.Error())
		}
	}
	if job.Status != "planned" {
		_ = s.saveCertificateRollout(job)
		return fail("Не готовы запросы на сертификаты · " + job.ID)
	}
	if _, e = inventory(); e != nil || ctx.Err() != nil {
		return fail("Проверьте состав DC")
	}
	job.Status = "running"
	if e = s.saveCertificateRollout(job); e != nil {
		return fail("Журнал недоступен")
	}
	if !external {
		if _, e = db.Put(ctx, "ldaps", "last", rev, time.Now(), job.ID); e != nil {
			return fail("Конфликт задания продления")
		}
	}
	if s.certRolloutActive == nil {
		s.certRolloutActive = map[string]bool{}
	}
	s.certRolloutActive[job.ID] = true
	return job, client, "", nil
}

// A gateway submission is never retried automatically. CUS de-duplicates
// by the DER CSR hash, so a pending request can be polled with the same CSR.
func externalRenewal(ctx context.Context, job *certificateRollout, ca *x509.Certificate) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	for {
		var issued map[string]string
		var err error
		if job.Issuer == "" {
			issued, err = issueViaGateway(ctx, job)
		} else {
			states := map[string]string{}
			issued, err = cusRequests(ctx, job, ca, states)
			if err == nil && len(issued) != len(job.Nodes) {
				for _, state := range states {
					if state == "rejected" {
						return errors.New("ЦУС отклонил запрос")
					}
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(30 * time.Second):
					continue
				}
			}
		}
		if err != nil || importIssued(job, ca, issued) != nil {
			return errors.New("проверьте ответ УЦ и соответствие CSR")
		}
		for _, n := range job.Nodes {
			if time.Until(n.Expires) <= 30*24*time.Hour {
				return errors.New("срок нового сертификата не превышает 30 дней")
			}
		}
		return nil
	}
}
