package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"sambaadm/internal/service"
)

type dcSnapshot struct {
	AuthWindow                        *[2]int              `json:",omitempty"`
	DynamicTCP                        *int                 `json:",omitempty"`
	Listeners                         []service.DCListener `json:",omitempty"`
	SRV                               []string
	Links                             []service.ReplNeighbor
	Site                              string
	Partners                          []string
	Node, Helper, Replication, SYSVOL string
	DNS, LDAP, Kerberos, LDAPS        bool
	Certificate                       *time.Time
	Drift                             *int64
	Units                             []service.ServiceUnit
	Sample                            service.HostSample
}
type monitorSettings struct {
	Enabled  bool
	Channels []string
	Email    string
	Days     int
}
type monitorEvent struct {
	Key           string
	Cleared       bool
	At            time.Time
	Kind, Message string
	Delivery      map[string]string
}
type domainSnapshot struct {
	AuditComplete bool
	Counts        map[string]int
	Settings      monitorSettings
	At            time.Time
	Nodes         []dcSnapshot
	Roles         []service.FSMORole
	Backup        *time.Time
	Warnings      []string
	Trends        map[string][]service.HostSample
	Events        []monitorEvent
}
type monitorState struct {
	domainSnapshot
	Incidents map[string]string
	Admins    []string
	Critical  map[string][]string
	Running   map[string]bool
}

func dcPorts(ctx context.Context, node string, ca string, out *dcSnapshot) {
	dial := net.Dialer{Timeout: 3 * time.Second}
	probe := func(port string) bool {
		conn, e := dial.DialContext(ctx, "tcp", net.JoinHostPort(node, port))
		if e != nil {
			return false
		}
		conn.Close()
		return true
	}
	var wg sync.WaitGroup
	wg.Go(func() { out.Kerberos = probe("88") })
	wg.Go(func() { out.LDAP = probe("389") })
	wg.Go(func() {
		q := new(dns.Msg).SetQuestion(dns.Fqdn(node), dns.TypeA)
		client := dns.Client{Timeout: 3 * time.Second}
		msg, _, err := client.ExchangeContext(ctx, q, net.JoinHostPort(node, "53"))
		out.DNS = err == nil && msg.Rcode == dns.RcodeSuccess && len(msg.Answer) > 0
	})
	wg.Go(func() {
		cfg := &tls.Config{ServerName: node, MinVersion: tls.VersionTLS12}
		if ca != "" {
			raw, err := os.ReadFile(ca)
			if err != nil {
				return
			}
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM(raw) {
				return
			}
		}
		d := tls.Dialer{NetDialer: &dial, Config: cfg}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(node, "636"))
		if err != nil {
			var cert *tls.CertificateVerificationError
			if errors.As(err, &cert) && len(cert.UnverifiedCertificates) > 0 {
				out.Certificate = &cert.UnverifiedCertificates[0].NotAfter
			}
			return
		}
		defer conn.Close()
		out.LDAPS = true
		out.Certificate = &conn.(*tls.Conn).ConnectionState().PeerCertificates[0].NotAfter
	})
	wg.Wait()
}

func (s *Server) observeDC(ctx context.Context, node string) dcSnapshot {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out := dcSnapshot{Node: node, Replication: "unknown"}
	if !smtpHostname.MatchString(node) {
		return out
	}
	var wg sync.WaitGroup
	wg.Go(func() { dcPorts(ctx, node, s.cfg.LDAP.LDAPCAFile(), &out) })
	wg.Go(func() {
		domain := dnsFromBaseDN(s.cfg.LDAP.BaseDN)
		if !smtpHostname.MatchString(domain) {
			return
		}
		q := new(dns.Msg).SetQuestion(dns.Fqdn("_ldap._tcp.dc._msdcs."+domain), dns.TypeSRV)
		client := dns.Client{Timeout: 3 * time.Second}
		address := net.JoinHostPort(node, "53")
		msg, _, err := client.ExchangeContext(ctx, q, address)
		if err == nil && msg.Truncated {
			client.Net = "tcp"
			msg, _, err = client.ExchangeContext(ctx, q, address)
		}
		if err != nil || msg.Truncated || msg.Rcode != dns.RcodeSuccess {
			return
		}
		for _, rr := range msg.Answer {
			if r, ok := rr.(*dns.SRV); ok && strings.EqualFold(r.Hdr.Name, q.Question[0].Name) {
				out.SRV = append(out.SRV, fmt.Sprintf("%s:%d/%d/%d", strings.ToLower(r.Target), r.Port, r.Priority, r.Weight))
			}
		}
		slices.Sort(out.SRV)
		out.SRV = slices.Compact(out.SRV)
	})
	if s.svcs.Repl != nil {
		wg.Go(func() {
			if r, err := s.svcs.Repl.StatusFor(ctx, node); err == nil {
				out.Replication = r.Health
				out.Links = r.Neighbors
				for _, neighbor := range r.Neighbors {
					if neighbor.Health == "degraded" {
						out.Partners = append(out.Partners, neighbor.Partner+" · "+neighbor.Partition+" · "+neighbor.ResultDescription)
					}
				}
			}
		})
	}
	if c := s.svcs.Helpers; c != nil && c.Has(node) {
		if h, e := readHelperHealth(ctx, c, node); e == nil {
			out.Helper = h.Version
			var clock service.FleetClock
			start := time.Now()
			if c.Call(ctx, node, "fleet.clock", struct{}{}, &clock) == nil && !clock.Time.IsZero() {
				drift := clock.Time.Sub(start.Add(time.Since(start) / 2)).Milliseconds()
				out.Drift = &drift
				out.SYSVOL = clock.SYSVOL
			}
			var metrics service.HostMetrics
			if c.Call(ctx, node, "host.metrics", service.HostOperation{}, &metrics) == nil {
				out.Listeners, out.DynamicTCP = metrics.Listeners, metrics.DynamicTCP
				if len(metrics.Samples) > 0 {
					out.Sample = metrics.Samples[len(metrics.Samples)-1]
				}
			}
			var services service.HostServices
			if c.Call(ctx, node, "host.services", service.HostOperation{}, &services) == nil && services.Systemd {
				out.Units = services.Services
			}
		}
	}
	wg.Wait()
	return out
}

func (s *Server) monitorDomain(ctx context.Context, in opsInput, scheduled bool) (any, error) {
	dir := s.cfg.Server.SettingsDir
	if !filepath.IsAbs(dir) {
		return nil, errors.New("Укажите абсолютный server.settings_dir")
	}
	path := filepath.Join(dir, "domain-monitor.json")
	if in.Action != "" {
		if !s.operations.monitor.TryLock() {
			return nil, errors.New("Идёт проверка домена, дождитесь её завершения")
		}
		defer s.operations.monitor.Unlock()
	}
	var state monitorState
	state.Settings.Days = 30
	var err error
	var rev string
	if s.cfg.Server.StandbySync {
		db, e := s.db(ctx)
		if e != nil {
			return nil, e
		}
		rev, err = db.Get(ctx, "standby", "monitor", &state)
	} else {
		raw, e := os.ReadFile(path)
		err = e
		if err == nil {
			err = json.Unmarshal(raw, &state)
		}
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, errors.New("Не удалось прочитать состояние мониторинга")
	}
	if in.Action == "" || scheduled && !state.Settings.Enabled {
		return state.domainSnapshot, nil
	}
	save := func() error {
		if s.cfg.Server.StandbySync {
			db, e := s.db(ctx)
			if e != nil {
				return e
			}
			next, e := db.Put(ctx, "standby", "monitor", rev, time.Now(), state)
			if e != nil {
				return e
			}
			rev = next
		}
		return saveHAJSON(path, state)
	}
	if in.Action == "save" {
		if err := s.validateChannels(in.Settings); err != nil {
			return nil, err
		}
		state.Settings = in.Settings
	} else {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		first := len(state.Events)
		s.scanDomain(ctx, &state)
		if db, err := s.db(ctx); err == nil {
			if s.stationSignals(ctx, db, &state) != nil {
				state.Warnings = append(state.Warnings, "Не удалось проверить реестр станций")
			}
		}
		if ctx.Err() != nil {
			return nil, errors.New("Проверка прервана, сохранён предыдущий снимок")
		}
		// Persist transitions before external delivery so restarting cannot resend them.
		if state.Settings.Enabled && len(state.Settings.Channels) > 0 && first < len(state.Events) {
			if err := save(); err != nil {
				return nil, err
			}
			s.deliverEvents(ctx, state.Settings, state.Events[first:])
		}
		if err := s.keepScan(ctx, &state, first); err != nil {
			state.Warnings = append(state.Warnings, "Ошибка записи истории проверок")
			slog.Warn("domain history unavailable")
		}
		if len(state.Events) > 500 {
			state.Events = state.Events[len(state.Events)-500:]
		}
	}
	if err := save(); err != nil {
		return nil, err
	}
	return state.domainSnapshot, nil
}

func (s *Server) MonitorOperations(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		if _, err := s.monitorDomain(ctx, opsInput{Action: "scan"}, true); err != nil && ctx.Err() == nil {
			slog.Warn("domain monitoring", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) scanDomain(ctx context.Context, m *monitorState) {
	m.At = time.Now().UTC()
	m.Counts = nil
	m.AuditComplete = false
	m.Warnings = nil
	m.Nodes = nil
	m.Roles = nil
	m.Backup = nil
	if m.Trends == nil {
		m.Trends = map[string][]service.HostSample{}
	}
	if m.Incidents == nil {
		m.Incidents = map[string]string{}
	}
	if db, e := s.db(ctx); e != nil || clientCertificateAlerts(ctx, db, m) != nil {
		m.Warnings = append(m.Warnings, "Не удалось проверить сроки клиентских сертификатов")
	}
	nodes, err := s.sambaAuditControllers(ctx)
	m.signal("catalog", "controllers", err != nil || len(nodes) == 0, "Недоступен список контроллеров из LDAP")
	if err != nil || len(nodes) == 0 {
		m.Warnings = append(m.Warnings, "Нет списка контроллеров из LDAP")
	} else {
		m.Nodes = make([]dcSnapshot, len(nodes))
		probeNodes(len(nodes), func(i int) { m.Nodes[i] = s.observeDC(ctx, nodes[i]) })
		m.inspectNodes()
		s.detectFailures(ctx, m)
		s.inspectDomain(ctx, m)
	}
	if s.svcs != nil {
		if s.svcs.Domain != nil {
			m.Roles, _ = s.svcs.Domain.FSMOShow(ctx)
		}
		if s.svcs.Users != nil {
			accounts, e := s.svcs.Users.MonitorAccounts(ctx, s.loginController())
			if e == nil {
				m.Counts = accounts.Counts
				m.accounts(accounts)
			} else {
				m.Warnings = append(m.Warnings, "Не удалось проверить блокировки и администраторов")
			}
		}
		if s.svcs.Sites != nil && s.svcs.Helpers != nil {
			client := s.fullBackupClient()
			jobs, _ := client.List()
			backupCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			defer stop()
			for _, j := range jobs[:min(len(jobs), 10)] {
				job, e := client.Status(backupCtx, j.ID)
				if e == nil && job.Status == "backed_up" && !job.Finished.IsZero() {
					m.Backup = &job.Finished
					break
				}
			}
		}
	}
	if len(m.Roles) == 0 {
		m.Warnings = append(m.Warnings, "Нет данных о ролях FSMO")
	}
	m.signal("backup", "full", m.Backup == nil || m.At.Sub(*m.Backup) > 24*time.Hour, "Нет подтверждённой полной копии за сутки")
	if m.Backup == nil {
		m.Warnings = append(m.Warnings, "Среди 10 последних заданий нет подтверждённой полной копии")
	} else if m.At.Sub(*m.Backup) > 24*time.Hour {
		m.Warnings = append(m.Warnings, "Полная копия старше суток")
	}
	s.release.mu.Lock()
	tag := s.release.available
	s.release.mu.Unlock()
	m.signal("update", "sambaadm", tag != "", "Доступна версия "+tag)
}

func (m *monitorState) signal(kind, key string, bad bool, message string) {
	id := kind + "/" + key
	previous, had := m.Incidents[id]
	if bad {
		if had && previous == message {
			return
		}
		m.Incidents[id] = message
	} else {
		if !had {
			return
		}
		delete(m.Incidents, id)
		message = "Проблема снята · " + previous
	}
	m.Events = append(m.Events, monitorEvent{At: m.At, Kind: kind, Message: message, Key: key, Cleared: !bad})
}
func (m *monitorState) accounts(report *service.UserSecurityDashboard) {
	admins := []string{}
	for _, r := range report.Rows {
		if r.Lockout != "unknown" {
			m.signal("lock", r.Login, r.Lockout == "locked", "Заблокирована учётная запись "+r.Login)
		}
		if slices.Contains(r.Categories, "admins") {
			admins = append(admins, r.Login)
		}
	}
	if report.Warnings["admins"] != "" {
		m.Warnings = append(m.Warnings, report.Warnings["admins"])
		return
	}
	if m.Admins != nil {
		for _, login := range admins {
			if !slices.Contains(m.Admins, login) {
				m.Events = append(m.Events, monitorEvent{At: m.At, Kind: "admins", Message: "Новый администратор домена · " + login})
			}
		}
		for _, login := range m.Admins {
			if !slices.Contains(admins, login) {
				m.Events = append(m.Events, monitorEvent{At: m.At, Kind: "admins", Message: "Вышел из администраторов домена · " + login})
			}
		}
	}
	m.Admins = admins
}

func allSRV(nodes []dcSnapshot) bool {
	for _, n := range nodes {
		if len(n.SRV) == 0 {
			return false
		}
	}
	return true
}
func (m *monitorState) inspectNodes() {
	if m.Running == nil {
		m.Running = map[string]bool{}
	}
	hashes := map[string]bool{}
	sets := map[string]bool{}
	for _, n := range m.Nodes {
		if len(n.SRV) > 0 {
			sets[strings.Join(n.SRV, ",")] = true
		} else {
			m.Warnings = append(m.Warnings, n.Node+" · нет ответа с записями LDAP SRV")
		}
	}
	if len(sets) > 1 || len(sets) == 1 && allSRV(m.Nodes) {
		m.signal("dns-srv", "domain", len(sets) > 1, "Различаются ответы контроллеров для LDAP SRV")
	}
	for _, n := range m.Nodes {
		name := n.Node
		if n.SYSVOL != "" {
			hashes[n.SYSVOL] = true
		}
		m.signal("helper", name, n.Helper == "", name+" · helper недоступен")
		m.signal("replication", name, n.Replication != "healthy" && !(len(m.Nodes) == 1 && n.Replication == "no-partners"), name+" · репликация "+n.Replication)
		m.signal("network", name, !n.LDAPS || !n.DNS || !n.LDAP || !n.Kerberos, fmt.Sprintf("%s · DNS=%t LDAP=%t LDAPS=%t Kerberos=%t", name, n.DNS, n.LDAP, n.LDAPS, n.Kerberos))
		if n.Certificate != nil {
			days := m.Settings.Days
			for _, threshold := range []int{90, 60, 30, 14, 7, 1, 0} {
				if threshold < days && !n.Certificate.After(m.At.AddDate(0, 0, threshold)) {
					days = threshold
				}
			}
			m.signal("certificate", name, !n.Certificate.After(m.At.AddDate(0, 0, m.Settings.Days)), fmt.Sprintf("%s · LDAPS до %s · порог %d дн.", name, n.Certificate.Format("02.01.2006"), days))
		}
		if n.Drift != nil {
			m.signal("clock", name, *n.Drift > 30000 || *n.Drift < -30000, name+" · расхождение времени свыше 30 с")
		}
		for _, unit := range n.Units {
			if unit.State == "unknown" {
				continue
			}
			key := name + "/" + unit.ID
			if unit.State == "active" {
				m.Running[key] = true
			}
			if unit.State == "transition" {
				continue
			}
			m.signal("service", key, unit.State == "failed" || (m.Running[key] || unit.Enabled || unit.ID == "ad") && (unit.State == "inactive" || unit.State == "absent"), name+" · служба "+unit.ID+" "+unit.State)
		}
		if n.Sample.Time != 0 {
			sample := n.Sample
			sample.Time = m.At.UnixMilli()
			sample.Errors = nil
			series := m.Trends[name]
			if len(series) == 0 || sample.Time-series[len(series)-1].Time >= int64(5*time.Minute/time.Millisecond) {
				series = append(series, sample)
			} else {
				sample.Time = series[len(series)-1].Time
				series[len(series)-1] = sample
			}
			m.Trends[name] = series
		}
	}
	for name, series := range m.Trends {
		i := 0
		for i < len(series) && series[i].Time < m.At.AddDate(0, 0, -30).UnixMilli() {
			i++
		}
		if i == len(series) {
			delete(m.Trends, name)
		} else {
			m.Trends[name] = series[i:]
		}
	}
	if len(hashes) > 1 || len(hashes) == 1 && !slices.ContainsFunc(m.Nodes, func(n dcSnapshot) bool { return n.SYSVOL == "" }) {
		m.signal("sysvol", "gpo", len(hashes) > 1, "Различаются версии GPT.INI на контроллерах")
	}
}
