package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"sambaadm/internal/service"
)

type nodeMetrics struct {
	Available                                       int
	Propagation                                     *float64 `json:",omitempty"`
	sample                                          service.HostSample
	units                                           []service.ServiceUnit
	auth                                            *[2]int
	dynamicTCP                                      *int
	listeners                                       []service.DCListener
	links                                           []service.ReplNeighbor
	drs                                             string
	Node                                            string
	Helper, Replication, DNS, LDAP, LDAPS, Kerberos int
	CertificateDays, DriftSeconds                   *float64
}
type domainMetricsReport struct {
	Fleet          map[string]int `json:"Fleet,omitempty"`
	Domain         string
	At             time.Time
	Nodes          []nodeMetrics
	Locked, SYSVOL *int
	BackupHours    *float64
}

func intFlag(v bool) int {
	if v {
		return 1
	}
	return 0
}
func (s *Server) metricsReport(ctx context.Context) (domainMetricsReport, error) {
	m := domainMetricsReport{Domain: dnsFromBaseDN(s.cfg.LDAP.BaseDN), Nodes: []nodeMetrics{}}
	v, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil {
		return m, e
	}
	snap := v.(domainSnapshot)
	m.At = snap.At
	if snap.Counts != nil {
		x := snap.Counts["locked"]
		m.Locked = &x
	}
	if snap.Backup != nil {
		x := time.Since(*snap.Backup).Hours()
		m.BackupHours = &x
	}
	var measured observedDelay
	if db, e := s.db(ctx); e == nil {
		_, _ = db.Get(ctx, "measure", "last", &measured)
	}
	known := len(snap.Nodes) > 0
	hashes := map[string]bool{}
	for _, n := range snap.Nodes {
		if n.SYSVOL == "" {
			known = false
		}
		hashes[n.SYSVOL] = true
		node := nodeMetrics{Node: n.Node, Helper: intFlag(n.Helper != ""), Replication: intFlag(n.Replication == "healthy" || len(snap.Nodes) == 1 && n.Replication == "no-partners"), DNS: intFlag(n.DNS), LDAP: intFlag(n.LDAP), LDAPS: intFlag(n.LDAPS), Kerberos: intFlag(n.Kerberos)}
		node.Available = intFlag(n.DNS && n.LDAP && n.Kerberos)
		if v, ok := measured.Seconds[n.Node]; ok && time.Since(measured.At) < 15*time.Minute && !measured.At.After(time.Now()) {
			node.Propagation = &v
		}
		node.dynamicTCP = n.DynamicTCP
		node.auth, node.sample, node.units = n.AuthWindow, n.Sample, n.Units
		node.links, node.listeners, node.drs = n.Links, n.Listeners, n.Replication
		if n.Certificate != nil {
			x := time.Until(*n.Certificate).Hours() / 24
			node.CertificateDays = &x
		}
		if n.Drift != nil {
			x := float64(*n.Drift) / 1000
			node.DriftSeconds = &x
		}
		m.Nodes = append(m.Nodes, node)
	}
	if known {
		x := intFlag(len(hashes) == 1)
		m.SYSVOL = &x
	}
	if len(s.cfg.Server.Workstations) > 0 {
		if db, err := s.db(ctx); err == nil {
			m.Fleet, _ = fleetMetrics(ctx, db, s.cfg.Server.Workstations, time.Now())
		}
	}
	return m, nil
}

type metricUse struct{ ID, Format, Peer string }

// Keep the last successful read per hour, without the token or request headers.
func (s *Server) recordRead(r *http.Request, id string) {
	if id == "" {
		return
	}
	format := "prometheus"
	if r.URL.Query().Get("format") == "json" {
		format = "zabbix"
	}
	if r.TLS == nil {
		format += " (HTTP)"
	}
	now := time.Now().UTC()
	if db, err := s.db(r.Context()); err == nil {
		_, _ = db.Put(r.Context(), "metricUse", id+"-"+format+"-"+now.Format("2006010215"), "*", now, metricUse{id, format, auditPeer(r)})
	}
}
func (s *Server) domainMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, ok := s.authorizeMetrics(r)
	if !ok {
		http.Error(w, "Unauthorized", 401)
		return
	}
	s.writeDomainMetrics(w, r, id)
}

func (s *Server) writeDomainMetrics(w http.ResponseWriter, r *http.Request, id string) {
	m, e := s.metricsReport(r.Context())
	if e != nil || m.At.IsZero() {
		http.Error(w, "No snapshot", 503)
		return
	}
	s.recordRead(r, id)
	if r.URL.Query().Get("format") == "json" {
		writeJSON(w, 200, m)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	metric := func(key, node string, value any) {
		labels := fmt.Sprintf("domain=%q", m.Domain)
		if node != "" {
			labels += fmt.Sprintf(",dc=%q", node)
		}
		fmt.Fprintf(w, "sambaadm_%s{%s} %v\n", key, labels, value)
	}
	metric("snapshot_timestamp_seconds", "", m.At.Unix())
	for _, key := range []string{"configured", "unavailable", "stale", "unknown", "updates", "reboot", "low_disk", "policy_failure"} {
		if val, ok := m.Fleet[key]; ok {
			metric("workstations_"+key, "", val)
		}
	}
	if m.Locked != nil {
		metric("locked_users", "", *m.Locked)
	}
	if m.SYSVOL != nil {
		metric("sysvol_versions_match", "", *m.SYSVOL)
	}
	if m.BackupHours != nil {
		metric("backup_age_hours", "", *m.BackupHours)
	}
	for _, n := range m.Nodes {
		writeDCMetrics(w, m.Domain, n)
		metric("dc_available", n.Node, n.Available)
		if n.Propagation != nil {
			metric("dc_propagation_seconds", n.Node, *n.Propagation)
		}
		for name, val := range map[string]int{"helper_up": n.Helper, "replication_ok": n.Replication, "dns_up": n.DNS, "ldap_up": n.LDAP, "ldaps_up": n.LDAPS, "kerberos_up": n.Kerberos} {
			metric(name, n.Node, val)
		}
		if n.CertificateDays != nil {
			metric("certificate_days", n.Node, *n.CertificateDays)
		}
		if n.DriftSeconds != nil {
			metric("clock_offset_seconds", n.Node, *n.DriftSeconds)
		}
	}
}

type siteStatus struct {
	Label, URL, Status string
	Report             *domainMetricsReport
}

func (s *Server) domainSites(ctx context.Context) []siteStatus {
	local, err := s.metricsReport(ctx)
	sites := make([]siteStatus, len(s.cfg.Server.Domains)+1)
	sites[0] = siteStatus{local.Domain, "/operations/health", "Текущий домен", &local}
	if err != nil || local.At.IsZero() {
		sites[0].Report = nil
		sites[0].Status = "Нет снимка текущего домена"
	}
	probeNodes(len(sites)-1, func(i int) {
		peer := s.cfg.Server.Domains[i]
		row := &sites[i+1]
		row.Label = peer.Name
		row.Status = "Проверьте настройки"
		u, e := url.Parse(peer.URL)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return
		}
		row.URL = "https://" + u.Host + "/operations/health"
		token := os.Getenv(peer.TokenEnv)
		if len(token) < 32 {
			return
		}
		req, e := http.NewRequestWithContext(ctx, "GET", "https://"+u.Host+"/metrics/domain?format=json", nil)
		if e != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		client := http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		row.Status = "Нет ответа"
		res, e := client.Do(req)
		if e != nil {
			return
		}
		defer res.Body.Close()
		var report domainMetricsReport
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&report) != nil || !strings.EqualFold(report.Domain, peer.Name) || report.At.IsZero() {
			return
		}
		row.Status = "Доступен"
		row.Report = &report
		if time.Since(report.At) > 15*time.Minute {
			row.Status = "Устаревший снимок"
		}
	})
	return sites
}

// Keep per-link details out of the Zabbix snapshot. Status 2 is not a failure
// for a standalone DC. A failed read is distinct from a replication failure.
func writeDCMetrics(w io.Writer, domain string, n nodeMetrics) {
	labels := fmt.Sprintf("domain=%q,dc=%q", domain, n.Node)
	for name, value := range map[string]*float64{"cpu": n.sample.CPU, "memory": n.sample.Memory, "disk": n.sample.Disk} {
		if value != nil && *value >= 0 && *value <= 100 {
			fmt.Fprintf(w, "sambaadm_dc_%s_percent{%s} %g\n", name, labels, *value)
		}
	}
	if n.auth != nil {
		for i, k := range []string{"success", "failure"} {
			fmt.Fprintf(w, "sambaadm_auth_15m{%s,result=%q} %d\n", labels, k, n.auth[i])
		}
	}
	for _, u := range n.units {
		switch u.ID {
		case "ad", "sssd", "dns", "winbind":
			if u.State == "active" || u.State == "inactive" || u.State == "failed" {
				fmt.Fprintf(w, "sambaadm_dc_unit_up{%s,service=%q} %d\n", labels, u.ID, intFlag(u.State == "active"))
			}
		}
	}
	state, known := map[string]int{"degraded": 0, "healthy": 1, "no-partners": 2, "unverified": 3}[n.drs]
	if !known {
		state = 4
	}
	fmt.Fprintf(w, "sambaadm_drs_status{%s} %d\n", labels, state)
	seen := map[string]bool{}
	for _, l := range n.links {
		if l.Direction != "inbound" || l.Partner == "" || l.Partition == "" {
			continue
		}
		key := fmt.Sprintf("%s,partner=%q,partition=%q", labels, l.Partner, l.Partition)
		if seen[key] {
			continue
		}
		seen[key] = true
		fmt.Fprintf(w, "sambaadm_drs_consecutive_failures{%s} %d\n", key, l.Failures)
		if code, err := strconv.ParseUint(l.Result, 10, 32); err == nil {
			fmt.Fprintf(w, "sambaadm_drs_last_result{%s} %d\n", key, code)
		}
		if at, err := time.Parse(time.RFC3339, l.LastSuccess); err == nil && !at.IsZero() {
			fmt.Fprintf(w, "sambaadm_drs_last_success_timestamp_seconds{%s} %d\n", key, at.Unix())
		}
	}
	if n.dynamicTCP != nil {
		fmt.Fprintf(w, "sambaadm_samba_dynamic_tcp_listeners{%s} %d\n", labels, *n.dynamicTCP)
	}
	for _, p := range n.listeners {
		if p.Network != "tcp" && p.Network != "udp" {
			continue
		}
		fmt.Fprintf(w, "sambaadm_samba_%s_listening{%s,port=\"%d\",service=%q} %d\n", p.Network, labels, p.Port, p.Service, intFlag(p.Open))
	}
}
