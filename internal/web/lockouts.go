package web

import (
	"context"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

// Bound the number of simultaneous signed calls, including on large sites.
func probeNodes(count int, probe func(int)) {
	var wg sync.WaitGroup
	work := make(chan int)
	for range min(count, 6) {
		wg.Go(func() {
			for i := range work {
				probe(i)
			}
		})
	}
	for i := range count {
		work <- i
	}
	close(work)
	wg.Wait()
}

type loginAttempt struct {
	service.RODCAuthEvent
	Controller, Address, Result string
	Success                     bool
}
type lockoutSource struct {
	Node, Status string
	Attempts     []loginAttempt
}
type lockoutBucket struct {
	At         time.Time
	OK, Failed int
}
type lockoutOrigin struct {
	Name               string
	Count, AfterChange int
}
type lockoutReport struct {
	PasswordChanged                    time.Time
	AfterChange                        int
	Buckets                            []lockoutBucket
	Origins                            []lockoutOrigin
	UnlockNote                         string
	Login, Controller, Revision, State string
	Hours                              int
	Locked, Repeated                   bool
	LastSuccess, LastUnlock            time.Time
	MostFrequent                       string
	Failures, Frequency, Total         int
	Sources                            []lockoutSource
	Attempts                           []loginAttempt
}

func sameLogin(event service.RODCAuthEvent, login string, domain *service.DomainInfo) bool {
	local := func(name string) bool {
		return name != "" && (strings.EqualFold(name, domain.DNSRoot) || strings.EqualFold(name, domain.NetBIOS))
	}
	if event.Domain != "" && !local(event.Domain) {
		return false
	}
	account := event.Account
	if prefix, user, ok := strings.Cut(account, "\\"); ok {
		if !local(prefix) {
			return false
		}
		account = user
	}
	return strings.EqualFold(account, login) || domain.DNSRoot != "" && strings.EqualFold(account, login+"@"+domain.DNSRoot)
}

func auditAddress(client string) string {
	addr := strings.TrimPrefix(strings.TrimPrefix(client, "ipv4:"), "ipv6:")
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (s *Server) loginSource(ctx context.Context, node, login string, domain *service.DomainInfo, after time.Time) lockoutSource {
	row := lockoutSource{Node: node, Status: "Нет связи с helper"}
	if s.svcs.Helpers == nil || !s.svcs.Helpers.Has(node) {
		row.Status = "Helper не подключён"
		return row
	}
	var log service.RODCAuthReport
	params := struct{ After, Account string }{after.Format(time.RFC3339Nano), login}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := s.svcs.Helpers.Call(ctx, node, "rodc.auth", params, &log); err != nil {
		return row
	}
	if log.Status != "available" && log.Status != "partial" {
		row.Status = "Журнал недоступен"
		return row
	}
	row.Status = "Доступен"
	if log.Status == "partial" || log.Truncated || log.Malformed > 0 {
		row.Status = "Неполный журнал"
	}
	for _, event := range log.Events {
		if event.Time.Before(after) || !sameLogin(event, login, domain) {
			continue
		}
		event.Time = event.Time.UTC()
		attempt := loginAttempt{RODCAuthEvent: event, Controller: node, Address: auditAddress(event.Client), Result: event.Status}
		switch strings.ToUpper(event.Status) {
		case "NT_STATUS_OK", "SUCCESS", "0":
			attempt.Result = "Успешно"
			attempt.Success = true
		case "NT_STATUS_WRONG_PASSWORD":
			attempt.Result = "Неверный пароль"
		case "NT_STATUS_LOGON_FAILURE":
			attempt.Result = "Отказ во входе"
		case "NT_STATUS_ACCOUNT_LOCKED_OUT":
			attempt.Result = "Учётная запись заблокирована"
		}
		row.Attempts = append(row.Attempts, attempt)
	}
	return row
}

func (p *lockoutReport) summarize() {
	p.analyze(time.Now().UTC())
}
func (p *lockoutReport) analyze(now time.Time) {
	interval := time.Hour
	switch p.Hours {
	case 1:
		interval = 5 * time.Minute
	case 168:
		interval = 24 * time.Hour
	}
	if p.Hours > 0 {
		for t := now.Add(-time.Duration(p.Hours) * time.Hour); t.Before(now); t = t.Add(interval) {
			p.Buckets = append(p.Buckets, lockoutBucket{At: t})
		}
	}
	for _, source := range p.Sources {
		p.Attempts = append(p.Attempts, source.Attempts...)
	}
	sort.SliceStable(p.Attempts, func(i, j int) bool { return p.Attempts[i].Time.After(p.Attempts[j].Time) })
	counts := map[string]int{}
	changed := map[string]int{}
	for _, event := range p.Attempts {
		if len(p.Buckets) > 0 && !event.Time.Before(p.Buckets[0].At) && !event.Time.After(now) {
			b := &p.Buckets[min(len(p.Buckets)-1, int(event.Time.Sub(p.Buckets[0].At)/interval))]
			if event.Success {
				b.OK++
			} else {
				b.Failed++
			}
		}
		if event.Success {
			if p.LastSuccess.IsZero() {
				p.LastSuccess = event.Time
			}
			continue
		}
		p.Failures++
		// A request denied after lockout cannot identify the original cause.
		if !strings.EqualFold(event.Status, "NT_STATUS_WRONG_PASSWORD") && !strings.EqualFold(event.Status, "NT_STATUS_LOGON_FAILURE") {
			continue
		}
		recent := !p.PasswordChanged.IsZero() && event.Time.After(p.PasswordChanged)
		if recent {
			p.AfterChange++
		}
		source := event.Address
		if source == "" {
			source = event.Workstation
		}
		if source == "" {
			continue
		}
		counts[source]++
		if recent {
			changed[source]++
		}
		if counts[source] > p.Frequency {
			p.MostFrequent = source
			p.Frequency = counts[source]
		}
	}
	for name, n := range counts {
		p.Origins = append(p.Origins, lockoutOrigin{name, n, changed[name]})
	}
	sort.Slice(p.Origins, func(i, j int) bool {
		a, b := p.Origins[i], p.Origins[j]
		if a.Count == b.Count {
			return a.Name < b.Name
		}
		return a.Count > b.Count
	})
	if len(p.Origins) > 1 && p.Origins[0].Count == p.Origins[1].Count {
		p.MostFrequent = ""
	}
	p.Origins = p.Origins[:min(10, len(p.Origins))]
	p.Total = len(p.Attempts)
	if p.Total > 200 {
		p.Attempts = p.Attempts[:200]
	}
}

func (s *Server) lockouts(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanHelpdesk) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	login := r.URL.Query().Get("login")
	hours := 24
	switch r.URL.Query().Get("hours") {
	case "1":
		hours = 1
	case "168":
		hours = 168
	case "", "24":
	default:
		http.Error(w, "Некорректный период", 400)
		return
	}
	if login == "" || len(login) > 256 {
		http.Error(w, "Укажите логин", 400)
		return
	}
	if s.svcs == nil || s.svcs.Users == nil || s.svcs.Domain == nil {
		http.Error(w, "Каталог недоступен", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	user, err := s.svcs.Users.LoginStatus(ctx, login, s.loginController())
	if err != nil {
		upstreamError(w, err)
		return
	}
	domain, err := s.svcs.Domain.Info(ctx)
	if err != nil {
		upstreamError(w, err)
		return
	}
	nodes, err := s.sambaAuditControllers(ctx)
	if err != nil {
		upstreamError(w, err)
		return
	}
	p := lockoutReport{Login: user.Login, Controller: user.Controller, Revision: user.Revision, Hours: hours, Sources: make([]lockoutSource, len(nodes))}
	after := time.Now().UTC().Add(-time.Duration(hours) * time.Hour)
	var lockedAt time.Time
	for _, check := range user.Checks {
		switch check.Code {
		case "lockout":
			p.State = check.Detail
			p.Locked = check.State == "issue" && user.CanUnlock
		case "password-set":
			p.PasswordChanged, _ = time.Parse(time.RFC3339, check.Detail)
		case "lockout-time":
			lockedAt, _ = time.Parse(time.RFC3339, check.Detail)
		}
	}
	if s.audit != nil {
		events, _ := s.audit.Recent(2000)
		for _, event := range events {
			if event.Action == "user.unlock" && event.Result == "success" && strings.EqualFold(event.Target, user.DN) && event.Time.After(after) && event.Time.After(p.LastUnlock) {
				p.LastUnlock = event.Time.UTC()
				p.UnlockNote = ""
				switch detail := event.Details.(type) {
				case map[string]any:
					p.UnlockNote, _ = detail["comment"].(string)
				case map[string]string:
					p.UnlockNote = detail["comment"]
				}
			}
		}
		p.Repeated = p.Locked && !p.LastUnlock.IsZero() && lockedAt.After(p.LastUnlock)
	}
	probeNodes(len(nodes), func(i int) { p.Sources[i] = s.loginSource(ctx, nodes[i], user.Login, domain, after) })
	p.summarize()
	s.render(w, "users/lockouts.html", s.page(r, "nav.users", p))
}
