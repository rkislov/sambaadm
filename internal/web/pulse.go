package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	directory "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type availability struct {
	Node          string
	Samples, Good int
	Percent       float64
}
type observedDelay struct {
	At      time.Time
	Policy  string
	Version uint64
	Seconds map[string]float64
	Missing []string
}
type failedLink struct {
	At time.Time
	partitionSample
}

func availabilityFor(ctx context.Context, db *opsdb.Store, start, end time.Time) ([]availability, error) {
	counts := map[string]availability{}
	err := db.Walk(ctx, "sample", start, end, func(_ time.Time, data []byte) error {
		var v historicalSample
		if json.Unmarshal(data, &v) != nil {
			return errOperation
		}
		a := counts[v.Node]
		a.Node = v.Node
		a.Samples++
		if v.LDAP && v.Kerberos && v.DNS {
			a.Good++
		}
		a.Percent = 100 * float64(a.Good) / float64(a.Samples)
		counts[v.Node] = a
		return nil
	})
	var result []availability
	for _, a := range counts {
		result = append(result, a)
	}
	slices.SortFunc(result, func(a, b availability) int { return strings.Compare(a.Node, b.Node) })
	return result, err
}

func (s *Server) pulse(ctx context.Context, db *opsdb.Store, in controlInput, secure bool) (any, error) {
	if in.Action == "watch" && secure {
		return s.observePolicy(ctx, db, in.ID)
	}
	if in.Action == "consistency" && s.svcs != nil && s.svcs.GPO != nil && secure {
		id, e := uuid.Parse(in.ID)
		if e != nil {
			return nil, errOperation
		}
		return s.svcs.GPO.CheckConsistency(ctx, id.String(), service.ConsistencyInput{})
	}
	if in.Action != "" && in.Action != "history" {
		return nil, errOperation
	}
	days := in.Days
	if days == 0 {
		days = 1
	}
	if !reportPeriod(days) {
		return nil, errOperation
	}
	until := time.Now().UTC().Add(time.Millisecond)
	start := until.AddDate(0, 0, -days)
	a, e := availabilityFor(ctx, db, start, until)
	if e != nil {
		return nil, e
	}
	var failures []failedLink
	e = db.Walk(ctx, "partition", start, until, func(at time.Time, b []byte) error {
		var v partitionSample
		if json.Unmarshal(b, &v) != nil {
			return errOperation
		}
		if v.Failures > 0 || v.Result != "" && v.Result != "0" {
			failures = append(failures, failedLink{at, v})
			if len(failures) > 500 {
				slices.SortFunc(failures, func(a, b failedLink) int { return b.At.Compare(a.At) })
				failures = failures[:200]
			}
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	slices.SortFunc(failures, func(a, b failedLink) int { return b.At.Compare(a.At) })
	snap, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil {
		return nil, e
	}
	d := snap.(domainSnapshot)
	var delay observedDelay
	_, _ = db.Get(ctx, "measure", "last", &delay)
	return map[string]any{"Availability": a, "At": d.At, "Nodes": d.Nodes, "Roles": diagnoseOwners(d, until), "Failures": failures[:min(200, len(failures))], "Delay": delay}, nil
}

// Observe the same version on every peer. No writes or credentials supplied by the browser.
func (s *Server) observePolicy(ctx context.Context, db *opsdb.Store, raw string) (any, error) {
	id, err := uuid.Parse(raw)
	if err != nil || s.ldap == nil || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
		return nil, errOperation
	}
	hosts, e := s.sambaAuditControllers(ctx)
	if e != nil || len(hosts) < 2 || len(hosts) > 12 {
		return nil, errors.New("Для наблюдения нужно от 2 до 12 контроллеров")
	}
	allowed := strings.Split(strings.ToLower(os.Getenv("SAMBAADM_OBSERVE_DCS")), ",")
	for _, h := range hosts {
		if !enrollmentDNS(h) || !slices.Contains(allowed, h) {
			return nil, errors.New("Сверьте имена DC в SAMBAADM_OBSERVE_DCS")
		}
	}
	if !s.operations.observation.TryLock() {
		return nil, errors.New("Наблюдение уже запущено")
	}
	defer s.operations.observation.Unlock()
	clients := make([]*directory.Client, len(hosts))
	for i, h := range hosts {
		clients[i] = s.ldap.ServicePeer("ldaps://" + h + ":636")
		defer clients[i].Close()
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	dn := "CN={" + strings.ToUpper(id.String()) + "},CN=Policies,CN=System," + s.cfg.LDAP.BaseDN
	read := func(i int) (uint64, error) {
		c, e := clients[i].Conn(ctx)
		if e != nil {
			return 0, e
		}
		query := func(base, filter, attr string) (string, error) {
			r, e := c.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 3, false, filter, []string{attr}, nil))
			if e != nil || len(r.Entries) != 1 {
				return "", errOperation
			}
			return r.Entries[0].GetEqualFoldAttributeValue(attr), nil
		}
		host, e := query("", "(objectClass=*)", "dNSHostName")
		if e != nil || !strings.EqualFold(host, hosts[i]) {
			return 0, errOperation
		}
		ver, e := query(dn, "(objectClass=groupPolicyContainer)", "versionNumber")
		if e != nil {
			return 0, e
		}
		return strconv.ParseUint(ver, 10, 32)
	}
	out, e := watchChange(ctx, hosts, read, time.Second)
	if e != nil {
		return nil, e
	}
	out.Policy = id.String()
	_, e = db.Put(ctx, "measure", "last", "*", out.At, out)
	return out, e
}

func watchChange(ctx context.Context, hosts []string, read func(int) (uint64, error), period time.Duration) (observedDelay, error) {
	out := observedDelay{Seconds: map[string]float64{}}
	var baseline uint64
	var first time.Time
	type point struct {
		version uint64
		seen    time.Time
		err     error
	}
	for round := 0; ; round++ {
		samples := make([]point, len(hosts))
		probeNodes(len(hosts), func(i int) { v, e := read(i); samples[i] = point{v, time.Now(), e} })
		for i, p := range samples {
			if round == 0 {
				if p.err != nil {
					return out, fmt.Errorf("Не удалось прочитать GPO с %s", hosts[i])
				}
				if i == 0 {
					baseline = p.version
				}
				if p.version != baseline {
					return out, errors.New("Исходные версии GPO различаются")
				}
				continue
			}
			if p.err != nil || p.version == baseline {
				continue
			}
			if first.IsZero() {
				first = p.seen
				out.Version = p.version
			}
			if p.version != out.Version {
				return out, errors.New("Обнаружены разные изменения GPO, повторите замер")
			}
			if _, ok := out.Seconds[hosts[i]]; !ok {
				out.Seconds[hosts[i]] = p.seen.Sub(first).Seconds()
			}
		}
		if len(out.Seconds) == len(hosts) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(period):
			continue
		}
		break
	}
	if first.IsZero() {
		return out, errors.New("За время наблюдения версия не изменилась")
	}
	minimum := 0.0
	for _, v := range out.Seconds {
		minimum = min(minimum, v)
	}
	for _, h := range hosts {
		if v, ok := out.Seconds[h]; ok {
			out.Seconds[h] = v - minimum
		} else {
			out.Missing = append(out.Missing, h)
		}
	}
	out.At = time.Now().UTC()
	return out, nil
}
