package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type incidentNote struct {
	At          time.Time
	Actor, Text string
}
type incident struct {
	Kind, Subject, Priority, Owner, Status, Message string
	Opened, Updated                                 time.Time
	Count                                           int
	Notes                                           []incidentNote
}

func (c *incident) note(actor, text string) {
	c.Updated = time.Now().UTC()
	c.Notes = append(c.Notes, incidentNote{c.Updated, actor, text})
	if len(c.Notes) > 100 {
		c.Notes = c.Notes[len(c.Notes)-100:]
	}
}
func incidentAction(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (any, error) {
	if in.Action == "" {
		return records(ctx, db, "incident", 2000)
	}
	if in.Action != "edit" || !slices.Contains([]string{"open", "working", "closed"}, in.Status) || !slices.Contains([]string{"high", "normal", "low"}, in.Priority) || len(in.Owner) > 180 || len(in.Comment) > 2000 {
		return nil, errOperation
	}
	var c incident
	rev, e := db.Get(ctx, "incident", in.ID, &c)
	if e != nil {
		return nil, e
	}
	if rev != in.Revision {
		return nil, opsdb.Conflict
	}
	c.Status, c.Owner, c.Priority = in.Status, strings.TrimSpace(in.Owner), in.Priority
	c.note(actor, strings.Join([]string{in.Status, in.Priority, c.Owner, in.Comment}, " · "))
	_, e = db.Put(ctx, "incident", in.ID, rev, c.Updated, c)
	if e == nil {
		e = logRecord(ctx, db, "note", map[string]any{"ID": in.ID, "Message": c.Message, "Note": c.Notes[len(c.Notes)-1]})
	}
	return c, e
}
func trackIncident(ctx context.Context, db *opsdb.Store, event monitorEvent) error {
	id := notificationDigest([]string{event.Kind, event.Key})
	if event.Key == "" {
		id = notificationDigest([]string{event.Kind, event.Message})
	}
	for range 4 {
		var c incident
		rev, e := db.Get(ctx, "incident", id, &c)
		if errors.Is(e, sql.ErrNoRows) {
			if event.Cleared {
				return nil
			}
			c = incident{Kind: event.Kind, Subject: event.Key, Priority: "normal"}
			if slices.Contains([]string{"admins", "replication", "service", "backup", "failures", "spray", "privilege", "legacy", "sysvol", "network", "catalog"}, event.Kind) {
				c.Priority = "high"
			}
		} else if e != nil {
			return e
		}
		if event.Cleared {
			if c.Status == "closed" {
				return nil
			}
			c.Status = "closed"
		} else {
			if c.Status == "" || c.Status == "closed" {
				c.Status = "open"
				c.Opened = event.At
			}
			if event.Kind == "lock" && c.Count > 0 {
				c.Priority = "high"
				event.Message = "Повторная блокировка · " + event.Key
			}
			c.Message = event.Message
			c.Count++
		}
		c.note("monitor", event.Message)
		_, e = db.Put(ctx, "incident", id, rev, c.Updated, c)
		if !errors.Is(e, opsdb.Conflict) {
			return e
		}
	}
	return opsdb.Conflict
}

type partitionSample struct {
	Node, Partition, Partner, Direction, Result string
	Failures                                    int
	AgeSeconds                                  *int64
}

func partitionAt(node string, l service.ReplNeighbor, at time.Time) partitionSample {
	p := partitionSample{Node: node, Partition: l.Partition, Partner: l.Partner, Direction: l.Direction, Result: l.Result, Failures: l.Failures}
	if last, err := time.Parse(time.RFC3339, l.LastSuccess); err == nil && !last.After(at) {
		age := int64(at.Sub(last).Seconds())
		p.AgeSeconds = &age
	}
	return p
}

type historicalSample struct {
	Node                               string
	CPU, Memory, Disk                  *float64
	Drift                              *int64
	Replication                        string
	Helper, DNS, LDAP, LDAPS, Kerberos bool
}

func (s *Server) keepScan(ctx context.Context, m *monitorState, first int) error {
	db, e := s.db(ctx)
	if e != nil {
		return e
	}
	for _, n := range m.Nodes {
		for _, l := range n.Links {
			p := partitionAt(n.Node, l, m.At)
			id := notificationDigest([]any{n.Node, m.At, l.Partition, l.Partner, l.Direction})
			if _, e = db.Put(ctx, "partition", id, "*", m.At, p); e != nil {
				return e
			}
		}
		sample := historicalSample{n.Node, n.Sample.CPU, n.Sample.Memory, n.Sample.Disk, n.Drift, n.Replication, n.Helper != "", n.DNS, n.LDAP, n.LDAPS, n.Kerberos}
		if _, e = db.Put(ctx, "sample", notificationDigest([]any{n.Node, m.At}), "*", m.At, sample); e != nil {
			return e
		}
	}
	if s.audit != nil {
		if raw, err := s.directoryHistory(ctx, opsInput{}, "", ""); err == nil {
			for _, item := range raw.([]historyItem) {
				if item.Time.Before(m.At.AddDate(0, 0, -s.keepDays())) {
					continue
				}
				if _, err := db.Put(ctx, "change", item.ID, "", item.Time, item); err != nil && !errors.Is(err, opsdb.Conflict) {
					return err
				}
			}
		}
	}
	if e = enqueueRules(ctx, db, m.Events[first:]); e != nil {
		return e
	}
	for _, event := range m.Events[first:] {
		if e = logRecord(ctx, db, "event", event); e != nil {
			return e
		}
		if e = trackIncident(ctx, db, event); e != nil {
			return e
		}
	}
	return nil
}

// Group failures from the existing configured Samba audit sources. An unreadable
// or incomplete source cannot clear a previous incident.
func (s *Server) detectFailures(ctx context.Context, m *monitorState) {
	if s.svcs.Helpers == nil {
		return
	}
	cutoff := m.At.Add(-15 * time.Minute)
	type failure struct {
		count int
		event service.RODCAuthEvent
	}
	logs := make([]service.RODCAuthReport, len(m.Nodes))
	probeNodes(len(logs), func(i int) {
		node := m.Nodes[i].Node
		if !s.svcs.Helpers.Has(node) {
			return
		}
		c, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		if err := s.svcs.Helpers.Call(c, node, "rodc.auth", struct{ After, Account string }{cutoff.Format(time.RFC3339), ""}, &logs[i]); err != nil {
			logs[i] = service.RODCAuthReport{}
		}
	})
	s.analyzeLogins(m, logs, cutoff)
	for i, l := range logs {
		if l.Status != "available" || l.Truncated || l.Malformed != 0 || len(l.Events) == 0 {
			continue
		}
		counts := new([2]int)
		for _, event := range l.Events {
			if event.Time.Before(cutoff) || event.Time.After(m.At) || event.Status == "" {
				continue
			}
			counts[intFlag(!strings.EqualFold(event.Status, "NT_STATUS_OK"))]++
		}
		m.Nodes[i].AuthWindow = counts
	}
	for i, log := range logs {
		node := m.Nodes[i].Node
		complete := len(log.Events) > 0 && log.Status == "available" && !log.Truncated && log.Malformed == 0
		if !complete {
			m.Warnings = append(m.Warnings, node+" · неполный или недоступный аудит входов")
		}
		failures := map[string]failure{}
		for _, event := range log.Events {
			if event.Time.Before(cutoff) || event.Time.After(m.At) || event.Account == "" {
				continue
			}
			switch strings.ToUpper(event.Status) {
			case "NT_STATUS_WRONG_PASSWORD", "NT_STATUS_LOGON_FAILURE", "NT_STATUS_ACCOUNT_LOCKED_OUT":
			default:
				continue
			}
			key := node + "/" + strings.ToLower(event.Account)
			f := failures[key]
			f.count++
			if event.Time.After(f.event.Time) {
				f.event = event
			}
			failures[key] = f
		}
		for key, f := range failures {
			if f.count < 5 {
				continue
			}
			msg := fmt.Sprintf("%s · %s · не менее 5 отказов за 15 минут · последний источник %s %s", node, f.event.Account, f.event.Workstation, auditAddress(f.event.Client))
			m.signal("failures", key, true, msg)
		}
		if complete {
			for id := range m.Incidents {
				if strings.HasPrefix(id, "failures/"+node+"/") {
					key := strings.TrimPrefix(id, "failures/")
					if failures[key].count < 5 {
						m.signal("failures", key, false, "")
					}
				}
			}
		}
	}
}

type deliveryRetry struct {
	Channel, Text, Config string
	At                    time.Time
	Attempt               int
}

func (s *Server) queueDelivery(ctx context.Context, cfg monitorSettings, channel, text string, at time.Time) bool {
	db, err := s.db(ctx)
	if err != nil {
		return false
	}
	d := deliveryRetry{channel, text, notificationDigest(cfg), at, 0}
	_, err = db.Put(ctx, "retry", notificationDigest(d), "", time.Now().UTC().Add(time.Minute), d)
	return err == nil
}
func (s *Server) retryDelivery(ctx context.Context, db *opsdb.Store) {
	rows, e := db.List(ctx, "retry", time.Time{}, time.Now(), 10)
	if e != nil || len(rows) == 0 {
		return
	}
	snap, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil {
		return
	}
	cfg := snap.(domainSnapshot).Settings
	for _, row := range rows {
		var d deliveryRetry
		rev, e := db.Get(ctx, "retry", row.ID, &d)
		if e != nil || rev != row.Revision {
			continue
		}
		d.Attempt++
		claim, e := db.Put(ctx, "retry", row.ID, rev, time.Now().Add(time.Duration(1<<d.Attempt)*time.Minute), d)
		if e != nil {
			continue
		}
		state := "отменено после изменения настроек"
		stop := true
		if cfg.Enabled && notificationDigest(cfg) == d.Config && time.Since(d.At) < 24*time.Hour {
			state = "доставлено"
			if !s.sendDomainAlert(ctx, cfg, d.Channel, d.Text, d.At) {
				state = "ошибка"
				stop = d.Attempt >= 3
			}
		}
		if stop {
			_ = db.Delete(ctx, "retry", row.ID, claim)
		}
		_ = logRecord(ctx, db, "delivery", map[string]any{"Channel": d.Channel, "Event": d.At, "Attempt": d.Attempt, "Status": state})
	}
}
