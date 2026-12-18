package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

type sambaAuditSource struct {
	Node      string                    `json:"node"`
	Status    string                    `json:"status"`
	Error     string                    `json:"error,omitempty"`
	Matched   int                       `json:"matched"`
	Malformed int                       `json:"malformed"`
	Plan      *service.SambaAuditConfig `json:"plan,omitempty"`
}

func (s *Server) sambaAuditPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	pd := s.page(r, "audit.title", nil)
	pd.Active = "/audit"
	s.render(w, "audit/samba.html", pd)
}

func (s *Server) sambaAuditControllers(ctx context.Context) ([]string, error) {
	if s.svcs == nil || s.svcs.Sites == nil {
		return nil, fmt.Errorf("каталог контроллеров недоступен")
	}
	dcs, err := s.svcs.Sites.Controllers(ctx)
	if err != nil {
		return nil, err
	}
	nodes := []string{}
	seen := map[string]bool{}
	readOnly := map[string]bool{}
	for _, dc := range dcs {
		node := strings.ToLower(dc.DNS)
		if node != "" && !seen[node] {
			nodes = append(nodes, node)
			seen[node] = true
			readOnly[node] = dc.RODC
		}
	}
	sort.Slice(nodes, func(i, j int) bool {
		if readOnly[nodes[i]] != readOnly[nodes[j]] {
			return !readOnly[nodes[i]]
		}
		return nodes[i] < nodes[j]
	})
	return nodes, nil
}

func (s *Server) handleSambaAuditConfig(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	nodes, err := s.sambaAuditControllers(r.Context())
	if err != nil {
		upstreamError(w, err)
		return
	}
	apply := r.Method == http.MethodPost
	var request struct {
		Confirm   bool              `json:"confirm"`
		Revisions map[string]string `json:"revisions"`
	}
	if apply {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&request); err != nil || !request.Confirm || len(request.Revisions) == 0 {
			writeJSON(w, 400, map[string]string{"error": "Подтвердите выбранные планы настройки аудита"})
			return
		}
		allowed := map[string]bool{}
		for _, node := range nodes {
			allowed[node] = true
		}
		for node, revision := range request.Revisions {
			if !allowed[node] || len(revision) != 64 {
				writeJSON(w, 400, map[string]string{"error": "Контроллер или ревизия плана недействительны"})
				return
			}
		}
	}
	result := []sambaAuditSource{}
	for _, node := range nodes {
		revision := request.Revisions[node]
		if apply && revision == "" {
			continue
		}
		row := sambaAuditSource{Node: node, Status: "unavailable"}
		if s.svcs.Helpers == nil || !s.svcs.Helpers.Has(node) {
			row.Error = "Helper не подключён"
		} else {
			method := "samba.audit.preview"
			if apply {
				method = "samba.audit.apply"
			}
			var plan service.SambaAuditConfig
			err := s.svcs.Helpers.Call(r.Context(), node, method, service.SambaAuditConfigRequest{Revision: revision}, &plan)
			if err != nil {
				row.Error = err.Error()
			} else {
				row.Status = plan.State
				row.Plan = &plan
			}
			if apply && s.audit != nil {
				actor := sessionFrom(r).Username
				if err != nil {
					s.audit.Failure(actor, "samba.audit.configure", node, r.RemoteAddr, err)
				} else {
					s.audit.Success(actor, "samba.audit.configure", node, r.RemoteAddr)
				}
			}
		}
		result = append(result, row)
	}
	writeJSON(w, 200, result)
}

func sambaAuditQuery(r *http.Request) (string, service.SambaAuditFilter, error) {
	q := r.URL.Query()
	filter := service.SambaAuditFilter{Account: q.Get("account"), Client: q.Get("client"),
		Type: q.Get("type"), Result: q.Get("result"), Search: q.Get("search")}
	for key, dst := range map[string]*time.Time{"after": &filter.After, "before": &filter.Before} {
		if raw := q.Get(key); raw != "" {
			value, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return "", filter, fmt.Errorf("invalid audit time %s", key)
			}
			*dst = value
		}
	}
	return strings.ToLower(q.Get("node")), filter, filter.Validate()
}

// Visit all pages from each selected registered controller. If an event source
// changes or is unavailable, its status accompanies the collected events.
func (s *Server) scanSambaAudit(ctx context.Context, nodes []string, filter service.SambaAuditFilter,
	visit func(service.SambaAuditEvent) error, source func(sambaAuditSource) error) error {
	for _, node := range nodes {
		row := sambaAuditSource{Node: node, Status: "available"}
		if s.svcs.Helpers == nil || !s.svcs.Helpers.Has(node) {
			row.Status, row.Error = "unavailable", "Helper не подключён"
		} else {
			input := service.SambaAuditRead{Filter: filter}
			for {
				if err := ctx.Err(); err != nil {
					row.Status, row.Error = "partial", err.Error()
					break
				}
				var page service.SambaAuditPage
				if err := s.svcs.Helpers.Call(ctx, node, "samba.audit.events", input, &page); err != nil {
					row.Status, row.Error = "unavailable", err.Error()
					if input.Cursor != nil {
						row.Status = "partial"
					}
					break
				}
				row.Malformed += page.Malformed
				for _, event := range page.Events {
					event.Controller = node
					if err := visit(event); err != nil {
						return err
					}
					row.Matched++
				}
				if page.Next == nil {
					break
				}
				if input.Cursor != nil && (page.Next.Offset <= input.Cursor.Offset ||
					page.Next.Size != input.Cursor.Size || page.Next.Prefix != input.Cursor.Prefix) {
					row.Status, row.Error = "partial", "Некорректная последовательность страниц журнала"
					break
				}
				input.Cursor = page.Next
			}
		}
		if row.Malformed > 0 && row.Status == "available" {
			row.Status = "partial"
		}
		if err := source(row); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleSambaAuditEvents(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	selected, filter, err := sambaAuditQuery(r)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "csv" && format != "jsonl" {
		writeJSON(w, 400, map[string]string{"error": "Неизвестный формат выгрузки"})
		return
	}
	nodes, err := s.sambaAuditControllers(r.Context())
	if err != nil {
		upstreamError(w, err)
		return
	}
	if selected != "" {
		found := false
		for _, node := range nodes {
			if node == selected {
				found = true
				break
			}
		}
		if !found {
			writeJSON(w, 400, map[string]string{"error": "Контроллер не найден в каталоге"})
			return
		}
		nodes = []string{selected}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if format != "" {
		if s.audit != nil {
			s.audit.Success(sessionFrom(r).Username, "samba.audit.export", format, r.RemoteAddr)
		}
		s.exportSambaAudit(ctx, w, nodes, filter, format)
		return
	}
	events := []service.SambaAuditEvent{}
	sources := []sambaAuditSource{}
	const displayLimit = 500
	var matched int
	trim := func() {
		sort.SliceStable(events, func(i, j int) bool { return events[i].Time.After(events[j].Time) })
		if len(events) > displayLimit {
			events = events[:displayLimit]
		}
	}
	err = s.scanSambaAudit(ctx, nodes, filter, func(event service.SambaAuditEvent) error {
		events = append(events, event)
		matched++
		if len(events) >= displayLimit*2 {
			trim()
		}
		return nil
	}, func(row sambaAuditSource) error {
		sources = append(sources, row)
		return nil
	})
	if err != nil {
		upstreamError(w, err)
		return
	}
	trim()
	writeJSON(w, 200, map[string]any{"events": events, "sources": sources, "matched": matched, "truncated": matched > len(events)})
}

// Spreadsheet applications interpret certain leading characters as formulas.
func auditCSVField(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}

func (s *Server) exportSambaAudit(ctx context.Context, w http.ResponseWriter, nodes []string,
	filter service.SambaAuditFilter, format string) {
	w.Header().Set("Content-Disposition", "attachment; filename=samba-audit."+format)
	if format == "jsonl" {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		out := json.NewEncoder(w)
		_ = s.scanSambaAudit(ctx, nodes, filter, func(event service.SambaAuditEvent) error {
			return out.Encode(struct {
				RecordType string `json:"recordType"`
				service.SambaAuditEvent
			}{"event", event})
		}, func(row sambaAuditSource) error {
			return out.Encode(struct {
				RecordType string `json:"recordType"`
				sambaAuditSource
			}{"source", row})
		})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	out := csv.NewWriter(w)
	defer out.Flush()
	_ = out.Write([]string{"recordType", "controller", "time", "type", "account", "domain", "client", "workstation",
		"status", "result", "service", "operation", "target", "matched", "malformed", "error"})
	_ = s.scanSambaAudit(ctx, nodes, filter, func(event service.SambaAuditEvent) error {
		fields := []string{"event", event.Controller, event.Time.Format(time.RFC3339Nano), event.Type, event.Account,
			event.Domain, event.Client, event.Workstation, event.Status, event.Result, event.Service, event.Operation, event.Target, "", "", ""}
		for i, value := range fields {
			fields[i] = auditCSVField(value)
		}
		if err := out.Write(fields); err != nil {
			return err
		}
		out.Flush()
		return out.Error()
	}, func(row sambaAuditSource) error {
		if err := out.Write([]string{"source", row.Node, "", "", "", "", "", "", row.Status, "", "", "", "",
			strconv.Itoa(row.Matched), strconv.Itoa(row.Malformed), auditCSVField(row.Error)}); err != nil {
			return err
		}
		out.Flush()
		return out.Error()
	})
}
