package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"sambaadm/deploy/monitoring"
	"sambaadm/internal/auth"
)

// Only service configuration selects the destination and bearer credential.
// Never follow a redirect, return a vendor error body, or retry a mutation.
func connector(ctx context.Context, name string, payload any) ([]byte, error) {
	prefix := "SAMBAADM_" + name
	return integrationRequest(ctx, prefix, os.Getenv(prefix+"_TOKEN"), payload)
}
func integrationRequest(ctx context.Context, prefix, token string, payload any) ([]byte, error) {
	u, e := url.Parse(os.Getenv(prefix + "_API"))
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || token == "" {
		return nil, fmt.Errorf("Настройте %s_API (HTTPS) и %s_TOKEN", prefix, prefix)
	}
	method := "GET"
	var body io.Reader
	if payload != nil {
		data, e := json.Marshal(payload)
		if e != nil {
			return nil, errOperation
		}
		body = bytes.NewReader(data)
		method = "POST"
	}
	req, e := http.NewRequestWithContext(ctx, method, u.String(), body)
	if e != nil {
		return nil, errOperation
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return nil, errors.New("Нет ответа интеграции. Проверьте адрес и сертификат")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("Внешний сервис вернул HTTP %d", res.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 3000001))
	if e != nil || len(raw) > 3000000 || len(raw) == 0 {
		return nil, errors.New("Проверьте размер ответа интеграции (до 3 МБ)")
	}
	return raw, nil
}

var datasourceID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}$`)

func importMonitoring(ctx context.Context, kind, origin string) error {
	if kind != "grafana" && kind != "zabbix" {
		return errOperation
	}
	data, e := monitoring.Download(kind+".json", origin)
	if e != nil {
		return e
	}
	var request any
	var uid string
	if kind == "grafana" {
		source := os.Getenv("SAMBAADM_GRAFANA_DATASOURCE")
		if !datasourceID.MatchString(source) {
			return errors.New("Укажите UID источника в SAMBAADM_GRAFANA_DATASOURCE")
		}
		var spec map[string]any
		if json.Unmarshal([]byte(strings.ReplaceAll(data, "${DS_PROMETHEUS}", source)), &spec) != nil {
			return errOperation
		}
		uid, _ = spec["uid"].(string)
		delete(spec, "__inputs")
		delete(spec, "uid")
		request = map[string]any{"apiVersion": "dashboard.grafana.app/v1", "kind": "Dashboard", "metadata": map[string]string{"name": uid}, "spec": spec}
	} else {
		rules := map[string]any{}
		for _, k := range []string{"templateGroups", "templates", "items", "discoveryRules", "triggers"} {
			rules[k] = map[string]bool{"createMissing": true}
		}
		request = map[string]any{"jsonrpc": "2.0", "id": 1, "method": "configuration.import", "params": map[string]any{"format": "json", "source": data, "rules": rules}}
	}
	raw, e := connector(ctx, strings.ToUpper(kind), request)
	if e != nil {
		return e
	}
	var result struct {
		Result   bool
		Error    json.RawMessage
		ID       int
		Metadata struct{ Name string }
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Error) > 0 || kind == "zabbix" && (!result.Result || result.ID != 1) || kind == "grafana" && result.Metadata.Name != uid {
		return errors.New("Сервис не подтвердил импорт. Проверьте права, версию API и наличие шаблона")
	}
	return nil
}
func (s *Server) importMonitoring(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.PostFormValue("confirm") != "yes" {
		writeJSON(w, 403, map[string]string{"error": "Нужны HTTPS и подтверждение"})
		return
	}
	origin := s.cfg.Server.PublicURL
	if origin == "" || strings.TrimSuffix(origin, "/") != strings.TrimSuffix(r.PostFormValue("origin"), "/") {
		writeJSON(w, 400, map[string]string{"error": "Для API укажите настроенный server.public_url"})
		return
	}
	kind := r.PostFormValue("kind")
	if e := importMonitoring(r.Context(), kind, origin); e != nil {
		writeJSON(w, 400, map[string]string{"error": e.Error()})
		return
	}
	if s.audit != nil {
		s.audit.Success(sessionFrom(r).Username, "monitoring.import", kind, auditPeer(r))
	}
	writeJSON(w, 200, map[string]string{"message": "Сервис подтвердил импорт. Проверьте поступление данных."})
}

func issueViaGateway(ctx context.Context, job *certificateRollout) (map[string]string, error) {
	if job.Status != "awaiting-ca" || time.Since(job.Created) > time.Hour {
		return nil, errOperation
	}
	csr := map[string]string{}
	for _, n := range job.Nodes {
		if n.State == nil {
			return nil, errOperation
		}
		csr[n.Node] = string(n.State.CSR)
	}
	raw, e := connector(ctx, "PKI", map[string]any{"id": job.ID, "operation": "ldaps", "csr": csr})
	if e != nil {
		return nil, e
	}
	var reply struct {
		ID     string
		Issued map[string]string
	}
	if json.Unmarshal(raw, &reply) != nil || reply.ID != job.ID {
		return nil, errOperation
	}
	return reply.Issued, nil
}
