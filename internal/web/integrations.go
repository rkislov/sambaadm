package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"sambaadm/deploy/monitoring"
	"sambaadm/internal/auth"
)

type metricsCredential struct {
	ID      string
	Expires time.Time
	Digest  string
}

func (s *Server) metricsKeyPath() string { return s.slotPath("") }
func (s *Server) slotPath(slot string) string {
	name := "metrics-token.json"
	if slot != "" {
		name = "metrics-" + slot + ".json"
	}
	return filepath.Join(s.cfg.Server.SettingsDir, name)
}
func allowedSlot(slot string) bool { return slot == "" || slot == "prometheus" || slot == "zabbix" }
func (s *Server) metricsKey(slot string) (metricsCredential, error) {
	var key metricsCredential
	if !allowedSlot(slot) {
		return key, errOperation
	}
	if !filepath.IsAbs(s.cfg.Server.SettingsDir) {
		return key, errors.New("invalid settings directory")
	}
	if s.cfg.Server.StandbySync {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		db, e := s.db(ctx)
		if e != nil {
			return key, e
		}
		_, e = db.Get(ctx, "standby", "metrics-"+slot, &key)
		if e != nil {
			return metricsCredential{}, e
		}
		return key, nil
	}
	return s.localMetricKey(slot)
}
func (s *Server) localMetricKey(slot string) (metricsCredential, error) {
	var key metricsCredential
	raw, err := os.ReadFile(s.slotPath(slot))
	if errors.Is(err, os.ErrNotExist) {
		return key, nil
	}
	if err != nil {
		return key, err
	}
	if json.Unmarshal(raw, &key) != nil || key.ID == "" || len(key.Digest) != 64 {
		return metricsCredential{}, errors.New("invalid metrics credential")
	}
	return key, nil
}

func metricsDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Server) authorizeMetrics(r *http.Request) (string, bool) {
	return s.authorizeScrape(r, false)
}

// Only the dedicated metrics listener may opt into cleartext for issued tokens.
func (s *Server) authorizeScrape(r *http.Request, dedicated bool) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 32 {
		return "", false
	}
	if secureEqual(token, os.Getenv(s.cfg.Server.MetricsTokenEnv)) {
		return "", true
	}
	if (r.TLS == nil && !dedicated) || len(token) != 64 {
		return "", false
	}
	slot := "prometheus"
	if r.URL.Query().Get("format") == "json" {
		slot = "zabbix"
	}
	digest := metricsDigest(token)
	for _, name := range []string{slot, ""} {
		key, err := s.metricsKey(name)
		if err != nil || !secureEqual(key.Digest, digest) || !key.Expires.IsZero() && !time.Now().Before(key.Expires) {
			continue
		}
		return key.ID, true
	}
	return "", false
}

func (s *Server) integrations(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	origin := s.cfg.Server.PublicURL
	if origin == "" {
		origin = "https://" + r.Host
	}
	host, _ := monitoring.Target(origin)
	if host != "" {
		origin = "https://" + host
	} else {
		origin = ""
	}
	slot := r.URL.Query().Get("slot")
	if !allowedSlot(slot) {
		http.NotFound(w, r)
		return
	}
	key, err := s.metricsKey(slot)
	expires := "без срока"
	if !key.Expires.IsZero() {
		expires = key.Expires.UTC().Format("02.01.2006 15:04 UTC")
		if !time.Now().Before(key.Expires) {
			expires += " · истёк"
		}
	}
	usage := []string{}
	if key.ID != "" {
		if db, e := s.db(r.Context()); e == nil {
			if rows, e := records(r.Context(), db, "metricUse", 500); e == nil {
				for _, row := range rows {
					var v metricUse
					if json.Unmarshal(row.Data, &v) == nil && v.ID == key.ID {
						usage = append(usage, fmt.Sprintf("%s · %s · %s", row.At.UTC().Format("02.01 15:04 UTC"), v.Format, v.Peer))
						if len(usage) == 10 {
							break
						}
					}
				}
			}
		}
	}
	data := struct {
		Origin, ID, Slot, Expires, HTTPListen string
		Usage                                 []string
		Zabbix, Grafana                       bool
		Enabled, TLS, Env, KeyError           bool
	}{origin, key.ID, slot, expires, s.cfg.Server.MetricsHTTPListen, usage, os.Getenv("SAMBAADM_ZABBIX_API") != "", os.Getenv("SAMBAADM_GRAFANA_API") != "", s.cfg.Server.Metrics, r.TLS != nil, len(os.Getenv(s.cfg.Server.MetricsTokenEnv)) >= 32, err != nil}
	s.render(w, "settings/integrations.html", s.page(r, "Интеграции", data))
}

func (s *Server) integrationDownload(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	name := chi.URLParam(r, "name")
	content, err := monitoring.DownloadForListener(name, r.URL.Query().Get("origin"), s.cfg.Server.MetricsHTTPListen != "", s.cfg.Server.PublicURL)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if name == "grafana-alerts.json" {
		if uid := os.Getenv("SAMBAADM_GRAFANA_DATASOURCE"); datasourceID.MatchString(uid) {
			content = strings.ReplaceAll(content, `"datasourceUid": "prometheus"`, `"datasourceUid": "`+uid+`"`)
			content = strings.ReplaceAll(content, `"uid": "prometheus"`, `"uid": "`+uid+`"`)
		}
	}
	if strings.HasSuffix(name, ".yml") {
		w.Header().Set("Content-Type", "application/yaml")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	_, _ = w.Write([]byte(content))
}

func (s *Server) integrationToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	fail := func(status int, msg string) {
		writeJSON(w, status, map[string]string{"error": msg})
	}
	if r.TLS == nil {
		fail(403, "Откройте панель по HTTPS.")
		return
	}
	action := r.PostFormValue("action")
	if action != "generate" && action != "rotate" && action != "revoke" {
		fail(400, "Выберите действие с токеном.")
		return
	}
	if !s.cfg.Server.Metrics && action != "revoke" {
		fail(409, "Включите server.metrics и перезапустите sambaadm.")
		return
	}
	s.metricsTokenMu.Lock()
	defer s.metricsTokenMu.Unlock()
	slot := r.PostFormValue("slot")
	if !allowedSlot(slot) {
		fail(400, "Неизвестный тип токена")
		return
	}
	days := 90
	if v := r.PostFormValue("days"); v != "" && action != "revoke" {
		days, _ = strconv.Atoi(v)
		if days < 1 || days > 365 {
			fail(400, "Срок от 1 до 365 дней")
			return
		}
	}
	key, err := s.metricsKey(slot)
	if err != nil {
		fail(500, "Ошибка чтения токена. Проверьте server.settings_dir.")
		return
	}
	if key.ID != r.PostFormValue("id") || (action == "generate") != (key.ID == "") {
		fail(409, "Токен уже изменён. Обновите страницу.")
		return
	}
	var token string
	if action == "revoke" {
		if !s.cfg.Server.StandbySync {
			err = os.Remove(s.slotPath(slot))
		}
		key = metricsCredential{}
	} else {
		var secret [32]byte
		rand.Read(secret[:])
		token = hex.EncodeToString(secret[:])
		key = metricsCredential{ID: rand.Text(), Digest: metricsDigest(token), Expires: time.Now().UTC().AddDate(0, 0, days)}
		if !s.cfg.Server.StandbySync {
			err = saveHAJSON(s.slotPath(slot), key)
		}
	}
	if s.cfg.Server.StandbySync {
		db, e := s.db(r.Context())
		err = e
		if e == nil {
			_, err = db.Put(r.Context(), "standby", "metrics-"+slot, "*", time.Now(), key)
		}
	}
	if err != nil {
		fail(500, "Проверьте права на server.settings_dir и обновите страницу.")
		return
	}
	if s.audit != nil {
		s.audit.Success(sessionFrom(r).Username, "metrics.token."+action, "metrics/domain/"+slot, auditPeer(r))
	}
	writeJSON(w, 200, map[string]string{"token": token, "id": key.ID, "expires": key.Expires.Format("02.01.2006 15:04 UTC")})
}
