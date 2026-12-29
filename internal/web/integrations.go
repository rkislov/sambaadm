package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"sambaadm/deploy/monitoring"
	"sambaadm/internal/auth"
)

type metricsCredential struct {
	ID     string
	Digest string
}

func (s *Server) metricsKeyPath() string {
	return filepath.Join(s.cfg.Server.SettingsDir, "metrics-token.json")
}

func (s *Server) metricsKey() (metricsCredential, error) {
	var key metricsCredential
	if !filepath.IsAbs(s.cfg.Server.SettingsDir) {
		return key, errors.New("invalid settings directory")
	}
	raw, err := os.ReadFile(s.metricsKeyPath())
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

func (s *Server) authorizeMetrics(r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 32 {
		return false
	}
	if secureEqual(token, os.Getenv(s.cfg.Server.MetricsTokenEnv)) {
		return true
	}
	if r.TLS == nil || len(token) != 64 {
		return false
	}
	key, err := s.metricsKey()
	return err == nil && secureEqual(key.Digest, metricsDigest(token))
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
	key, err := s.metricsKey()
	data := struct {
		Origin, ID                  string
		Enabled, TLS, Env, KeyError bool
	}{origin, key.ID, s.cfg.Server.Metrics, r.TLS != nil, len(os.Getenv(s.cfg.Server.MetricsTokenEnv)) >= 32, err != nil}
	s.render(w, "settings/integrations.html", s.page(r, "Интеграции", data))
}

func (s *Server) integrationDownload(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	name := chi.URLParam(r, "name")
	content, err := monitoring.Download(name, r.URL.Query().Get("origin"))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if name == "prometheus.yml" {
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
	key, err := s.metricsKey()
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
		err = os.Remove(s.metricsKeyPath())
		key = metricsCredential{}
	} else {
		var secret [32]byte
		rand.Read(secret[:])
		token = hex.EncodeToString(secret[:])
		key = metricsCredential{ID: rand.Text(), Digest: metricsDigest(token)}
		err = saveHAJSON(s.metricsKeyPath(), key)
	}
	if err != nil {
		fail(500, "Проверьте права на server.settings_dir и обновите страницу.")
		return
	}
	if s.audit != nil {
		s.audit.Success(sessionFrom(r).Username, "metrics.token."+action, "metrics/domain", auditPeer(r))
	}
	writeJSON(w, 200, map[string]string{"token": token, "id": key.ID})
}
