package web

import (
	"net/http"
	"strconv"

	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func (s *Server) handleUserSecurityDashboard(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanRead) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	pd := s.page(r, "nav.users", nil)
	s.render(w, "users/security.html", pd)
}

func (s *Server) handleAPIUserSecurityDashboard(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanRead) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	days := 14
	if raw := r.URL.Query().Get("days"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 365 {
			writeJSON(w, 400, map[string]string{"error": "Укажите срок от 1 до 365 дней"})
			return
		}
		days = value
	}
	if s.svcs == nil || s.svcs.Users == nil {
		writeJSON(w, 503, map[string]string{"error": "Каталог пользователей недоступен"})
		return
	}
	var report *service.UserSecurityDashboard
	var err error
	if r.URL.Query().Get("scope") == "domain" {
		inactive, e := strconv.Atoi(r.URL.Query().Get("inactive"))
		if r.URL.Query().Get("inactive") == "" {
			inactive = 90
			e = nil
		}
		if e != nil || inactive < 1 || inactive > 3650 {
			writeJSON(w, 400, map[string]string{"error": "Укажите срок неактивности от 1 до 3650 дней"})
			return
		}
		report, err = s.svcs.Users.DomainSecurity(r.Context(), s.loginController(), days, inactive, auth.CanAdmin(sessionFrom(r).Role))
	} else {
		report, err = s.svcs.Users.SecurityDashboard(r.Context(), s.loginController(), days)
	}
	if err != nil {
		upstreamError(w, err)
		return
	}
	writeJSON(w, 200, report)
}
