package web

import (
	"log/slog"
	"net/http"
	"strings"

	"sambaadm/internal/auth"
	"sambaadm/internal/i18n"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/service"
)

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.FromRequest(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	lang := langFrom(r)
	allowLegacy, _ := s.cfg.LDAP.LegacyCNAllowed()
	s.render(w, "login.html", pageData{TOTPEnabled: s.cfg.Auth.TOTPEnv != "", SSOEnabled: s.kerberos != nil, SSOAuto: s.kerberos != nil && r.URL.Query().Get("manual") != "1", HelperSession: true, LegacyCN: allowLegacy,
		Title: i18n.T(lang, "login.title"),
		Lang:  lang,
	})
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	lang := langFrom(r)
	loginPage := func(errKey string, extra string) {
		msg := i18n.T(lang, errKey)
		if extra != "" {
			msg = msg + ": " + extra
		}
		s.render(w, "login.html", pageData{TOTPEnabled: s.cfg.Auth.TOTPEnv != "", SSOEnabled: s.kerberos != nil, HelperSession: r.FormValue("helper_auth") == "session", LegacyCN: r.FormValue("ldap_legacy_cn") == "allow", SkipLDAPVerify: r.FormValue("ldap_skip_verify") == "allow",
			Title: i18n.T(lang, "login.title"),
			Lang:  lang,
			Error: msg,
		})
	}

	if err := r.ParseForm(); err != nil {
		s.auditSignIn(r, "", "login.form", "", "failure")
		loginPage("login.error.form", "")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || password == "" {
		s.auditSignIn(r, username, "login.empty", "", "failure")
		loginPage("login.error.empty", "")
		return
	}

	loginContext := r.Context()
	allowLegacy := r.FormValue("ldap_legacy_cn") == "allow"
	loginContext = ldapproto.WithLegacyCN(loginContext, allowLegacy)
	skipVerify := r.FormValue("ldap_skip_verify") == "allow"
	if (s.cfg.Auth.ControlRoles || s.cfg.Auth.DualFleet || s.cfg.Auth.PortalOnly || s.cfg.Auth.TOTPEnv != "" || len(s.cfg.Auth.AccessGroups) > 0 || len(s.cfg.Auth.Delegations) > 0 || len(s.cfg.Auth.Roles.Observers) > 0 || len(s.cfg.Server.Workstations) > 0) && (skipVerify || r.TLS == nil) {
		loginPage("login.error.auth", "Требуется HTTPS и проверка LDAP")
		return
	}
	loginContext = ldapproto.WithInsecureTLS(loginContext, skipVerify)
	loginLDAP := ldapproto.NewClient(s.cfg.LDAP)
	defer loginLDAP.Close()
	if err := loginLDAP.Connect(loginContext); err != nil {
		s.auditSignIn(r, username, "login.ldap", "", "failure")
		loginPage("login.error.ldap", err.Error())
		return
	}
	if err := loginLDAP.BindSimple(loginContext, username, password); err != nil {
		s.auditSignIn(r, username, "login", "", "failure")
		loginPage("login.error.auth", "")
		return
	}

	dn, role, guid, err := s.resolveLoginIdentity(loginContext, loginLDAP, username)

	if err != nil || dn == "" {
		slog.Warn("login identity lookup failed", "user", username, "err", err)
		s.auditSignIn(r, username, "login.identity", "", "failure")
		loginPage("login.error.identity", "")
		return
	}
	if !s.secondFactor(r.Context(), guid, role, r.PostForm.Get("otp"), false) {
		s.auditSignIn(r, username, "login.totp", role, "failure")
		loginPage("login.error.auth", "Проверьте одноразовый код или обратитесь к администратору")
		return
	}
	// Ensure operations are bound to their own configured service identity.
	// A failed service bind must never leave a browser identity on that connection.
	if err := s.ldap.Connect(loginContext); err != nil {
		slog.Warn("LDAP service connection failed", "err", err)
		s.auditSignIn(r, username, "login.service", "", "failure")
		loginPage("login.error.service", "")
		return
	}

	sess, err := s.sessions.Create(username, dn, role)
	if err != nil {
		s.auditSignIn(r, username, "login.session", role, "failure")
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	sess.ObjectGUID = guid
	sess.AllowLegacyCN = allowLegacy
	sess.SkipLDAPVerify = skipVerify
	if role != auth.RolePortal && r.FormValue("helper_auth") == "session" {
		if err := s.sessions.RememberHelperPassword(sess.ID, password); err != nil {
			s.sessions.Delete(sess.ID)
			s.auditSignIn(r, username, "login.session", role, "failure")
			http.Error(w, "session credential storage failed", http.StatusInternalServerError)
			return
		}
	}
	r.PostForm.Del("password")
	r.Form.Del("password")
	secure := s.cfg.Server.TLS.Cert != ""
	s.sessions.SetCookie(w, sess, secure)
	s.auditSignIn(r, username, "login", role, "success")
	if skipVerify {
		s.auditSignIn(r, username, "login.ldap-insecure", role, "success")
	}
	if allowLegacy {
		s.auditSignIn(r, username, "login.legacy-cn", role, "success")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.sessions.FromRequest(r); ok {
		s.sessions.Delete(sess.ID)
		s.auditSignIn(r, sess.Username, "logout", sess.Role, "success")
	}
	s.sessions.ClearCookie(w)
	target := "/login"
	if s.kerberos != nil {
		target += "?manual=1"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "dashboard.title", map[string]any{
		"LDAP": s.cfg.LDAP.URI,
		"Base": s.cfg.LDAP.BaseDN,
	})
	s.render(w, "dashboard.html", pd)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.users", nil)
	users, err := s.svcs.Users.List(r.Context(), "", r.URL.Query().Get("q"))
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "users/list.html", pd)
		return
	}
	pd.Content = users
	s.render(w, "users/list.html", pd)
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.groups", nil)
	groups, err := s.svcs.Groups.List(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "groups/list.html", pd)
		return
	}
	pd.Content = groups
	s.render(w, "groups/list.html", pd)
}

func (s *Server) handleDomainPage(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.domain", nil)
	info, err := s.svcs.Domain.Info(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "domain/info.html", pd)
		return
	}
	fsmo, _ := s.svcs.Domain.FSMOShow(r.Context())
	lvl, _ := s.svcs.Domain.LevelShow(r.Context())
	pd.Content = map[string]any{"Info": info, "FSMO": fsmo, "Level": lvl}
	s.render(w, "domain/info.html", pd)
}

func (s *Server) handleTrusts(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.trusts", nil)
	trusts, err := s.svcs.Trusts.List(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "trusts/list.html", pd)
		return
	}
	pd.Content = trusts
	s.render(w, "trusts/list.html", pd)
}

func (s *Server) handleRepl(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.repl", nil)
	st, err := s.svcs.Repl.Status(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "repl/status.html", pd)
		return
	}
	pd.Content = st
	s.render(w, "repl/status.html", pd)
}

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.sites", nil)
	sites, err := s.svcs.Sites.List(r.Context())
	subnets, _ := s.svcs.Subnets.List(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "sites/list.html", pd)
		return
	}
	pd.Content = map[string]any{"Sites": sites, "Subnets": subnets}
	s.render(w, "sites/list.html", pd)
}

func (s *Server) handleComputers(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.computers", nil)
	computers, err := s.svcs.Computers.List(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "computers/list.html", pd)
		return
	}
	pd.Content = computers
	s.render(w, "computers/list.html", pd)
}

func (s *Server) handleOU(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.ou", nil)
	ous, err := s.svcs.OU.List(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "ou/list.html", pd)
		return
	}
	pd.Content = ous
	s.render(w, "ou/list.html", pd)
}

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.dns", nil)
	zones, err := s.svcs.DNS.ListZones(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "dns/list.html", pd)
		return
	}
	pd.Content = zones
	s.render(w, "dns/list.html", pd)
}

func (s *Server) handleGPO(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.gpo", nil)
	gpos, err := s.svcs.GPO.List(r.Context())
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "gpo/list.html", pd)
		return
	}
	pd.Content = gpos
	s.render(w, "gpo/list.html", pd)
}

func (s *Server) handleUserCreateForm(w http.ResponseWriter, r *http.Request) {
	pd := s.page(r, "nav.users", nil)
	s.render(w, "users/create.html", pd)
}

func (s *Server) handleUserCreatePost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	pd := s.page(r, "nav.users", nil)
	if !auth.CanAdmin(sess.Role) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		pd.Error = i18n.T(pd.Lang, "login.error.form")
		s.render(w, "users/create.html", pd)
		return
	}
	_, err := s.svcs.Users.Create(r.Context(), service.CreateUserInput{
		Login:       r.FormValue("login"),
		Password:    r.FormValue("password"),
		DisplayName: r.FormValue("display"),
		OU:          r.FormValue("ou"),
		Mail:        r.FormValue("mail"),
		Enabled:     r.FormValue("enabled") == "on" || r.FormValue("enabled") == "1",
	}, sess.Username, r.RemoteAddr)
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "users/create.html", pd)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !auth.CanAdmin(sessionFrom(r).Role) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	content := map[string]any{
		"Path":    s.audit.Path(),
		"Logging": s.cfg.Logging,
	}
	pd := s.page(r, "audit.title", content)
	events, err := s.audit.Recent(200)
	if err != nil {
		pd.Error = err.Error()
		s.render(w, "audit/list.html", pd)
		return
	}
	// Newest first for UI.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	content["Events"] = events
	s.render(w, "audit/list.html", pd)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	enabled := false
	var err error
	if auth.CanAdmin(sessionFrom(r).Role) {
		enabled, err = s.cfg.GPO.EffectiveEditorEnabled()
	}
	pd := s.page(r, "settings.title", map[string]any{
		"Lang": langFrom(r), "EditorEnabled": enabled,
	})
	if err != nil {
		pd.Error = "Не удалось прочитать настройку редактора GPO: " + err.Error()
	}
	if r.URL.Query().Get("gpo-editor") == "saved" {
		pd.Flash = "Настройка редактора GPO сохранена. Моделирование доступно независимо от неё."
	}
	s.render(w, "settings/index.html", pd)
}

func (s *Server) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	lang := i18n.Normalize(r.FormValue("lang"))
	secure := s.cfg.Server.TLS.Cert != ""
	setLangCookie(w, lang, secure)
	if sess := sessionFrom(r); sess != nil {
		s.audit.Success(sess.Username, "settings.lang", string(lang), r.RemoteAddr)
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
