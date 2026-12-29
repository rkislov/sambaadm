package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sambaadm/internal/agent"
	ldapproto "sambaadm/internal/ldap"

	"sambaadm/internal/auth"
)

type ctxKey int

const sessionKey ctxKey = 1

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.sessions.FromRequest(r)
		if !ok {
			if isAPI(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if sess.Role == auth.RolePortal {
			if !(s.cfg.Auth.ControlRoles && roleSection(r.URL.Path) != "") {
				switch r.URL.Path {
				case "/":
					http.Redirect(w, r, "/me", http.StatusSeeOther)
					return
				case "/me", "/logout", "/api/v1/me", "/api/v1/me/access", "/api/v1/me/photo", "/api/v1/me/password", "/api/v1/me/history", "/api/v1/me/location":
				default:
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "self-service only"})
					return
				}
			}
		}
		ctx := context.WithValue(r.Context(), sessionKey, sess)
		ctx = ldapproto.WithLegacyCN(ctx, sess.AllowLegacyCN)
		ctx = ldapproto.WithInsecureTLS(ctx, sess.SkipLDAPVerify)
		if s.sessions.HasHelperCredentials(sess.ID) {
			id := sess.ID
			ctx = agent.WithCredentials(ctx, func() (agent.Credentials, error) {
				username, password, ok := s.sessions.HelperCredentials(id)
				if !ok {
					return agent.Credentials{}, fmt.Errorf("session credentials expired; sign in again")
				}
				return agent.Credentials{Username: username, Password: password}, nil
			})
		} else if sess.AuthMethod == "kerberos" && sess.Role != auth.RolePortal {
			// SSO has no user password to delegate. SYSVOL uses the same explicit
			// service identity as LDAP, forwarded only in signed sysvol requests.
			ctx = agent.WithCredentials(ctx, func() (agent.Credentials, error) {
				credentials := agent.Credentials{Username: s.cfg.LDAP.Bind.User, Password: s.cfg.BindPassword()}
				if !credentials.Valid() {
					return agent.Credentials{}, fmt.Errorf("для SYSVOL при SSO настройте служебную учётную запись LDAP")
				}
				return credentials, nil
			})
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func sessionFrom(r *http.Request) *auth.Session {
	sess, _ := r.Context().Value(sessionKey).(*auth.Session)
	return sess
}

func isAPI(r *http.Request) bool {
	return len(r.URL.Path) >= 4 && r.URL.Path[:4] == "/api"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
