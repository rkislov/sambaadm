package web

import (
	"net/http"
	"net/url"

	"sambaadm/internal/auth"
	"sambaadm/internal/i18n"
	"sambaadm/internal/service"
)

const lapsPath = "/computers/laps"

type lapsPageContent struct {
	Name          string
	SchemaChecked bool
	Modes         []service.LAPSMode
	Computer      *service.LAPSComputer
}

func (s *Server) handleLAPS(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	pd := s.page(r, "laps.title", nil)
	content := lapsPageContent{Name: r.URL.Query().Get("computer")}
	client := service.NewLAPSService(s.ldap, s.audit)
	ctx := r.Context()
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("confirm") != "true" || r.PostForm.Get("revision") == "" {
			http.Error(w, i18n.T(pd.Lang, "laps.confirm"), http.StatusBadRequest)
			return
		}
		content.Name = r.PostForm.Get("computer")
		if err := client.RequestRotation(ctx, content.Name, r.PostForm.Get("mode"), r.PostForm.Get("revision"), pd.User, auditPeer(r)); err != nil {
			pd.Error = err.Error()
			status = http.StatusConflict
		} else {
			values := url.Values{"computer": {content.Name}, "requested": {"1"}}
			http.Redirect(w, r, lapsPath+"?"+values.Encode(), http.StatusSeeOther)
			return
		}
	}
	modes, err := client.Schema(ctx)
	if err != nil {
		if pd.Error == "" {
			pd.Error = err.Error()
			status = http.StatusBadGateway
		}
	} else {
		content.SchemaChecked = true
		content.Modes = modes
		if content.Name != "" && len(modes) > 0 {
			content.Computer, err = client.Computer(ctx, content.Name, modes)
			if err != nil && pd.Error == "" {
				pd.Error = err.Error()
				status = http.StatusBadRequest
			}
		}
	}
	if status == http.StatusOK && r.URL.Query().Get("requested") == "1" {
		pd.Flash = i18n.T(pd.Lang, "laps.requested")
	}
	pd.Content = content
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	s.render(w, "computers/laps.html", pd)
}
