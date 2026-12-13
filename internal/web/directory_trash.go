package web

import (
	"net/http"
	"strings"

	"sambaadm/internal/auth"
	"sambaadm/internal/i18n"
	"sambaadm/internal/service"
)

type directoryTrashPage struct {
	Objects []service.DeletedDirectoryObject
	Plan    *service.DirectoryTrashPlan
	Query   string
}

func (s *Server) handleDirectoryTrash(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	pd := s.page(r, "nav.directoryTrash", nil)
	client := service.NewDirectoryTrash(s.ldap, s.audit)
	content := directoryTrashPage{Query: strings.TrimSpace(r.URL.Query().Get("q"))}
	ctx := r.Context()
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("confirm") != "true" || r.PostForm.Get("revision") == "" {
			http.Error(w, i18n.T(pd.Lang, "trash.confirm"), http.StatusBadRequest)
			return
		}
		if err := client.Restore(ctx, r.PostForm.Get("guid"), r.PostForm.Get("revision"), pd.User, auditPeer(r)); err != nil {
			pd.Error = err.Error()
			status = http.StatusConflict
		} else {
			http.Redirect(w, r, "/directory/trash?restored=1", http.StatusSeeOther)
			return
		}
	}
	if status == http.StatusOK && r.URL.Query().Get("restored") == "1" {
		pd.Flash = i18n.T(pd.Lang, "trash.restored")
	}
	if guid := r.URL.Query().Get("guid"); r.Method == http.MethodGet && guid != "" {
		plan, err := client.Preview(ctx, guid)
		if err != nil {
			pd.Error = err.Error()
			status = http.StatusBadRequest
		} else {
			content.Plan = plan
		}
	}

	objects, err := client.List(ctx)
	if err != nil {
		if pd.Error == "" {
			pd.Error = err.Error()
			status = http.StatusBadGateway
		}
	} else {
		query := strings.ToLower(content.Query)
		for _, object := range objects {
			if strings.Contains(strings.ToLower(object.Name+" "+object.Class+" "+object.Parent), query) {
				content.Objects = append(content.Objects, object)
			}
		}
	}
	pd.Content = content
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	s.render(w, "directory/trash.html", pd)
}
