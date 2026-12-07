package web

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"sambaadm/internal/auth"
	"sambaadm/internal/service"
)

func (s *Server) dfsrPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanRead) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "shares/dfsr.html", s.page(r, "DFS-R", map[string]any{"Nodes": s.timePageNodes()}))
}
func (s *Server) handleDFSR(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanRead) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	op := chi.URLParam(r, "operation")
	if !service.DFSROperationAllowed(op) || (r.Method == "GET" && op != "inspect") || (r.Method == "POST" && op == "inspect") {
		writeJSON(w, 405, map[string]string{"error": "недопустимая операция DFS-R"})
		return
	}
	if op != "inspect" && !requireRole(w, r, auth.CanAdmin) {
		return
	}
	var input service.DFSRInput
	if r.Method == "POST" {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&input) != nil || d.Decode(&struct{}{}) != io.EOF {
			writeJSON(w, 400, map[string]string{"error": "неверные параметры DFS-R"})
			return
		}
		if !input.Confirm {
			writeJSON(w, 400, map[string]string{"error": "нужно подтверждение"})
			return
		}
		if op == "configure" {
			if e := input.Validate(); e != nil {
				writeJSON(w, 400, map[string]string{"error": e.Error()})
				return
			}
		}
	}
	if s.svcs == nil {
		writeJSON(w, 409, map[string]string{"error": "helper недоступен"})
		return
	}
	node := r.URL.Query().Get("node")
	session := sessionFrom(r)
	var out json.RawMessage
	err := service.DFSRCall(r.Context(), s.svcs.Helpers, node, op, input, session.Username, r.RemoteAddr, &out)
	if op != "inspect" && s.audit != nil {
		if err != nil {
			s.audit.Failure(session.Username, "dfsr."+op, node, r.RemoteAddr, err)
		} else {
			s.audit.Success(session.Username, "dfsr."+op, node, r.RemoteAddr)
		}
	}
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}
