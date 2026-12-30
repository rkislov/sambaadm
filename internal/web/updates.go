package web

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"sambaadm/internal/auth"
	"sambaadm/internal/updates"
)

type updatePage struct {
	Fingerprint                string
	Offline                    bool
	Scheduled                  bool
	NodeError                  string
	Nodes                      []helperUpdateRow
	History                    []updateHistory
	Current, Error, Status     string
	Latest                     updates.Release
	Newer, Install, Enrollment bool
	Missing                    []string
}

func (s *Server) onlineUpdates(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "POST" {
		action := r.PostFormValue("action")
		target := r.PostFormValue("target")
		var err error
		switch action {
		case "schedule":
			if target != "on" && target != "off" {
				http.Error(w, "Некорректное расписание", 400)
				return
			}
			err = s.setScheduled(target == "on")
		case "install":
			if r.PostFormValue("confirm") != "yes" || !(updates.Release{Tag: target}).Newer(updates.Current()) {
				http.Error(w, "Проверьте версию и подтвердите установку", 400)
				return
			}
			s.helperInstallMu.Lock()
			running := s.helperInstallActive || s.panelUpdating
			if !running {
				s.panelUpdating = true
			}
			s.helperInstallMu.Unlock()
			if running {
				http.Error(w, "Дождитесь завершения установки helper", 409)
				return
			}
			err = s.requestInstall(target)
			if err != nil {
				s.finishPanelUpdate()
			}
		case "helper":
			if target != "x86_64" && target != "aarch64" {
				http.Error(w, "Недопустимая архитектура", 400)
				return
			}
			err = s.fetchHelper(r, target)
		default:
			http.Error(w, "Неизвестная операция", 400)
			return
		}
		if err != nil {
			if s.audit != nil {
				s.audit.Failure(sessionFrom(r).Username, "updates."+action, target, r.RemoteAddr, err)
			}
			http.Error(w, err.Error(), 502)
			return
		}
		if s.audit != nil {
			s.audit.Success(sessionFrom(r).Username, "updates."+action, target, r.RemoteAddr)
		}
		http.Redirect(w, r, "/settings/updates", 303)
		return
	}
	data := updatePage{Fingerprint: updates.Fingerprint(), Offline: updates.Offline(), Current: updates.Current(), Enrollment: s.cfg.Server.EnrollmentDir != ""}
	if status, err := os.ReadFile(updates.Status); err == nil {
		data.Status = string(status)
	}
	data.Scheduled = s.scheduled()
	data.History = s.recentUpdates()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	s.helperOverview(ctx, &data)
	latest, err := s.checkRelease(r.Context())
	if err != nil {
		data.Error = err.Error()
	} else {
		data.Latest = latest
		data.Newer = latest.Newer(data.Current)
		var rpmErr error
		if data.Newer {
			checkCtx, stop := context.WithTimeout(r.Context(), 15*time.Second)
			defer stop()
			rpmErr = latest.Preflight(checkCtx)
			if rpmErr != nil {
				data.Error = "Проверка RPM и подписи не пройдена. " + rpmErr.Error()
			}
		}
		socket, sockErr := os.Stat(updates.Socket)
		data.Install = data.Newer && rpmErr == nil && sockErr == nil && socket.Mode()&os.ModeSocket != 0
	}
	for _, arch := range []string{"x86_64", "aarch64"} {
		if _, err := s.helperPackage(arch); err != nil {
			data.Missing = append(data.Missing, arch)
		}
	}
	s.render(w, "settings/updates.html", s.page(r, "nav.settings", data))
}
func (s *Server) finishPanelUpdate() {
	s.helperInstallMu.Lock()
	s.panelUpdating = false
	s.helperInstallMu.Unlock()
}
func (s *Server) requestInstall(tag string) error {
	c, err := net.DialTimeout("unix", updates.Socket, 3*time.Second)
	if err != nil {
		return fmt.Errorf("служба обновлений недоступна")
	}
	accepted := false
	defer func() {
		if !accepted {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = c.Write([]byte(tag)); err != nil {
		return err
	}
	if err = c.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || reply != "OK\n" {
		return fmt.Errorf("служба не подтвердила запрос, проверьте состояние обновления")
	}
	// The socket closes when the independent RPM worker exits. Keep helper
	// deployments blocked until then, even if the administrator closes the tab.
	accepted = true
	go func() {
		defer c.Close()
		defer s.finishPanelUpdate()
		c.SetReadDeadline(time.Now().Add(20 * time.Minute))
		var b [1]byte
		_, _ = c.Read(b[:])
	}()
	return nil
}
func (s *Server) fetchHelper(r *http.Request, arch string) error {
	if _, err := s.installDir(); err != nil {
		return err
	}
	if _, err := s.helperPackage(arch); err == nil {
		return nil
	}
	release, err := updates.Check(r.Context(), updates.Current())
	if err != nil {
		return err
	}
	dir := filepath.Join(s.cfg.Server.EnrollmentDir, "packages")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return release.Download(r.Context(), dir, true, arch)
}

func (s *Server) uploadMirror(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !updates.Offline() || r.TLS == nil || sessionFrom(r).SkipLDAPVerify || r.Header.Get("Content-Type") != "application/octet-stream" || r.ContentLength > updates.OfflineLimit {
		writeJSON(w, 400, map[string]string{"error": "Требуется HTTPS и включённое локальное зеркало"})
		return
	}
	if !s.helperInstallMu.TryLock() {
		writeJSON(w, 409, map[string]string{"error": "Дождитесь завершения операции"})
		return
	}
	defer s.helperInstallMu.Unlock()
	if s.panelUpdating || s.helperInstallActive {
		writeJSON(w, 409, map[string]string{"error": "Выполняется обновление"})
		return
	}
	release, err := updates.ImportOffline(http.MaxBytesReader(w, r.Body, updates.OfflineLimit))
	if err != nil {
		if s.audit != nil {
			s.audit.Failure(sessionFrom(r).Username, "updates.mirror", "", auditPeer(r), err)
		}
		writeJSON(w, 400, map[string]string{"error": "Проверьте подпись, содержимое архива и наличие этой версии в зеркале"})
		return
	}
	if s.audit != nil {
		s.audit.Success(sessionFrom(r).Username, "updates.mirror", release.Tag, auditPeer(r))
	}
	writeJSON(w, 200, map[string]string{"tag": release.Tag})
}
