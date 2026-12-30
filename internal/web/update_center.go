package web

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/updates"
)

type releaseMonitor struct {
	mu        sync.Mutex
	available string
}

func (s *Server) schedulePath() string {
	return filepath.Join(s.cfg.Server.SettingsDir, "check-updates.enabled")
}
func (s *Server) scheduled() bool {
	if !filepath.IsAbs(s.cfg.Server.SettingsDir) {
		return false
	}
	_, err := os.Stat(s.schedulePath())
	return err == nil
}
func (s *Server) setScheduled(enabled bool) error {
	if !filepath.IsAbs(s.cfg.Server.SettingsDir) {
		return fmt.Errorf("укажите server.settings_dir")
	}
	s.release.mu.Lock()
	defer s.release.mu.Unlock()
	if s.cfg.Server.StandbySync {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		db, err := s.db(ctx)
		if err != nil {
			return err
		}
		if _, err = db.Put(ctx, "standby", "checkUpdates", "*", time.Now(), enabled); err != nil {
			return err
		}
	}
	if !enabled {
		s.release.available = ""
	}
	return setUpdateFlag(s.cfg.Server.SettingsDir, enabled)
}
func setUpdateFlag(dir string, enabled bool) error {
	path := filepath.Join(dir, "check-updates.enabled")
	if !enabled {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func (s *Server) checkRelease(ctx context.Context) (updates.Release, error) {
	latest, err := updates.Check(ctx, "")
	if err == nil {
		s.release.mu.Lock()
		defer s.release.mu.Unlock()
		s.release.available = ""
		if latest.Newer(updates.Current()) && s.scheduled() {
			s.release.available = latest.Tag
		}
	}
	return latest, err
}

func (s *Server) MonitorUpdates(ctx context.Context) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		if s.scheduled() {
			_, _ = s.checkRelease(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type helperHealth struct{ Node, Version, Arch string }

func readHelperHealth(ctx context.Context, client *agent.Client, node string) (helperHealth, error) {
	var h helperHealth
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := client.Call(ctx, node, "health", struct{}{}, &h); err != nil {
		return h, err
	}
	if !strings.EqualFold(h.Node, node) {
		return h, fmt.Errorf("ответ другого узла")
	}
	return h, nil
}

type helperUpdateRow struct {
	Node, Role, Version, Arch, State string
	Selectable                       bool
}

func helperVersionState(raw, current string) (string, bool) {
	if !updates.Stable(current) {
		return "Нужна релизная панель", false
	}
	if raw == "" {
		return "Версия уточняется по SSH", true
	}
	tag := "v" + strings.TrimPrefix(raw, "v")
	switch {
	case tag == current:
		return "Актуальная версия", false
	case (updates.Release{Tag: current}).Newer(tag):
		return "Доступно обновление", true
	case (updates.Release{Tag: tag}).Newer(current):
		return "Новее панели", false
	default:
		return "Нестандартная сборка", false
	}
}

func (s *Server) helperOverview(ctx context.Context, p *updatePage) {
	if s.svcs == nil || s.svcs.Helpers == nil {
		return
	}
	cfg, err := s.svcs.Helpers.Configuration()
	if err != nil {
		p.NodeError = "Не удалось прочитать список helper"
		return
	}
	roles := map[string]string{}
	if s.svcs.Sites != nil {
		dcs, err := s.svcs.Sites.Controllers(ctx)
		if err != nil {
			p.NodeError = "Роли контроллеров недоступны"
		}
		for _, dc := range dcs {
			role := "RWDC"
			if dc.RODC {
				role = "RODC"
			}
			roles[strings.ToLower(dc.DNS)] = role
		}
	}
	for _, node := range cfg.Nodes {
		name := strings.ToLower(node.Name)
		role := roles[name]
		if node.Workstation {
			role = "Рабочая станция"
		}
		if role == "" {
			role = "Сервер"
		}
		p.Nodes = append(p.Nodes, helperUpdateRow{Node: name, Role: role, State: "Нет связи"})
	}
	sort.Slice(p.Nodes, func(i, j int) bool { return p.Nodes[i].Node < p.Nodes[j].Node })
	probeNodes(len(p.Nodes), func(i int) {
		row := &p.Nodes[i]
		h, err := readHelperHealth(ctx, s.svcs.Helpers, row.Node)
		if err != nil {
			return
		}
		row.Version = h.Version
		row.Arch = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[h.Arch]
		row.State, row.Selectable = helperVersionState(h.Version, p.Current)
		row.Selectable = row.Selectable && p.Enrollment
		if h.Arch != "" && row.Arch == "" {
			row.State = "Нет RPM для архитектуры " + h.Arch
			row.Selectable = false
		}
		if row.Selectable && row.Arch != "" {
			if _, e := s.helperPackage(row.Arch); e != nil {
				row.State += " · сначала загрузите RPM " + row.Arch
				row.Selectable = false
			}
		}
	})
}

type updateHistory struct {
	Time                          time.Time
	Actor, Action, Target, Result string
}

func (s *Server) recentUpdates() []updateHistory {
	if s.audit == nil {
		return nil
	}
	events, _ := s.audit.Recent(2000)
	labels := map[string]string{"updates.install": "Запрос обновления панели", "updates.helper": "Получение RPM helper", "helper.update.node": "Обновление helper", "updates.schedule": "Проверка по расписанию"}
	var history []updateHistory
	for i := len(events) - 1; i >= 0 && len(history) < 30; i-- {
		event := events[i]
		if label := labels[event.Action]; label != "" {
			result := "Ошибка"
			if event.Result == "success" {
				result = "Успешно"
			}
			history = append(history, updateHistory{event.Time.UTC(), event.Actor, label, event.Target, result})
		}
	}
	return history
}
