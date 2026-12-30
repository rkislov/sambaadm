package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func (s *Server) monitorSMTP() (haSMTPConfig, bool) {
	s.haMail.mu.Lock()
	defer s.haMail.mu.Unlock()
	if s.haMail.load(s.haMailPath()) != nil {
		return haSMTPConfig{}, false
	}
	cfg := s.haMail.state.Config.haSMTPConfig
	return cfg, cfg.normalize() == nil
}

func (s *Server) validateChannels(settings monitorSettings) error {
	if settings.Days < 1 || settings.Days > 365 {
		return errors.New("Укажите срок от 1 до 365 дней")
	}
	seen := map[string]bool{}
	for _, name := range settings.Channels {
		if seen[name] {
			return errOperation
		}
		seen[name] = true
		switch name {
		case "email":
			if _, ok := s.monitorSMTP(); !ok || !mailAddress(settings.Email) {
				return errors.New("Настройте SMTP и укажите адрес получателя")
			}
		case "telegram":
			if os.Getenv("SAMBAADM_TELEGRAM_TOKEN") == "" || os.Getenv("SAMBAADM_TELEGRAM_CHAT") == "" {
				return errors.New("Не заданы SAMBAADM_TELEGRAM_TOKEN и SAMBAADM_TELEGRAM_CHAT")
			}
		case "webhook":
			u, e := url.Parse(os.Getenv("SAMBAADM_WEBHOOK_URL"))
			if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return errors.New("Задайте SAMBAADM_WEBHOOK_URL с HTTPS")
			}
		case "syslog", "zabbix", "cef", "cef-tls", "json-tls":
			if name == "cef-tls" || name == "json-tls" {
				name = "syslog_tls"
			}
			if name == "cef" {
				name = "syslog"
			}
			key := "SAMBAADM_" + strings.ToUpper(name) + "_ADDR"
			host, port, e := net.SplitHostPort(os.Getenv(key))
			if e != nil || host == "" || port == "" {
				return fmt.Errorf("Укажите адрес и порт в %s", key)
			}
			if name == "zabbix" && os.Getenv("SAMBAADM_ZABBIX_HOST") == "" {
				return errors.New("Задайте SAMBAADM_ZABBIX_HOST")
			}
		default:
			return errOperation
		}
	}
	return nil
}

// Send a single digest per transition batch. No redirects, no secrets in errors.
func (s *Server) deliverEvents(ctx context.Context, cfg monitorSettings, events []monitorEvent) {
	if len(cfg.Channels) == 0 {
		return
	}
	status := map[string]string{}
	lines := []string{}
	for i := range events {
		if i < 5 {
			lines = append(lines, events[i].Message)
		}
		events[i].Delivery = status
	}
	if len(events) > 5 {
		lines = append(lines, fmt.Sprintf("Ещё %d событий в панели", len(events)-5))
	}
	text := strings.Join(lines, "\n")
	if runes := []rune(text); len(runes) > 2000 {
		text = string(runes[:2000]) + "…"
	}
	for _, name := range cfg.Channels {
		status[name] = "ошибка доставки"
		if s.sendDomainAlert(ctx, cfg, name, text, events[0].At) {
			status[name] = "отправлено"
		} else if s.queueDelivery(ctx, cfg, name, text, events[0].At) {
			status[name] = "ожидает повтора"
		}
	}
}

func (s *Server) sendDomainAlert(parent context.Context, cfg monitorSettings, name, message string, at time.Time) bool {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	switch name {
	case "email":
		smtp, ok := s.monitorSMTP()
		if !ok {
			return false
		}
		item := haMailDelivery{To: cfg.Email, Event: haNotification{Type: "domain-alert", Node: message, At: at}}
		return sendHAMail(ctx, smtp, item, notificationDigest(item), "").state == "sent"
	case "telegram", "webhook":
		target := os.Getenv("SAMBAADM_WEBHOOK_URL")
		body := map[string]string{"text": message, "time": at.Format(time.RFC3339)}
		if name == "telegram" {
			target = "https://api.telegram.org/bot" + os.Getenv("SAMBAADM_TELEGRAM_TOKEN") + "/sendMessage"
			delete(body, "time")
			body["chat_id"] = os.Getenv("SAMBAADM_TELEGRAM_CHAT")
		}
		raw, _ := json.Marshal(body)
		req, e := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(raw))
		if e != nil || req.URL.Scheme != "https" || req.URL.User != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, e := client.Do(req)
		if e != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode >= 200 && res.StatusCode < 300
	case "cef-tls", "json-tls":
		addr := os.Getenv("SAMBAADM_SYSLOG_TLS_ADDR")
		d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}}
		conn, e := d.DialContext(ctx, "tcp", addr)
		if e != nil {
			return false
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if conn.SetDeadline(deadline) != nil {
			return false
		}
		frame := alertFrame(name, message, at)
		n, e := io.WriteString(conn, frame)
		return e == nil && n == len(frame)
	case "syslog", "zabbix", "cef":
		cef := name == "cef"
		if cef {
			name = "syslog"
		}
		network := "tcp"
		if name == "syslog" {
			network = "udp"
		}
		conn, e := (&net.Dialer{}).DialContext(ctx, network, os.Getenv("SAMBAADM_"+strings.ToUpper(name)+"_ADDR"))
		if e != nil {
			return false
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		if name == "syslog" {
			if cef {
				safe := strings.NewReplacer("\\", "\\\\", "=", "\\=", "\n", "\\n", "\r", "\\r").Replace(message)
				_, e = fmt.Fprintf(conn, "<132>1 %s - sambaadm - DOMAIN - CEF:0|sambaadm|Domain|1|domain|Domain alert|5|msg=%s", at.UTC().Format(time.RFC3339), safe)
				return e == nil
			}
			_, e = fmt.Fprintf(conn, "<132>1 %s - sambaadm - DOMAIN - %s", at.Format(time.RFC3339), strings.Join(strings.Fields(message), " "))
			return e == nil
		}
		return zabbixAlert(conn, os.Getenv("SAMBAADM_ZABBIX_HOST"), message)
	}
	return false
}

func zabbixAlert(conn io.ReadWriter, host, message string) bool {
	raw, _ := json.Marshal(map[string]any{"request": "sender data", "data": []map[string]string{{"host": host, "key": "sambaadm.alert", "value": message}}})
	header := binary.LittleEndian.AppendUint64([]byte("ZBXD\x01"), uint64(len(raw)))
	if _, e := conn.Write(append(header, raw...)); e != nil {
		return false
	}
	if _, e := io.ReadFull(conn, header); e != nil || string(header[:5]) != "ZBXD\x01" {
		return false
	}
	n := binary.LittleEndian.Uint64(header[5:])
	if n > 65536 {
		return false
	}
	var response struct{ Response, Info string }
	return json.NewDecoder(io.LimitReader(conn, int64(n))).Decode(&response) == nil && response.Response == "success" && strings.HasPrefix(response.Info, "processed: 1; failed: 0;")
}

func alertFrame(name, message string, at time.Time) string {
	stamp := at.UTC().Format(time.RFC3339)
	data, _ := json.Marshal(map[string]string{"time": stamp, "message": message})
	payload := string(data)
	if name == "cef-tls" {
		safe := strings.NewReplacer("\\", "\\\\", "=", "\\=", "\n", "\\n", "\r", "\\r").Replace(message)
		payload = "CEF:0|sambaadm|Domain|1|domain|Domain alert|5|msg=" + safe
	}
	frame := "<132>1 " + stamp + " - sambaadm - DOMAIN - " + payload
	return fmt.Sprintf("%d %s", len(frame), frame)
}
