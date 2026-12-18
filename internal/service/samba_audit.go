package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

const defaultSambaAuditFile = "/var/log/samba/auth.json"

func sambaAuditFile(cfg *config.Config) string {
	if cfg.Helper.AuthLog != "" {
		return cfg.Helper.AuthLog
	}
	return defaultSambaAuditFile
}

type SambaAuditConfigRequest struct {
	Revision string `json:"revision,omitempty"`
}

type SambaAuditConfig struct {
	Node     string `json:"node"`
	File     string `json:"file"`
	Current  string `json:"current"`
	Proposed string `json:"proposed"`
	Logging  string `json:"logging"`
	Backend  string `json:"backend"`
	Revision string `json:"revision"`
	State    string `json:"state"`
	Backup   string `json:"backup,omitempty"`
}

var sambaAuditClasses = []struct {
	name  string
	level int
}{
	{"auth_json_audit", 4},
	{"dsdb_json_audit", 5},
	{"dsdb_password_json_audit", 5},
	{"dsdb_group_json_audit", 5},
}

// Keep other Samba debug classes and any higher administrator-selected level.
func auditLogLevel(current, file string) string {
	tokens := strings.Fields(current)
	for _, class := range sambaAuditClasses {
		level := class.level
		kept := []string{}
		for _, token := range tokens {
			name, value, ok := strings.Cut(token, ":")
			if !ok || !strings.EqualFold(name, class.name) {
				kept = append(kept, token)
				continue
			}
			n, err := strconv.Atoi(strings.SplitN(value, "@", 2)[0])
			if err == nil && n > level {
				level = n
			}
		}
		tokens = append(kept, fmt.Sprintf("%s:%d@%s", class.name, level, file))
	}
	return strings.Join(tokens, " ")
}

func auditFileBackend(current string) string {
	backends := strings.Fields(current)
	for i, backend := range backends {
		if backend == "file" || strings.HasPrefix(backend, "file@") {
			backends[i] = "file"
			return strings.Join(backends, " ")
		}
	}
	return strings.Join(append(backends, "file"), " ")
}

// Samba's testparm reports only the default numeric debug level. Read the
// physical configuration as logical lines to preserve class-specific levels.
func auditLogicalLine(lines []string, start int) (string, int, error) {
	logical := strings.TrimSpace(lines[start])
	next := start + 1
	if !strings.HasPrefix(logical, "#") && !strings.HasPrefix(logical, ";") {
		for strings.HasSuffix(logical, "\\") {
			if next == len(lines) {
				return "", next, fmt.Errorf("unfinished smb.conf continuation")
			}
			logical = strings.TrimSuffix(logical, "\\") + " " + strings.TrimSpace(lines[next])
			next++
		}
	}
	return logical, next, nil
}

func currentAuditLogLevel(raw []byte, fallback string) (string, error) {
	lines := strings.Split(string(raw), "\n")
	global := false
	for i := 0; i < len(lines); {
		line, next, err := auditLogicalLine(lines, i)
		if err != nil {
			return "", err
		}
		i = next
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			global = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "global")
		}
		if !global || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.ToLower(strings.Join(strings.Fields(key), " "))
		if ok && (key == "log level" || key == "debuglevel") {
			fallback = strings.Join(strings.Fields(value), " ")
		}
	}
	return fallback, nil
}

// Replace only the named global parameters; preserve other physical lines,
// comments, and Samba continuation lines. Refuse includes and registry configs.
func auditSambaConfig(raw []byte, level, backend string) ([]byte, error) {
	lines := strings.Split(string(raw), "\n")
	result := make([]string, 0, len(lines)+2)
	global, found := false, false
	for i := 0; i < len(lines); {
		start := i
		logical, next, err := auditLogicalLine(lines, i)
		if err != nil {
			return nil, err
		}
		i = next
		if strings.HasPrefix(logical, "[") && strings.HasSuffix(logical, "]") {
			global = strings.EqualFold(strings.TrimSpace(logical[1:len(logical)-1]), "global")
			if global {
				if found {
					return nil, fmt.Errorf("multiple global sections require manual review")
				}
				found = true
				result = append(result, lines[start:i]...)
				result = append(result, "\tlogging = "+backend, "\tlog level = "+level)
				continue
			}
		}
		if !strings.HasPrefix(logical, "#") && !strings.HasPrefix(logical, ";") {
			key, _, ok := strings.Cut(logical, "=")
			if ok {
				key = strings.ToLower(strings.Join(strings.Fields(key), " "))
				if key == "include" || key == "config backend" || key == "registry shares" {
					return nil, fmt.Errorf("included or registry configuration requires manual review")
				}
				if global && (key == "logging" || key == "log level" || key == "debuglevel") {
					continue
				}
			}
		}
		result = append(result, lines[start:i]...)
	}
	if !found {
		return nil, fmt.Errorf("smb.conf does not contain [global]")
	}
	return []byte(strings.Join(result, "\n")), nil
}

func restartSambaAudit(ctx context.Context, unit string) error {
	if _, err := systemd.Run(ctx, "restart", unit); err != nil {
		return err
	}
	ready, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		probe, stop := context.WithTimeout(ready, 3*time.Second)
		output, err := certificateCommand(probe, "/usr/bin/smbcontrol", "samba", "ping")
		stop()
		if err == nil && bytes.Contains(output, []byte("PONG")) {
			_, err = systemd.Run(ready, "is-active", "--quiet", unit)
			return err
		}
		select {
		case <-ready.Done():
			return fmt.Errorf("Samba did not respond after restart: %w", ready.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func sambaAuditRevision(original []byte, file, level, backend string) string {
	data := append(bytes.Clone(original), []byte("\x00"+file+"\x00"+level+"\x00"+backend)...)
	return certificateDigest(data)
}

func configureSambaAudit(ctx context.Context, cfg *config.Config, request SambaAuditConfigRequest, apply bool) (*SambaAuditConfig, error) {
	conf := cfg.Samba.SMBConf
	file := sambaAuditFile(cfg)
	if !filepath.IsAbs(conf) || !filepath.IsAbs(file) || filepath.Clean(file) != file ||
		!strings.HasPrefix(file, "/var/log/samba/") || strings.ContainsAny(file, " \t\r\n@%#;\\") {
		return nil, fmt.Errorf("audit file must be a fixed local path under /var/log/samba")
	}
	if err := certificateSafeDir(filepath.Dir(conf)); err != nil {
		return nil, err
	}
	if err := certificateSafeDir(filepath.Dir(file)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(file); err == nil {
		if !info.Mode().IsRegular() || !certificateRootOwned(info) || info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("unsafe Samba audit file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	testparm := func(path, param string) (string, error) {
		value, err := certificateCommand(ctx, "/usr/bin/testparm", "-s", "--parameter-name="+param, path)
		return string(value), err
	}
	role, err := testparm(conf, "server role")
	if err != nil || !strings.EqualFold(role, "active directory domain controller") {
		return nil, fmt.Errorf("local Samba installation is not an AD DC")
	}
	name, err := testparm(conf, "netbios name")
	if err != nil {
		return nil, err
	}
	realm, err := testparm(conf, "realm")
	if err != nil || !strings.EqualFold(name+"."+realm, cfg.Helper.Node) {
		return nil, fmt.Errorf("local Samba identity does not match registered controller")
	}
	original, err := certificateRead(conf)
	if err != nil {
		return nil, err
	}
	current, err := testparm(conf, "log level")
	if err != nil {
		return nil, err
	}
	current, err = currentAuditLogLevel(original, current)
	if err != nil {
		return nil, err
	}
	backend, err := testparm(conf, "logging")
	if err != nil {
		return nil, err
	}
	proposedBackend := auditFileBackend(backend)
	proposed := auditLogLevel(current, file)
	updated, err := auditSambaConfig(original, proposed, proposedBackend)
	if err != nil {
		return nil, err
	}
	out := &SambaAuditConfig{Node: cfg.Helper.Node, File: file, Current: current, Proposed: proposed,
		Logging: backend, Backend: proposedBackend, Revision: sambaAuditRevision(original, file, proposed, proposedBackend), State: "ready"}
	if current == proposed && backend == proposedBackend {
		out.State = "configured"
	}
	if !apply {
		return out, nil
	}
	if request.Revision != out.Revision {
		return nil, fmt.Errorf("smb.conf changed; review the new plan")
	}
	if out.State == "configured" {
		updated = original
	}
	candidate, err := os.CreateTemp(filepath.Dir(conf), ".samba-audit-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(candidate.Name())
	_, err = candidate.Write(updated)
	closeErr := candidate.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if _, err = certificateCommand(ctx, "/usr/bin/testparm", "-s", candidate.Name()); err != nil {
		return nil, err
	}
	if effective, err := testparm(candidate.Name(), "logging"); err != nil || effective != proposedBackend {
		return nil, fmt.Errorf("testparm did not accept proposed logging backend")
	}
	unit := ""
	for _, service := range []string{"samba.service", "samba-ad-dc.service"} {
		if _, err = systemd.Run(ctx, "is-active", "--quiet", service); err == nil {
			unit = service
			break
		}
	}
	if unit == "" {
		return nil, fmt.Errorf("active Samba AD service required")
	}
	backupDir := filepath.Join(cfg.Helper.StateDir, "samba-audit")
	if err = certificateSafeDir(backupDir); err != nil {
		return nil, err
	}
	out.Backup = filepath.Join(backupDir, "smb.conf-"+out.Revision)
	if err = certificateWrite(out.Backup, original); err != nil {
		return nil, err
	}
	live, err := certificateRead(conf)
	if err != nil || !bytes.Equal(live, original) {
		return nil, fmt.Errorf("smb.conf changed before applying audit configuration")
	}
	if _, err = os.Lstat(file); os.IsNotExist(err) {
		log, createErr := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return nil, createErr
		}
		if err = log.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if !bytes.Equal(updated, original) {
		if err = certificateReplaceConfig(conf, updated); err != nil {
			return nil, err
		}
	}
	if err = restartSambaAudit(ctx, unit); err != nil {
		recovery, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		live, readErr := certificateRead(conf)
		if readErr != nil || !bytes.Equal(live, updated) {
			return nil, fmt.Errorf("audit restart failed: %v; configuration changed during recovery", err)
		}
		rollback := certificateReplaceConfig(conf, original)
		if rollback == nil {
			rollback = restartSambaAudit(recovery, unit)
		}
		return nil, fmt.Errorf("audit restart failed: %v; rollback: %v; backup: %s", err, rollback, out.Backup)
	}
	out.State = "applied"
	out.Revision = sambaAuditRevision(updated, file, proposed, proposedBackend)
	return out, nil
}

type SambaAuditFilter struct {
	After   time.Time `json:"after"`
	Before  time.Time `json:"before"`
	Account string    `json:"account"`
	Client  string    `json:"client"`
	Type    string    `json:"type"`
	Result  string    `json:"result"`
	Search  string    `json:"search"`
}

func (filter SambaAuditFilter) Validate() error {
	for _, value := range []string{filter.Account, filter.Client, filter.Type, filter.Result, filter.Search} {
		if len(value) > 256 {
			return fmt.Errorf("audit filter exceeds 256 bytes")
		}
	}
	if !filter.After.IsZero() && !filter.Before.IsZero() && filter.Before.Before(filter.After) {
		return fmt.Errorf("invalid audit period")
	}
	if filter.Result != "" && filter.Result != "success" && filter.Result != "failure" {
		return fmt.Errorf("invalid audit result")
	}
	return nil
}

type SambaAuditEvent struct {
	Controller  string    `json:"controller"`
	Time        time.Time `json:"time"`
	Type        string    `json:"type"`
	Account     string    `json:"account"`
	Domain      string    `json:"domain"`
	Client      string    `json:"client"`
	Workstation string    `json:"workstation"`
	Status      string    `json:"status"`
	Result      string    `json:"result"`
	Service     string    `json:"service"`
	Operation   string    `json:"operation"`
	Target      string    `json:"target"`
}

type SambaAuditCursor struct {
	Size   int64  `json:"size"`
	Offset int64  `json:"offset"`
	Prefix string `json:"prefix"`
}

type SambaAuditRead struct {
	Filter SambaAuditFilter  `json:"filter"`
	Cursor *SambaAuditCursor `json:"cursor,omitempty"`
}

type SambaAuditPage struct {
	Events    []SambaAuditEvent `json:"events"`
	Next      *SambaAuditCursor `json:"next,omitempty"`
	Malformed int               `json:"malformed"`
}

func auditString(fields map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		var value string
		if json.Unmarshal(fields[key], &value) == nil && value != "" {
			return value
		}
	}
	return ""
}

// Return the event metadata only. DSDB attribute values are deliberately
// excluded: they can include password-related or other private data.
func parseSambaAuditEvent(node string, line []byte) (SambaAuditEvent, bool, error) {
	event := SambaAuditEvent{Controller: node}
	at := bytes.IndexByte(line, '{')
	if at < 0 {
		return event, false, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(line[at:]), &raw); err != nil {
		return event, false, err
	}
	event.Type = auditString(raw, "type")
	if event.Type == "" {
		return event, false, nil
	}
	ts := auditString(raw, "timestamp")
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t, err = time.Parse("2006-01-02T15:04:05.999999999-0700", ts)
	}
	if err != nil {
		return event, false, err
	}
	event.Time = t
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw[event.Type], &fields); err != nil {
		return event, false, err
	}
	event.Account = auditString(fields, "clientAccount", "account", "user", "userSid", "performedBy")
	event.Domain = auditString(fields, "clientDomain", "domain")
	event.Client = auditString(fields, "remoteAddress", "clientAddress")
	event.Workstation = auditString(fields, "workstation")
	event.Status = auditString(fields, "status", "statusCode")
	if event.Status == "" {
		var status int
		if rawStatus, ok := fields["statusCode"]; ok && string(rawStatus) != "null" && json.Unmarshal(rawStatus, &status) == nil {
			event.Status = strconv.Itoa(status)
		}
	}
	switch {
	case strings.EqualFold(event.Status, "NT_STATUS_OK"), event.Status == "0", strings.EqualFold(event.Status, "success"):
		event.Result = "success"
	case event.Status != "":
		event.Result = "failure"
	case strings.EqualFold(event.Type, "Authorization"):
		event.Result = "success"
	}
	event.Service = auditString(fields, "serviceDescription", "service")
	event.Operation = auditString(fields, "authDescription", "authType", "operation", "action")
	event.Target = auditString(fields, "dn", "targetDN", "objectDN", "target", "group", "member")
	return event, true, nil
}

func (filter SambaAuditFilter) matches(event SambaAuditEvent) bool {
	contains := func(value, query string) bool {
		return strings.Contains(strings.ToLower(value), strings.ToLower(query))
	}
	return (filter.After.IsZero() || !event.Time.Before(filter.After)) &&
		(filter.Before.IsZero() || !event.Time.After(filter.Before)) &&
		contains(event.Domain+"\\"+event.Account, filter.Account) &&
		contains(event.Client, filter.Client) &&
		(filter.Type == "" || strings.EqualFold(event.Type, filter.Type)) &&
		(filter.Result == "" || event.Result == filter.Result) &&
		contains(strings.Join([]string{event.Controller, event.Type, event.Domain, event.Account,
			event.Client, event.Workstation, event.Status, event.Service, event.Operation, event.Target}, " "), filter.Search)
}

// A snapshot fixes the size of the active log. Reads are bounded per signed
// request, so exporting a large log does not require a large helper response.
func readSambaAuditPage(ctx context.Context, node, file string, in SambaAuditRead) (*SambaAuditPage, error) {
	if err := in.Filter.Validate(); err != nil {
		return nil, err
	}
	info, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("Samba audit source is not a regular file")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !os.SameFile(info, stat) {
		return nil, fmt.Errorf("Samba audit file changed while opening")
	}
	cursor := SambaAuditCursor{Size: stat.Size()}
	if in.Cursor != nil {
		cursor = *in.Cursor
	}
	if cursor.Offset < 0 || cursor.Size < cursor.Offset || cursor.Size > stat.Size() {
		return nil, fmt.Errorf("Samba audit file was truncated or cursor is invalid")
	}
	prefix := make([]byte, min(cursor.Size, 4096))
	if len(prefix) > 0 {
		if _, err = f.ReadAt(prefix, 0); err != nil {
			return nil, err
		}
	}
	digest := certificateDigest(append([]byte(shareMapFileIdentity(stat)+"\x00"), prefix...))
	if in.Cursor != nil && cursor.Prefix != digest {
		return nil, fmt.Errorf("Samba audit file rotated during reading")
	}
	cursor.Prefix = digest
	out := &SambaAuditPage{Events: []SambaAuditEvent{}}
	r := bufio.NewReaderSize(io.NewSectionReader(f, cursor.Offset, cursor.Size-cursor.Offset), 256<<10)
	start := cursor.Offset
	for cursor.Offset < cursor.Size && cursor.Offset-start < 2<<20 && len(out.Events) < 500 {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		line, readErr := r.ReadSlice('\n')
		cursor.Offset += int64(len(line))
		if errors.Is(readErr, bufio.ErrBufferFull) {
			out.Malformed++
			for errors.Is(readErr, bufio.ErrBufferFull) {
				if err = ctx.Err(); err != nil {
					return nil, err
				}
				line, readErr = r.ReadSlice('\n')
				cursor.Offset += int64(len(line))
			}
		} else if len(line) > 0 {
			event, found, parseErr := parseSambaAuditEvent(node, line)
			if parseErr != nil {
				out.Malformed++
			} else if found && in.Filter.matches(event) {
				out.Events = append(out.Events, event)
			}
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		if len(line) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
	}
	if cursor.Offset < cursor.Size {
		out.Next = &cursor
	}
	return out, nil
}
