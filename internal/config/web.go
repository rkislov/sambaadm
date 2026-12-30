package config

import (
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// ValidateWeb checks explicit listener and redirect settings without reading keys.
func (c *Config) ValidateWeb() error {
	if (c.Server.TLS.Cert == "") != (c.Server.TLS.Key == "") {
		return fmt.Errorf("HTTP TLS requires both server.tls.cert and server.tls.key")
	}
	if c.Server.PublicURL != "" {
		u, err := url.Parse(c.Server.PublicURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("server.public_url must be https://FQDN[:port]")
		}
	}
	if addr := c.Server.MetricsHTTPListen; addr != "" {
		host, port, err := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		n, e := strconv.ParseUint(port, 10, 16)
		if !c.Server.Metrics || err != nil || e != nil || n == 0 || ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) || addr == c.Server.Listen || addr == c.Server.HTTPRedirect {
			return fmt.Errorf("server.metrics_http_listen requires metrics and a separate loopback or private IP:port")
		}
	}
	if c.Server.HTTPRedirect != "" {
		host, _, err := net.SplitHostPort(c.Server.HTTPRedirect)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() || c.Server.PublicURL == "" || c.Server.TLS.Cert == "" {
			return fmt.Errorf("server.http_redirect requires HTTPS, public_url and an explicit loopback address")
		}
	}
	seenWake := map[string]bool{}
	for _, w := range c.Server.Wake {
		mac, e := net.ParseMAC(w.MAC)
		ip := net.ParseIP(w.Destination).To4()
		if !slices.Contains(c.Server.Workstations, w.Node) || seenWake[w.Node] || e != nil || len(mac) != 6 || mac[0]&1 != 0 || ip == nil || !ip.IsPrivate() {
			return fmt.Errorf("server.wake: unique workstation, unicast MAC and private IPv4 address required")
		}
		seenWake[w.Node] = true
	}
	if len(c.Server.TLSMonitors) > 32 {
		return fmt.Errorf("server.tls_monitors: maximum 32")
	}
	names := map[string]bool{}
	for _, m := range c.Server.TLSMonitors {
		h, p, e := net.SplitHostPort(m.Address)
		port, err := strconv.Atoi(p)
		if e != nil || err != nil || port < 1 || port > 65535 || h == "" || strings.TrimSpace(m.Name) == "" || names[m.Name] || strings.ContainsAny(m.Name+m.Address, "\r\n/@") {
			return fmt.Errorf("server.tls_monitors: unique name and host:port required")
		}
		names[m.Name] = true
		for _, path := range []string{m.CAFile, m.OCSPFile, m.CRLFile} {
			if path != "" && !filepath.IsAbs(path) {
				return fmt.Errorf("server.tls_monitors: absolute path required")
			}
		}
	}
	if p := c.Server.HRInbox; p != "" && (!filepath.IsAbs(p) || (filepath.Ext(p) != ".csv" && filepath.Ext(p) != ".xlsx")) {
		return fmt.Errorf("server.hr_inbox: absolute CSV or XLSX path required")
	}
	if len(c.Server.RenewLDAPS) > 0 && (len(c.Server.RenewLDAPS) < 2 || len(c.Server.RenewLDAPS) > 64 || c.Server.ExternalCA != "" || c.Server.CertificateDir == "") {
		return fmt.Errorf("server.renew_ldaps requires 2–64 DCs and an existing local CA")
	}
	if c.Auth.ManagerApproval || c.Server.HomeNode != "" || len(c.Server.JobResources) > 0 || len(c.Server.RenewLDAPS) > 0 || c.Server.HRInbox != "" || c.Auth.ControlRoles || c.Auth.DualFleet || c.Auth.PortalOnly || len(c.Auth.AccessGroups) > 0 || len(c.Auth.Delegations) > 0 || len(c.Auth.Roles.Observers) > 0 || len(c.Server.Workstations) > 0 {
		u, e := url.Parse(c.LDAP.URI)
		if e != nil || u.Scheme != "ldaps" || c.Server.TLS.Cert == "" || len(c.Auth.Roles.Admins) == 0 {
			return fmt.Errorf("access, observers and workstations require HTTPS, LDAPS and explicit administrators")
		}
	}
	if c.Server.StandbySync && (!c.Server.Standby || !filepath.IsAbs(c.Server.SettingsDir)) {
		return fmt.Errorf("standby_sync requires standby and an absolute settings_dir")
	}
	if c.Server.Standby && (c.Server.OperationsDSNEnv == "" || len(c.Auth.Roles.Admins) == 0) {
		return fmt.Errorf("standby requires PostgreSQL and explicit administrators")
	}
	if c.Server.Archive.RetentionDays < 0 || c.Server.Archive.RetentionDays > 3650 {
		return fmt.Errorf("archive.retention_days must be 0..3650")
	}
	a := c.Server.Archive
	if a.RetentionWeeks < 0 || a.RetentionWeeks > 520 || a.RetentionMonths < 0 || a.RetentionMonths > 120 || ((a.RetentionWeeks > 0 || a.RetentionMonths > 0) && a.RetentionDays < 1) {
		return fmt.Errorf("archive weekly (0..520) and monthly (0..120) retention require retention_days")
	}
	if a.Directory != "" && (!filepath.IsAbs(a.Directory) || a.Endpoint != "" || a.Bucket != "" || a.AccessEnv != "" || a.SecretEnv != "") {
		return fmt.Errorf("archive.directory must be absolute and cannot be combined with S3")
	}
	if a.Endpoint != "" || a.Bucket != "" || a.AccessEnv != "" || a.SecretEnv != "" {
		if a.Endpoint == "" || strings.ContainsAny(a.Endpoint, "/@?# ") || a.Bucket == "" || a.AccessEnv == "" || a.SecretEnv == "" || a.AccessEnv == a.SecretEnv {
			return fmt.Errorf("archive requires an S3 endpoint without scheme, bucket and two credential environment names")
		}
	}
	if c.Server.OfficeHours != "" {
		a, b, ok := strings.Cut(c.Server.OfficeHours, "-")
		_, ze := time.LoadLocation(c.Server.Timezone)
		start, x := time.Parse("15:04", a)
		end, y := time.Parse("15:04", b)
		if !ok || x != nil || y != nil || !end.After(start) || ze != nil || c.Server.Timezone == "" {
			return fmt.Errorf("office_hours requires HH:MM-HH:MM and timezone")
		}
	}
	if c.Auth.TOTPEnv != "" || c.Auth.TOTPRequired != "" || c.Auth.SelfUnlock {
		u, e := url.Parse(c.LDAP.URI)
		if c.Auth.TOTPEnv == "" || c.Server.TLS.Cert == "" || e != nil || (u.Scheme != "ldaps" && u.Scheme != "ldapi") {
			return fmt.Errorf("TOTP requires auth.totp_env, HTTPS and LDAPS or LDAPI")
		}
		switch c.Auth.TOTPRequired {
		case "", "enrolled", "privileged", "all":
		default:
			return fmt.Errorf("invalid auth.totp_required")
		}
	}
	if c.Auth.SSO.Enabled {
		u, err := url.Parse(c.LDAP.URI)
		if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldapi") {
			return fmt.Errorf("SSO requires verified LDAPS or a local ldapi socket for account lookup")
		}
	}
	if c.Auth.SSO.Enabled && (c.Server.TLS.Cert == "" || c.Server.PublicURL == "" || len(c.Auth.Roles.Admins) == 0) {
		return fmt.Errorf("SSO requires HTTPS, server.public_url and auth.roles.admins")
	}
	return nil
}

// FactorKeys reads enrollment data once at startup. Never include a secret in errors.
func (a AuthConfig) FactorKeys() (map[string]string, error) {
	if a.TOTPEnv == "" {
		return nil, nil
	}
	invalid := fmt.Errorf("invalid or empty TOTP enrollment data in %s", a.TOTPEnv)
	secrets := map[string]string{}
	if json.Unmarshal([]byte(os.Getenv(a.TOTPEnv)), &secrets) != nil || len(secrets) == 0 {
		return nil, invalid
	}
	unique := map[string]bool{}
	for k, v := range secrets {
		if _, e := hex.DecodeString(k); e != nil || len(k) != 32 || k != strings.ToLower(k) {
			return nil, invalid
		}
		raw, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(v)
		if e != nil || len(raw) < 20 || unique[string(raw)] {
			return nil, invalid
		}
		unique[string(raw)] = true
	}
	return secrets, nil
}
