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
	if c.Server.HTTPRedirect != "" {
		host, _, err := net.SplitHostPort(c.Server.HTTPRedirect)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() || c.Server.PublicURL == "" || c.Server.TLS.Cert == "" {
			return fmt.Errorf("server.http_redirect requires HTTPS, public_url and an explicit loopback address")
		}
	}
	if c.Auth.PortalOnly || len(c.Auth.AccessGroups) > 0 || len(c.Auth.Delegations) > 0 || len(c.Auth.Roles.Observers) > 0 || len(c.Server.Workstations) > 0 {
		u, e := url.Parse(c.LDAP.URI)
		if e != nil || u.Scheme != "ldaps" || c.Server.TLS.Cert == "" || len(c.Auth.Roles.Admins) == 0 {
			return fmt.Errorf("access, observers and workstations require HTTPS, LDAPS and explicit administrators")
		}
	}
	if c.Server.Standby && (c.Server.OperationsDSNEnv == "" || len(c.Auth.Roles.Admins) == 0) {
		return fmt.Errorf("standby requires PostgreSQL and explicit administrators")
	}
	if c.Server.Archive.RetentionDays < 0 || c.Server.Archive.RetentionDays > 3650 {
		return fmt.Errorf("archive.retention_days must be 0..3650")
	}
	a := c.Server.Archive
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
