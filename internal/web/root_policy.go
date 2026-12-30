package web

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sambaadm/internal/pki"
	"sambaadm/internal/service"
)

// Only a root already selected in server configuration can be published.
// Require an empty PowerShell startup section and never create links here.
func (s *Server) rootPolicy(ctx context.Context, in controlInput, a service.EmployeeActor) (any, error) {
	var ca *x509.Certificate
	var raw []byte
	var e error
	if in.Kind == "local" {
		s.certMu.Lock()
		if info, err := os.Lstat(filepath.Join(s.cfg.Server.CertificateDir, "authority.json")); err == nil && info.Mode().IsRegular() {
			ca, _, raw, e = pki.LoadAuthority(s.cfg.Server.CertificateDir)
		}
		s.certMu.Unlock()
	} else {
		issuer := strings.TrimPrefix(in.Kind, "cus/")
		if in.Kind == "external" {
			issuer = ""
		} else if issuer == "" || issuer == in.Kind {
			return nil, errOperation
		}
		ca, raw, e = s.issuerAuthority(issuer)
	}
	if e != nil || ca == nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil || time.Now().Before(ca.NotBefore) || !time.Now().Before(ca.NotAfter) {
		return nil, errors.New("У выбранного издателя нет действующего самоподписанного корня")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(ca.Raw))
	preview := map[string]any{"Subject": ca.Subject.String(), "SHA256": hash, "Expires": ca.NotAfter, "PEM": string(raw)}
	if in.ID == "" && !in.Confirm {
		return preview, nil
	}
	if in.ID == "" || s.svcs == nil || s.svcs.GPO == nil || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
		return nil, errOperation
	}
	current, e := s.svcs.GPO.Scripts(ctx, in.ID)
	if e != nil {
		return nil, e
	}
	if current.MachineDisabled {
		return nil, errors.New("В политике отключены настройки компьютера")
	}
	for _, p := range current.Scripts {
		if p.Scope == "Machine" && p.Event == "startup" && p.Kind == "PowerShell" {
			return nil, errors.New("Выберите отдельную GPO без сценариев PowerShell при запуске")
		}
	}
	name := "sambaadm-root-" + hash[:16] + ".ps1"
	for _, f := range current.Files {
		if strings.EqualFold(f.Name, name) {
			return nil, errOperation
		}
	}
	revision := notificationDigest([]string{in.ID, current.Revision, hash})
	preview["Revision"] = revision
	if !in.Confirm {
		return preview, nil
	}
	if in.Revision != revision || in.Label != hash {
		return nil, errors.New("Изменились политика или отпечаток УЦ")
	}
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$bytes = [Convert]::FromBase64String('%s')
$digest = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-', '')
if ($digest -ne '%s') { throw 'CA fingerprint mismatch' }
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
if ($certificate.NotAfter -le (Get-Date)) { throw 'Expired CA' }
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
try {
    $store.Open('ReadWrite')
    if (-not $store.Certificates.Contains($certificate)) { $store.Add($certificate) }
} finally { $store.Close() }
`, base64.StdEncoding.EncodeToString(ca.Raw), hash)
	return s.svcs.GPO.SetScripts(ctx, in.ID, service.ScriptChange{Revision: current.Revision, Scope: "Machine", Event: "startup", Kind: "PowerShell", Entries: []service.ScriptAssignment{{Command: name}}, Files: []service.ScriptFileChange{{Name: name, Data: []byte(script)}}}, a.Name, a.IP)
}
