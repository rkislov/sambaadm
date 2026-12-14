package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/audit"
	ldapproto "sambaadm/internal/ldap"
)

type LAPSMode struct {
	ID, Label        string
	expiry, password string
}

var lapsModes = []LAPSMode{
	{ID: "windows", Label: "Windows LAPS", expiry: "msLAPS-PasswordExpirationTime", password: "msLAPS-Password"},
	{ID: "legacy", Label: "Microsoft LAPS (legacy)", expiry: "ms-Mcs-AdmPwdExpirationTime", password: "ms-Mcs-AdmPwd"},
}

type LAPSService struct {
	ldap interface {
		RootDSE(context.Context, ...string) (*ldap.Entry, error)
		Search(context.Context, ldapproto.SearchOptions) ([]*ldap.Entry, error)
		Modify(context.Context, *ldap.ModifyRequest) error
	}
	audit *audit.Logger
}

func NewLAPSService(client *ldapproto.Client, logger *audit.Logger) *LAPSService {
	return &LAPSService{ldap: client, audit: logger}
}

// Schema checks both the attribute definitions and their availability on computer objects.
func (s *LAPSService) Schema(ctx context.Context) ([]LAPSMode, error) {
	root, err := s.ldap.RootDSE(ctx, "schemaNamingContext")
	if err != nil {
		return nil, err
	}
	base := root.GetEqualFoldAttributeValue("schemaNamingContext")
	dn, err := ldap.ParseDN(base)
	if err != nil || len(dn.RDNs) == 0 {
		return nil, fmt.Errorf("schema naming context unavailable")
	}
	rows, err := s.ldap.Search(ctx, ldapproto.SearchOptions{
		BaseDN: base,
		Filter: "(&(!(isDefunct=TRUE))(|(&(objectClass=classSchema)(lDAPDisplayName=computer))" +
			"(&(objectClass=attributeSchema)(|(lDAPDisplayName=msLAPS-PasswordExpirationTime)(lDAPDisplayName=msLAPS-Password)" +
			"(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)(lDAPDisplayName=ms-Mcs-AdmPwd)))))",
		Attributes: []string{"objectClass", "lDAPDisplayName", "mayContain", "systemMayContain"},
		MaxEntries: 5,
	})
	if err != nil {
		return nil, err
	}
	attributes, allowed := map[string]bool{}, map[string]bool{}
	foundComputer := false
	for _, row := range rows {
		name := strings.ToLower(row.GetEqualFoldAttributeValue("lDAPDisplayName"))
		if name == "computer" {
			foundComputer = true
			for _, attr := range []string{"mayContain", "systemMayContain"} {
				for _, value := range row.GetEqualFoldAttributeValues(attr) {
					allowed[strings.ToLower(value)] = true
				}
			}
			continue
		}
		attributes[name] = true
	}
	if !foundComputer {
		return nil, fmt.Errorf("computer class unavailable in AD schema")
	}
	var modes []LAPSMode
	for _, mode := range lapsModes {
		expiry, password := strings.ToLower(mode.expiry), strings.ToLower(mode.password)
		if attributes[expiry] && attributes[password] && allowed[expiry] && allowed[password] {
			modes = append(modes, mode)
		}
	}
	return modes, nil
}

type LAPSStatus struct {
	LAPSMode
	Expires   time.Time
	Pending   bool
	Revision  string
	rawExpiry string
}

type LAPSComputer struct {
	Name, DN string
	Modes    []LAPSStatus
	guid     string
}

// Computer reads expiration metadata only. Password attributes can contain cleartext.
func (s *LAPSService) Computer(ctx context.Context, name string, modes []LAPSMode) (*LAPSComputer, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 256 || len(modes) == 0 {
		return nil, fmt.Errorf("computer account and LAPS schema required")
	}
	if !strings.HasSuffix(name, "$") {
		name += "$"
	}
	attributes := []string{"sAMAccountName", "objectGUID"}
	for _, mode := range modes {
		attributes = append(attributes, mode.expiry)
	}
	rows, err := s.ldap.Search(ctx, ldapproto.SearchOptions{
		Filter:     "(&(objectClass=computer)(sAMAccountName=" + ldap.EscapeFilter(name) + "))",
		Attributes: attributes, MaxEntries: 1,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, fmt.Errorf("computer account %s not found", name))
	}
	entry := rows[0]
	guid := rodcGUIDString(entry.GetEqualFoldRawAttributeValue("objectGUID"))
	if guid == "" {
		return nil, fmt.Errorf("computer GUID unavailable")
	}
	out := &LAPSComputer{Name: entry.GetEqualFoldAttributeValue("sAMAccountName"), DN: entry.DN, guid: guid}
	for _, mode := range modes {
		status := LAPSStatus{LAPSMode: mode, rawExpiry: entry.GetEqualFoldAttributeValue(mode.expiry)}
		status.Expires, _ = filetimeDate(status.rawExpiry)
		status.Pending = status.rawExpiry == "0"
		if !status.Expires.IsZero() {
			hash := sha256.Sum256([]byte(guid + "|" + mode.ID + "|" + status.rawExpiry))
			status.Revision = hex.EncodeToString(hash[:])
		}
		out.Modes = append(out.Modes, status)
	}
	return out, nil
}

func (s *LAPSService) RequestRotation(ctx context.Context, name, mode, revision, actor, ip string) (err error) {
	target := name + "/" + mode
	defer func() {
		if s.audit == nil {
			return
		}
		if err != nil {
			s.audit.Failure(actor, "computer.laps.rotate", target, ip, err)
		} else {
			s.audit.Success(actor, "computer.laps.rotate", target, ip)
		}
	}()
	modes, err := s.Schema(ctx)
	if err != nil {
		return err
	}
	computer, err := s.Computer(ctx, name, modes)
	if err != nil {
		return err
	}
	target = computer.DN + "/" + mode
	for _, status := range computer.Modes {
		if status.ID != mode {
			continue
		}
		if revision == "" || revision != status.Revision {
			break
		}
		// Deleting the observed value and adding zero in one LDAP modify prevents
		// an already-rotated password from being expired by a stale request.
		req := ldap.NewModifyRequest("<GUID="+computer.guid+">", nil)
		req.Delete(status.expiry, []string{status.rawExpiry})
		req.Add(status.expiry, []string{"0"})
		return s.ldap.Modify(ctx, req)
	}
	return fmt.Errorf("LAPS state changed or is unavailable; reload the computer")
}
