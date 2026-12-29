package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	smb2 "github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/adremote"
	ldapproto "sambaadm/internal/ldap"
)

type policyBackup struct {
	Format      int                 `json:"format"`
	Domain      string              `json:"domain"`
	Attributes  map[string][]string `json:"attributes"`
	Files       map[string][]byte   `json:"files"`
	Permissions map[string][]byte   `json:"permissions"`
	ACL         []byte              `json:"acl"`
}

var backupAttrs = []string{"displayName", "versionNumber", "flags", "gPCMachineExtensionNames", "gPCUserExtensionNames"}

func (s *GPOService) captureNativeBackup(ctx context.Context, policy string) (backup policyBackup, entry *ldap.Entry, err error) {
	err = func() error {
		entry, err = s.policyEntry(ctx, policy)
		if err != nil {
			return err
		}
		remotePath, err := s.policyPath(ctx, entry)
		if err != nil {
			return err
		}
		meta, err := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: entry.DN, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=*)", Attributes: backupAttrs})
		if err != nil {
			return err
		}
		realm, err := s.domainDNS(ctx)
		if err != nil {
			return err
		}
		backup = policyBackup{Format: 1, Domain: realm, Attributes: map[string][]string{}, Files: map[string][]byte{}, Permissions: map[string][]byte{}}
		for _, a := range backupAttrs {
			backup.Attributes[a] = meta.GetAttributeValues(a)
		}
		err = s.sysvol(ctx, s.remote, s.gpoCfg.SMBPort, func(share *sysvolShare) error {
			var e error
			backup.ACL, e = share.SecurityInfoRaw(remotePath, smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation)
			if e != nil {
				return e
			}
			total := int64(0)
			var walk func(string) error
			walk = func(rel string) error {
				entries, e := share.ReadDir(remotePath + "\\" + strings.ReplaceAll(rel, "/", "\\"))
				if e != nil {
					return e
				}
				for _, f := range entries {
					if strings.ContainsAny(f.Name(), "/\\") || f.Name() == "." || f.Name() == ".." || f.Mode()&os.ModeSymlink != 0 {
						return fmt.Errorf("unsupported SYSVOL entry")
					}
					child := f.Name()
					if rel != "" {
						child = rel + "/" + child
					}
					if len(backup.Permissions) >= 10000 {
						return fmt.Errorf("policy entry limit exceeded")
					}
					acl, e := share.SecurityInfoRaw(remotePath+"\\"+strings.ReplaceAll(child, "/", "\\"), smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation)
					if e != nil {
						return e
					}
					backup.Permissions[child] = acl
					if f.IsDir() {
						if strings.Count(child, "/") > 32 {
							return fmt.Errorf("policy nesting too deep")
						}
						if e := walk(child); e != nil {
							return e
						}
						continue
					}
					total += f.Size()
					if total > 64<<20 || len(backup.Files) >= 10000 {
						return fmt.Errorf("policy backup exceeds size limit")
					}
					data, e := share.ReadFile(remotePath + "\\" + strings.ReplaceAll(child, "/", "\\"))
					if e != nil {
						return e
					}
					backup.Files[child] = data
				}
				return nil
			}
			return walk("")
		})
		if err != nil {
			return err
		}
		after, err := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: entry.DN, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=*)", Attributes: backupAttrs})
		if err != nil {
			return err
		}
		if after.GetAttributeValue("versionNumber") != meta.GetAttributeValue("versionNumber") {
			return fmt.Errorf("GPO changed during backup; retry")
		}
		return nil
	}()
	return
}

// ArchivePolicy keeps SYSVOL files and ACLs server-side. The client
// receives only the summary, never a path or the backup body.
func (s *GPOService) ArchivePolicy(ctx context.Context, guid string) (json.RawMessage, string, int, error) {
	b, entry, e := s.captureNativeBackup(ctx, guid)
	if e != nil {
		return nil, "", 0, e
	}
	raw, e := json.Marshal(b)
	if len(raw) > 100<<20 {
		return nil, "", 0, fmt.Errorf("backup too large")
	}
	return raw, entry.GetAttributeValue("displayName"), len(b.Files), e
}
func (s *GPOService) RestoreArchive(ctx context.Context, name string, raw json.RawMessage, actor, ip string) error {
	var b policyBackup
	if len(raw) > 100<<20 || json.Unmarshal(raw, &b) != nil || strings.TrimSpace(name) == "" || len(name) > 150 || looksLikeGUID(name) || strings.ContainsAny(name, "\r\n\x00") {
		return fmt.Errorf("invalid policy archive or target")
	}
	existing, e := s.List(ctx)
	if e != nil {
		return e
	}
	for _, g := range existing {
		if strings.EqualFold(strings.TrimSpace(g.DisplayName), strings.TrimSpace(name)) {
			return fmt.Errorf("policy already exists")
		}
	}
	return s.restorePolicySnapshot(ctx, strings.TrimSpace(name), b, actor, ip)
}
func (s *GPOService) backupNative(ctx context.Context, policy, path, actor, ip string) error {
	if path == "" {
		return fmt.Errorf("backup path required")
	}
	if s.helpers != nil && !strings.HasPrefix(path, "/") {
		return fmt.Errorf("backup path must be absolute on helper node (~ is not expanded); use a directory under helper.backup_root")
	}
	backup, entry, err := s.captureNativeBackup(ctx, policy)
	if err != nil {
		return err
	}
	if s.helpers != nil {
		e := s.helpers.Call(ctx, s.helpers.Config.HostNode, "backup.store", HostOperation{Path: path, Name: entry.GetAttributeValue("name"), Input: hostInput(backup), Actor: actor, IP: ip}, nil)
		if e == nil {
			s.audit.Success(actor, "gpo.backup", entry.DN+" -> "+path, ip)
		}
		return e
	}
	dest := filepath.Join(path, "policy", entry.GetAttributeValue("name"))
	if err = os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dest, "sambaadm-backup.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	s.audit.Success(actor, "gpo.backup", entry.DN+" -> "+dest, ip)
	return nil
}
func (s *GPOService) restoreNative(ctx context.Context, name, path, actor, ip string) error {
	if s.helpers != nil && !strings.HasPrefix(path, "/") {
		return fmt.Errorf("backup path must be absolute on helper node (~ is not expanded); use the policy/{GUID} directory under helper.backup_root")
	}
	var b policyBackup
	var err error
	if s.helpers != nil {
		err = s.helpers.Call(ctx, s.helpers.Config.HostNode, "backup.load", HostOperation{Path: path}, &b)
		if err != nil {
			return err
		}
	} else {
		f, err := os.Open(filepath.Join(path, "sambaadm-backup.json"))
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Size() > 100<<20 {
			return fmt.Errorf("backup too large")
		}
		if err = json.NewDecoder(f).Decode(&b); err != nil {
			return err
		}
	}
	return s.restorePolicySnapshot(ctx, name, b, actor, ip)
}

func (s *GPOService) restorePolicySnapshot(ctx context.Context, name string, b policyBackup, actor, ip string) error {
	var err error
	if b.Format != 1 {
		return fmt.Errorf("unsupported backup format")
	}
	realm, err := s.domainDNS(ctx)
	if err != nil {
		return err
	}
	if !strings.EqualFold(realm, b.Domain) {
		return fmt.Errorf("backup belongs to another domain")
	}
	paths := map[string]bool{}
	for p := range b.Files {
		paths[p] = true
	}
	for p := range b.Permissions {
		paths[p] = true
	}
	for path := range paths {
		if path == "" || strings.Contains(path, "\\") || strings.HasPrefix(path, "/") || strings.Contains(path, ":") {
			return fmt.Errorf("invalid backup path")
		}
		for _, part := range strings.Split(path, "/") {
			if part == "" || part == "." || part == ".." {
				return fmt.Errorf("invalid backup path")
			}
		}
	}
	if _, ok := b.Files["GPT.INI"]; !ok {
		return fmt.Errorf("backup missing GPT.INI")
	}
	if _, err = s.createNative(ctx, name, actor, ip); err != nil {
		return err
	}
	entry, err := s.policyEntry(ctx, name)
	if err != nil {
		return err
	}
	remotePath, err := s.policyPath(ctx, entry)
	if err != nil {
		return err
	}
	err = s.sysvol(ctx, s.remote, s.gpoCfg.SMBPort, func(share *sysvolShare) error {
		for name, data := range b.Files {
			full := remotePath + "\\" + strings.ReplaceAll(name, "/", "\\")
			i := strings.LastIndex(full, "\\")
			if e := share.MkdirAll(full[:i], 0755); e != nil {
				return e
			}
			if e := share.WriteFile(full, data, 0644); e != nil {
				return e
			}
		}
		if len(b.ACL) > 0 {
			if e := share.SetSecurityInfoRaw(remotePath, smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation|0x80000000, adremote.SecurityBytes(b.ACL)); e != nil {
				return e
			}
		}
		if e := applySnapshotPermissions(share, remotePath, b); e != nil {
			return e
		}

		req := ldap.NewModifyRequest(entry.DN, nil)
		for _, key := range backupAttrs {
			if key != "displayName" {
				req.Replace(key, b.Attributes[key])
			}
		}
		return s.ldap.Modify(ctx, req)
	})
	if err != nil {
		return fmt.Errorf("restore incomplete; new unlinked GPO %s retained for recovery: %w", entry.DN, err)
	}
	s.audit.Success(actor, "gpo.restore", entry.DN, ip)
	return nil
}

func applySnapshotPermissions(share *sysvolShare, root string, b policyBackup) error {
	paths := make([]string, 0, len(b.Permissions))
	for p := range b.Permissions {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool { return strings.Count(paths[i], "/") < strings.Count(paths[j], "/") })
	for _, p := range paths {
		full := root + "\\" + strings.ReplaceAll(p, "/", "\\")
		if _, isFile := b.Files[p]; !isFile {
			if err := share.MkdirAll(full, 0755); err != nil {
				return err
			}
		}
		if err := share.SetSecurityInfoRaw(full, smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation|0x80000000, adremote.SecurityBytes(b.Permissions[p])); err != nil {
			return err
		}
	}
	return nil
}
