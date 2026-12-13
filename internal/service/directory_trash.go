package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"sambaadm/internal/audit"
	ldapproto "sambaadm/internal/ldap"
)

type DirectoryTrash struct {
	ldap interface {
		BaseDN() string
		Search(context.Context, ldapproto.SearchOptions) ([]*ldap.Entry, error)
		SearchOne(context.Context, ldapproto.SearchOptions) (*ldap.Entry, error)
		Modify(context.Context, *ldap.ModifyRequest) error
	}
	audit *audit.Logger
}

func NewDirectoryTrash(client *ldapproto.Client, logger *audit.Logger) *DirectoryTrash {
	return &DirectoryTrash{ldap: client, audit: logger}
}

type DeletedDirectoryObject struct {
	GUID, Name, Class, Parent, OriginalDN string
	Changed                               time.Time
	Account                               bool
	BlockReason                           string
	deletedDN, usn, accountName           string
	disabledFlags                         uint64
}

type DirectoryTrashPlan struct {
	DeletedDirectoryObject
	Revision string
}

func deletedDirectoryObject(entry *ldap.Entry, base *ldap.DN) DeletedDirectoryObject {
	attr := entry.GetEqualFoldAttributeValue
	object := DeletedDirectoryObject{
		GUID:        hex.EncodeToString(entry.GetEqualFoldRawAttributeValue("objectGUID")),
		Parent:      attr("lastKnownParent"),
		deletedDN:   entry.DN,
		usn:         attr("uSNChanged"),
		accountName: attr("sAMAccountName"),
	}
	object.Changed, _ = time.Parse("20060102150405Z", attr("whenChanged"))
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	if len(classes) != 0 {
		object.Class = classes[len(classes)-1]
	}
	rdn := cnFromDN(entry.DN)
	name, _, mangled := strings.Cut(rdn, "\nDEL:")
	if saved := attr("msDS-LastKnownRDN"); saved != "" {
		name = saved
	}
	object.Name = name

	// Other classes can have dependencies that an LDAP reanimation cannot recover.
	var rdnType string
	switch strings.ToLower(object.Class) {
	case "user", "computer":
		object.Account = true
		rdnType = "CN"
		flags, err := strconv.ParseUint(attr("userAccountControl"), 10, 32)
		const (
			temporaryDuplicate = 0x100
			interdomainTrust   = 0x800
			serverTrust        = 0x2000
			partialSecrets     = 0x4000000
		)
		const accountTypes = temporaryDuplicate | ldapproto.UACNormalAccount | interdomainTrust |
			ldapproto.UACWorkstationTrustAccount | serverTrust | partialSecrets
		expected := uint64(ldapproto.UACNormalAccount)
		if strings.EqualFold(object.Class, "computer") {
			expected = ldapproto.UACWorkstationTrustAccount
		}
		if err != nil || flags&accountTypes != expected {
			object.BlockReason = "trash.accountType"
		}
		object.disabledFlags = flags | ldapproto.UACAccountDisable
	case "group", "container":
		rdnType = "CN"
	case "organizationalunit":
		rdnType = "OU"
	default:
		object.BlockReason = "trash.unsupported"
	}

	parent, err := ldap.ParseDN(object.Parent)
	if err == nil && (base.EqualFold(parent) || base.AncestorOfFold(parent)) {
		if mangled && name != "" && rdnType != "" {
			object.OriginalDN = BuildDN(rdnType, name, object.Parent)
		}
	}
	_, usnErr := strconv.ParseUint(object.usn, 10, 64)
	if object.BlockReason == "" && (object.OriginalDN == "" || usnErr != nil) {
		object.BlockReason = "trash.missingMetadata"
	}
	return object
}

func (s *DirectoryTrash) search(ctx context.Context, guid string) ([]DeletedDirectoryObject, error) {
	base, err := ldap.ParseDN(s.ldap.BaseDN())
	if err != nil || len(base.RDNs) == 0 {
		return nil, fmt.Errorf("invalid domain DN")
	}
	filter := "(isDeleted=TRUE)"
	maxEntries := 0
	if guid != "" {
		match, err := objectGUIDFilter(guid)
		if err != nil {
			return nil, err
		}
		filter = "(&" + filter + match + ")"
		maxEntries = 1
	}
	entries, err := s.ldap.Search(ctx, ldapproto.SearchOptions{
		Filter: filter, MaxEntries: maxEntries,
		Attributes: []string{"objectGUID", "objectClass", "isDeleted", "lastKnownParent", "msDS-LastKnownRDN", "whenChanged", "uSNChanged", "userAccountControl", "sAMAccountName"},
		Controls:   []ldap.Control{ldap.NewControlString(showDeletedOID, true, "")},
	})
	if err != nil {
		return nil, err
	}
	deletedContainer, _ := ldap.ParseDN("CN=Deleted Objects," + s.ldap.BaseDN())
	objects := make([]DeletedDirectoryObject, 0, len(entries))
	for _, entry := range entries {
		dn, err := ldap.ParseDN(entry.DN)
		if err != nil || !base.AncestorOfFold(dn) || deletedContainer.EqualFold(dn) ||
			!strings.EqualFold(entry.GetEqualFoldAttributeValue("isDeleted"), "TRUE") ||
			len(entry.GetEqualFoldRawAttributeValue("objectGUID")) != 16 {
			continue
		}
		objects = append(objects, deletedDirectoryObject(entry, base))
	}
	return objects, nil
}

func (s *DirectoryTrash) List(ctx context.Context) ([]DeletedDirectoryObject, error) {
	objects, err := s.search(ctx, "")
	sort.Slice(objects, func(i, j int) bool {
		if objects[i].Changed.Equal(objects[j].Changed) {
			return objects[i].GUID < objects[j].GUID
		}
		return objects[i].Changed.After(objects[j].Changed)
	})
	return objects, err
}

func (s *DirectoryTrash) Preview(ctx context.Context, guid string) (*DirectoryTrashPlan, error) {
	if guid == "" {
		return nil, fmt.Errorf("missing object GUID")
	}
	objects, err := s.search(ctx, guid)
	if err != nil {
		return nil, err
	}
	if len(objects) == 0 {
		return nil, fmt.Errorf("deleted object is no longer available")
	}
	plan := &DirectoryTrashPlan{DeletedDirectoryObject: objects[0]}
	if plan.BlockReason != "" {
		return plan, nil
	}
	parent, err := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{
		BaseDN: plan.Parent, Scope: ldapproto.ScopeBase(), Attributes: []string{"objectGUID"},
	})
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		plan.BlockReason = "trash.parentMissing"
		return plan, nil
	}
	if err != nil {
		return nil, err
	}
	parentGUID := parent.GetEqualFoldRawAttributeValue("objectGUID")
	if len(parentGUID) != 16 {
		return nil, fmt.Errorf("parent GUID unavailable")
	}
	_, err = s.ldap.SearchOne(ctx, ldapproto.SearchOptions{
		BaseDN: plan.OriginalDN, Scope: ldapproto.ScopeBase(), Attributes: []string{"1.1"},
	})
	if err == nil {
		plan.BlockReason = "trash.nameOccupied"
		return plan, nil
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, err
	}
	if plan.accountName != "" {
		_, err := s.ldap.SearchOne(ctx, ldapproto.SearchOptions{
			Filter: "(sAMAccountName=" + ldap.EscapeFilter(plan.accountName) + ")", Attributes: []string{"1.1"},
		})
		if err == nil {
			plan.BlockReason = "trash.accountOccupied"
			return plan, nil
		}
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, err
		}
	}
	hash := sha256.Sum256([]byte(strings.Join([]string{
		plan.GUID, plan.deletedDN, plan.usn, plan.OriginalDN, hex.EncodeToString(parentGUID),
	}, "\x00")))
	plan.Revision = hex.EncodeToString(hash[:])
	return plan, nil
}

func (s *DirectoryTrash) Restore(ctx context.Context, guid, revision, actor, ip string) (err error) {
	defer func() {
		if s.audit == nil {
			return
		}
		if err != nil {
			s.audit.Failure(actor, "directory.trash.restore", guid, ip, err)
		} else {
			s.audit.Success(actor, "directory.trash.restore", guid, ip)
		}
	}()
	plan, err := s.Preview(ctx, guid)
	if err != nil {
		return err
	}
	if plan.Revision == "" || plan.Revision != revision {
		return fmt.Errorf("restore preview changed; preview again")
	}
	controls, err := assertion(plan.usn)
	if err != nil {
		return err
	}
	req := reanimateObjectRequest(plan.deletedDN, plan.OriginalDN)
	req.Controls = append(req.Controls, controls...)
	if err := s.ldap.Modify(ctx, req); err != nil {
		return err
	}
	if !plan.Account {
		return nil
	}

	// Samba validates UAC against a live entry, so disable after reanimation.
	// Use a GUID address to avoid modifying a replacement at the original DN.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	raw, _ := hex.DecodeString(plan.GUID)
	identity := "<GUID=" + rodcGUIDString(raw) + ">"
	disable := ldap.NewModifyRequest(identity, nil)
	disable.Replace("userAccountControl", []string{strconv.FormatUint(plan.disabledFlags, 10)})
	if err := s.ldap.Modify(ctx, disable); err != nil {
		return fmt.Errorf("object restored at %s; disabling the account failed: %w", plan.OriginalDN, err)
	}
	return nil
}
