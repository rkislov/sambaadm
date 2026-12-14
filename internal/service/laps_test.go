package service

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
)

type lapsTestLDAP struct {
	t           *testing.T
	schema      []*ldap.Entry
	expirations map[string][]string
	writes      []*ldap.ModifyRequest
}

func (f *lapsTestLDAP) RootDSE(_ context.Context, attrs ...string) (*ldap.Entry, error) {
	f.t.Helper()
	if !reflect.DeepEqual(attrs, []string{"schemaNamingContext"}) {
		f.t.Fatalf("unexpected RootDSE attributes %v", attrs)
	}
	return ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=test"}}), nil
}

func (f *lapsTestLDAP) Search(_ context.Context, options ldapproto.SearchOptions) ([]*ldap.Entry, error) {
	f.t.Helper()
	if options.BaseDN == "CN=Schema,CN=Configuration,DC=test" {
		if _, err := ldap.CompileFilter(options.Filter); err != nil {
			f.t.Fatalf("invalid schema filter: %v", err)
		}
		return f.schema, nil
	}
	if options.Filter != "(&(objectClass=computer)(sAMAccountName=PC-01$))" {
		f.t.Fatalf("unexpected device filter: %s", options.Filter)
	}
	for _, name := range options.Attributes {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "password") && !strings.HasSuffix(lower, "expirationtime") ||
			strings.Contains(lower, "admpwd") && !strings.HasSuffix(lower, "expirationtime") {
			f.t.Fatalf("password requested from LDAP: %s", name)
		}
	}
	attrs := map[string][]string{
		"sAMAccountName": {"PC-01$"},
		"objectGUID":     {strings.Repeat("a", 16)},
	}
	for key, values := range f.expirations {
		attrs[key] = values
	}
	return []*ldap.Entry{ldap.NewEntry("CN=PC-01,DC=test", attrs)}, nil
}

func (f *lapsTestLDAP) Modify(_ context.Context, req *ldap.ModifyRequest) error {
	f.writes = append(f.writes, req)
	return nil
}

func lapsTestSchema(allowed ...string) []*ldap.Entry {
	entries := []*ldap.Entry{ldap.NewEntry("CN=Computer,CN=Schema,DC=test", map[string][]string{
		"lDAPDisplayName": {"computer"}, "mayContain": allowed,
	})}
	for _, attr := range allowed {
		entries = append(entries, ldap.NewEntry("CN="+attr+",CN=Schema,DC=test", map[string][]string{"lDAPDisplayName": {attr}}))
	}
	return entries
}

func TestLAPSSchemaAndRotation(t *testing.T) {
	windows, legacy := lapsModes[0], lapsModes[1]
	ctx := context.Background()
	fake := &lapsTestLDAP{t: t, schema: lapsTestSchema(windows.expiry, windows.password, legacy.expiry, legacy.password),
		expirations: map[string][]string{windows.expiry: {"134420256000000000"}, legacy.expiry: {"0"}}}
	svc := &LAPSService{ldap: fake}
	modes, err := svc.Schema(ctx)
	if err != nil || len(modes) != 2 {
		t.Fatalf("schema: %v, %v", modes, err)
	}
	device, err := svc.Computer(ctx, "PC-01", modes)
	if err != nil || len(device.Modes) != 2 {
		t.Fatalf("computer: %v, %v", device, err)
	}
	current, pending := device.Modes[0], device.Modes[1]
	if current.Revision == "" || current.Expires.IsZero() || !pending.Pending || pending.Revision != "" {
		t.Fatalf("incorrect status: %+v", device.Modes)
	}
	for _, request := range []struct{ mode, revision string }{
		{windows.ID, "stale"}, {legacy.ID, current.Revision}, {"unknown", current.Revision},
	} {
		if err := svc.RequestRotation(ctx, "PC-01", request.mode, request.revision, "admin", ""); err == nil {
			t.Fatalf("invalid request accepted: %+v", request)
		}
	}
	if len(fake.writes) != 0 {
		t.Fatal("invalid request reached LDAP write")
	}
	if err := svc.RequestRotation(ctx, "PC-01", windows.ID, current.Revision, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if len(fake.writes) != 1 {
		t.Fatalf("wrote %d times", len(fake.writes))
	}
	req := fake.writes[0]
	expected := ldap.NewModifyRequest("<GUID=61616161-6161-6161-6161-616161616161>", nil)
	expected.Delete(windows.expiry, []string{current.rawExpiry})
	expected.Add(windows.expiry, []string{"0"})
	if req.DN != expected.DN || !reflect.DeepEqual(req.Changes, expected.Changes) {
		t.Fatalf("rotation changed an unexpected target or attribute: %+v", req)
	}

	for _, attrs := range [][]string{nil, {windows.expiry}} {
		fake.schema = lapsTestSchema(attrs...)
		modes, err = svc.Schema(ctx)
		if err != nil || len(modes) != 0 {
			t.Fatalf("schema falsely detected for %v: %v, %v", attrs, modes, err)
		}
	}
}
