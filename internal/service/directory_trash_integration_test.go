package service

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	ldapproto "sambaadm/internal/ldap"
)

func TestIntegrationDirectoryTrash(t *testing.T) {
	services, cfg := integrationServices(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	client := services.Users.ldap
	trash := NewDirectoryTrash(client, services.Audit)
	name := fmt.Sprintf("trash, %d", time.Now().UnixNano())
	ou := BuildDN("OU", name, cfg.BaseDN)
	parent := "CN=Computers," + cfg.BaseDN
	pc := BuildDN("CN", name, parent)
	userDN := BuildDN("CN", name, "CN=Users,"+cfg.BaseDN)
	group := BuildDN("CN", name, cfg.BaseDN)
	for _, test := range []struct {
		dn, class, account, attribute, value string
	}{
		{dn: ou, class: "organizationalUnit"},
		{dn: userDN, class: "user", account: "trash-user", attribute: "userAccountControl", value: "544"},
		{dn: pc, class: "computer", account: "trash-pc$", attribute: "userAccountControl", value: "4096"},
		{dn: group, class: "group", account: "trash-grp"},
	} {
		t.Run(test.class, func(t *testing.T) {
			attrs := []ldap.Attribute{{Type: "objectClass", Vals: []string{test.class}}}
			if test.account != "" {
				attrs = append(attrs, ldap.Attribute{Type: "sAMAccountName", Vals: []string{test.account}})
			}
			if test.attribute != "" {
				attrs = append(attrs, ldap.Attribute{Type: test.attribute, Vals: []string{test.value}})
			}
			if err := client.Add(ctx, test.dn, attrs); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Delete(context.Background(), test.dn) })
			lookup := ldapproto.SearchOptions{BaseDN: test.dn, Scope: ldapproto.ScopeBase(), Attributes: []string{"objectGUID", "objectSid", "userAccountControl"}}
			before, err := client.SearchOne(ctx, lookup)
			if err != nil {
				t.Fatal(err)
			}
			guid := hex.EncodeToString(before.GetRawAttributeValue("objectGUID"))
			if err := client.Delete(ctx, test.dn); err != nil {
				t.Fatal(err)
			}
			items, err := trash.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, item := range items {
				if item.GUID == guid {
					found = item.Name == name && !item.Changed.IsZero()
				}
			}
			if !found {
				t.Fatal("deleted object missing or incorrect")
			}
			if test.class == "organizationalUnit" {
				if err := client.Add(ctx, test.dn, attrs); err != nil {
					t.Fatal(err)
				}
				blocked, err := trash.Preview(ctx, guid)
				if err != nil || blocked.BlockReason != "trash.nameOccupied" || blocked.Revision != "" {
					t.Fatalf("occupied DN preview: %+v, %v", blocked, err)
				}
				if err := client.Delete(ctx, test.dn); err != nil {
					t.Fatal(err)
				}
			}
			plan, err := trash.Preview(ctx, guid)
			if err != nil || plan.Revision == "" {
				t.Fatalf("preview: %+v, %v", plan, err)
			}
			if err := trash.Restore(ctx, guid, "stale", "test", ""); err == nil {
				t.Fatal("stale revision accepted")
			}
			if err := trash.Restore(ctx, guid, plan.Revision, "test", ""); err != nil {
				t.Fatal(err)
			}
			after, err := client.SearchOne(ctx, lookup)
			if err != nil {
				t.Fatal(err)
			}
			for _, attr := range []string{"objectGUID", "objectSid"} {
				if before.GetAttributeValue(attr) != after.GetAttributeValue(attr) {
					t.Fatalf("%s changed", attr)
				}
			}
			if test.class == "computer" && after.GetAttributeValue("userAccountControl") != "4098" ||
				test.class == "user" && after.GetAttributeValue("userAccountControl") != "546" {
				t.Fatalf("unexpected restored UAC: %q", after.GetAttributeValue("userAccountControl"))
			}
			if _, err := trash.Preview(ctx, guid); err == nil {
				t.Fatal("restored object remained in trash")
			}
		})
	}
}
