package service

import (
	"encoding/json"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestComputerAccountStatus(t *testing.T) {
	for _, tc := range []struct {
		name, flags string
		want        any
	}{
		{"enabled workstation", "4096", true},
		{"disabled workstation", "4098", false},
		{"read-only controller", "67112960", true},
		{"missing status", "", nil},
		{"invalid status", "invalid", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := ldap.NewEntry("CN=PC,DC=example,DC=com", map[string][]string{
				"samAccountName": {"PC$"},
			})
			if tc.flags != "" {
				entry.Attributes = append(entry.Attributes, ldap.NewEntryAttribute("UserAccountControl", []string{tc.flags}))
			}
			raw, err := json.Marshal(entryToComputer(entry))
			if err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatal(err)
			}
			got, present := result["enabled"]
			if got != tc.want || present != (tc.want != nil) {
				t.Fatalf("enabled = %v (present %t), want %v", got, present, tc.want)
			}
		})
	}
}
