package ldap

import (
	"errors"
	"github.com/go-ldap/ldap/v3"
	"testing"
)

func TestServiceSearchRetry(t *testing.T) {
	for _, tc := range []struct {
		service bool
		code    uint16
		want    int
	}{{true, ldap.LDAPResultBusy, 2}, {true, ldap.LDAPResultInvalidCredentials, 1}, {false, ldap.ErrorNetwork, 1}} {
		n := 0
		retryLDAPRead(t.Context(), tc.service, func() (int, error) {
			n++
			if n == 1 {
				return n, ldap.NewError(tc.code, errors.New("test"))
			}
			return n, nil
		})
		if n != tc.want {
			t.Fatal(tc, n)
		}
	}
}
