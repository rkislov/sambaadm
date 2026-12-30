package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestFactorEnrollmentValidation(t *testing.T) {
	a := AuthConfig{TOTPEnv: "SAMBAADM_TEST_FACTORS"}
	key := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	id := strings.Repeat("a", 32)
	for _, raw := range []string{"", "{}", fmt.Sprintf("{%q:%q}", id, key[:8]), fmt.Sprintf("{%q:%q}", strings.ToUpper(id), key), fmt.Sprintf("{%q:%q,%q:%q}", id, key, strings.Repeat("b", 32), key)} {
		t.Setenv(a.TOTPEnv, raw)
		if keys, e := a.FactorKeys(); keys != nil || e == nil || strings.Contains(e.Error(), key) {
			t.Fatal("invalid enrollments must fail without exposing secrets")
		}
	}
	t.Setenv(a.TOTPEnv, fmt.Sprintf("{%q:%q}", id, key))
	if keys, e := a.FactorKeys(); e != nil || keys[id] != key {
		t.Fatal("valid enrollment rejected")
	}
}
func TestWebArchiveAndTimeValidation(t *testing.T) {
	var test Config
	test.Server.Metrics = true
	for _, addr := range []string{"0.0.0.0:9108", "[::]:9108", "192.0.2.1:8081", ":9108", "localhost:9108", "127.0.0.1:0", "127.0.0.1:66000"} {
		test.Server.MetricsHTTPListen = addr
		if test.ValidateWeb() == nil {
			t.Fatal(addr)
		}
	}
	for _, addr := range []string{"[::1]:9108", "127.0.0.1:9108", "10.1.0.8:9108"} {
		test.Server.MetricsHTTPListen = addr
		if e := test.ValidateWeb(); e != nil {
			t.Fatal(addr, e)
		}
	}
	test.Server.Metrics = false
	if test.ValidateWeb() == nil {
		t.Fatal("metrics disabled")
	}
	c := &Config{}
	for _, a := range []ArchiveTarget{{Directory: "relative"}, {RetentionDays: -1}, {RetentionWeeks: 1}, {RetentionDays: 1, RetentionMonths: 121}, {Directory: "/backup", Endpoint: "s3.example.org"}, {Endpoint: "https://s3.example.org", Bucket: "ad", AccessEnv: "ACCESS", SecretEnv: "SECRET"}, {Bucket: "ad"}} {
		c.Server.Archive = a
		if c.ValidateWeb() == nil {
			t.Fatalf("invalid target accepted %+v", a)
		}
	}
	c.Server.Archive = ArchiveTarget{Endpoint: "s3.example.org:9000", Bucket: "backups", AccessEnv: "ACCESS", SecretEnv: "SECRET"}
	c.Server.OfficeHours = "09:00-18:00"
	if c.ValidateWeb() == nil {
		t.Fatal("missing zone")
	}
	c.Server.Timezone = "Europe/Moscow"
	if e := c.ValidateWeb(); e != nil {
		t.Fatal(e)
	}
	c.Server.OfficeHours = "09:00-09:00"
	if c.ValidateWeb() == nil {
		t.Fatal("zero interval")
	}
}
