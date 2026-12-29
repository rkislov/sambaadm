package monitoring

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMatchingTemplates(t *testing.T) {
	seen := map[string]bool{}
	for origin, instance := range map[string]string{
		"https://dc.example.com/": "dc.example.com:443",
		"https://192.0.2.1:8081":  "192.0.2.1:8081",
		"https://[2001:db8::1]":   "[2001:db8::1]:443",
		"https://[::1]:8443":      "[::1]:8443",
	} {
		job, err := Download("prometheus.yml", origin)
		if err != nil || !strings.Contains(job, "targets: ['"+instance+"']") {
			t.Fatal(origin, job, err)
		}
		raw, err := Download("grafana.json", origin)
		var dashboard struct {
			UID    string
			Panels []struct{ Targets []struct{ Expr string } }
			Links  []struct{ URL string }
		}
		if err != nil || json.Unmarshal([]byte(raw), &dashboard) != nil ||
			dashboard.UID == "" || len(dashboard.UID) > 40 || seen[dashboard.UID] ||
			len(dashboard.Links) != 1 || dashboard.Links[0].URL != strings.TrimSuffix(origin, "/")+"/operations/health" ||
			len(dashboard.Panels) != 12 {
			t.Fatal(origin, err)
		}
		seen[dashboard.UID] = true
		for _, panel := range dashboard.Panels {
			if len(panel.Targets) != 1 || !strings.HasSuffix(panel.Targets[0].Expr, `{instance="`+instance+`"}`) {
				t.Fatal(origin, panel)
			}
		}
	}
}
