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
			len(dashboard.Panels) != 32 {
			t.Fatal(origin, err)
		}
		seen[dashboard.UID] = true
		for _, panel := range dashboard.Panels {
			for _, target := range panel.Targets {
				if !strings.HasSuffix(target.Expr, `{instance="`+instance+`"}`) {
					t.Fatal(origin, panel)
				}
			}
		}
	}
}

func TestGrafanaLayout(t *testing.T) {
	var d struct {
		Panels []struct {
			ID      int
			Type    string
			GridPos struct{ X, Y, W, H int }
			Targets []struct {
				LegendFormat   string
				Instant, Range bool
			}
			FieldConfig struct {
				Defaults struct {
					NoValue  string
					Mappings []struct {
						Options json.RawMessage
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(grafana), &d); err != nil {
		t.Fatal(err)
	}
	used := map[[2]int]int{}
	ids := map[int]bool{}
	for _, p := range d.Panels {
		pos := p.GridPos
		if (p.ID <= 20 && pos.Y+pos.H > 34) || (p.ID > 20 && pos.Y < 34) {
			t.Fatalf("panel %d crosses the overview boundary", p.ID)
		}
		wantQueries := 1
		if p.ID == 23 {
			wantQueries = 3
		}
		if p.ID < 1 || p.ID > 32 || ids[p.ID] || pos.X < 0 || pos.Y < 0 || pos.W < 1 || pos.H < 1 || pos.X+pos.W > 24 || len(p.Targets) != wantQueries {
			t.Fatalf("invalid panel %d", p.ID)
		}
		ids[p.ID] = true
		for x := pos.X; x < pos.X+pos.W; x++ {
			for y := pos.Y; y < pos.Y+pos.H; y++ {
				key := [2]int{x, y}
				if prev := used[key]; prev != 0 {
					t.Fatalf("overlapping panels %d and %d", prev, p.ID)
				}
				used[key] = p.ID
			}
		}
		target := p.Targets[0]
		expected := "stat"
		switch {
		case p.ID == 23:
			expected = "table"
		case p.ID <= 6 || p.ID == 21 || p.ID == 22 || p.ID == 28 || p.ID == 31:
			expected = "state-timeline"
		case p.ID == 7 || p.ID == 24:
			expected = "bargauge"
		case p.ID == 8 || p.ID >= 25:
			expected = "timeseries"
		}
		instant := expected == "table" || expected == "stat" || expected == "bargauge"
		defs := p.FieldConfig.Defaults
		if p.Type != expected || instant != target.Instant || instant == target.Range || p.ID <= 8 && target.LegendFormat != "{{dc}}" || defs.NoValue == "" {
			t.Fatalf("invalid presentation %d", p.ID)
		}
		if p.ID <= 6 || p.ID == 11 {
			if len(defs.Mappings) == 0 {
				t.Fatal(p.ID)
			}
			var opts map[string]struct{ Text, Color string }
			if err := json.Unmarshal(defs.Mappings[0].Options, &opts); err != nil {
				t.Fatal(err)
			}
			if opts["0"].Text == opts["1"].Text || opts["0"].Color != "red" || opts["1"].Color != "green" {
				t.Fatal(p.ID)
			}
		}
	}
	if len(ids) != 32 {
		t.Fatal(ids)
	}
}
