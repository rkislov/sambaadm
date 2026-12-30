// Package monitoring prepares the shipped dashboards for a single panel.
package monitoring

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

//go:embed zabbix.json
var zabbix string

//go:embed grafana.json
var grafana string

//go:embed grafana-alerts.json
var grafanaAlerts string

//go:embed prometheus-rules.yml
var promRules string

//go:embed prometheus.yml
var prometheus string

var label = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var metric = regexp.MustCompile(`("expr"\s*:\s*"(?:time\(\) - )?sambaadm_[a-z0-9_]+)"`)

// Target only accepts a bare HTTPS origin. The returned host:port is also
// used as the Prometheus instance label and must be safe in YAML and PromQL.
func Target(origin string) (string, error) {
	u, err := url.Parse(origin)
	invalid := fmt.Errorf("Укажите HTTPS-адрес панели без пути, параметров и учётных данных")
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || strings.ContainsAny(origin, "?#%\r\n\t") || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		if !strings.HasPrefix(u.Host, "[") {
			return "", invalid
		}
	} else {
		if len(host) > 253 || strings.ContainsAny(u.Host, "[]") {
			return "", invalid
		}
		for _, part := range strings.Split(host, ".") {
			if !label.MatchString(part) {
				return "", invalid
			}
		}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "", invalid
		}
	}
	return u.Host, nil
}

func Download(name, origin string) (string, error) {
	return DownloadForListener(name, origin, false, "")
}

// DownloadForListener allows HTTP only for explicitly configured metrics ports.
// Dashboard navigation always points to the HTTPS panel, never the scrape port.
func DownloadForListener(name, origin string, allowHTTP bool, panel string) (string, error) {
	scheme, port := "https", ":443"
	if allowHTTP && strings.HasPrefix(origin, "http://") {
		scheme, port = "http", ":80"
		origin = "https://" + strings.TrimPrefix(origin, "http://")
	}
	host, err := Target(origin)
	if err != nil {
		return "", err
	}
	instance := host
	if !strings.Contains(host, ":") || strings.HasSuffix(host, "]") {
		instance += port
	}
	switch name {
	case "zabbix.json":
		return strings.ReplaceAll(zabbix, "https://panel.example.org:8443", scheme+"://"+host), nil
	case "prometheus.yml":
		return strings.ReplaceAll(strings.Replace(prometheus, "scheme: https", "scheme: "+scheme, 1), "panel.example.org:8443", instance), nil
	case "prometheus-rules.yml":
		return strings.ReplaceAll(promRules, "panel.example.org:8443", instance), nil
	case "grafana-alerts.json":
		digest := sha256.Sum256([]byte(instance))
		rules := strings.ReplaceAll(grafanaAlerts, "panel.example.org:8443", instance)
		rules = strings.ReplaceAll(rules, "sadm-", fmt.Sprintf("sadm-%x-", digest[:6]))
		return strings.ReplaceAll(rules, `"folder": "sambaadm"`, `"folder": "sambaadm `+instance+`"`), nil
	case "grafana.json":
		// Each query targets the instance scraped by the companion job.
		content := metric.ReplaceAllString(grafana, `$1{instance=\"`+instance+`\"}"`)
		var dashboard map[string]any
		if err := json.Unmarshal([]byte(content), &dashboard); err != nil {
			return "", err
		}
		dashboard["title"] = "sambaadm · " + host
		digest := sha256.Sum256([]byte(instance))
		dashboard["uid"] = fmt.Sprintf("sambaadm-%x", digest[:8])
		panelHost := host
		if scheme == "http" {
			panelHost, _ = Target(panel)
		}
		delete(dashboard, "links")
		if panelHost != "" {
			dashboard["links"] = []map[string]any{{
				"type": "link", "title": "Открыть sambaadm", "targetBlank": true,
				"url": "https://" + panelHost + "/operations/health",
			}}
		}
		data, err := json.MarshalIndent(dashboard, "", "  ")
		return string(data), err
	default:
		return "", fmt.Errorf("Неизвестный шаблон")
	}
}
