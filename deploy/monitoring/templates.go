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
	host, err := Target(origin)
	if err != nil {
		return "", err
	}
	instance := host
	if !strings.Contains(host, ":") || strings.HasSuffix(host, "]") {
		instance += ":443"
	}
	switch name {
	case "zabbix.json":
		return strings.ReplaceAll(zabbix, "panel.example.org:8443", host), nil
	case "prometheus.yml":
		return strings.ReplaceAll(prometheus, "panel.example.org:8443", instance), nil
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
		dashboard["links"] = []map[string]any{{
			"type": "link", "title": "Открыть sambaadm", "targetBlank": true,
			"url": "https://" + host + "/operations/health",
		}}
		data, err := json.MarshalIndent(dashboard, "", "  ")
		return string(data), err
	default:
		return "", fmt.Errorf("Неизвестный шаблон")
	}
}
