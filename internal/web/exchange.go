package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/opsdb"
)

// Imported inventories cannot authorize a management target.
func (s *Server) exchangeHosts() []string {
	hosts := []string{}
	for _, name := range append(s.fullBackupNodes(), s.cfg.Server.Workstations...) {
		name = strings.ToLower(name)
		if enrollmentDNS(name) {
			hosts = append(hosts, name)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
func (s *Server) ansibleList() map[string]any {
	hosts := s.exchangeHosts()
	vars := map[string]any{}
	for _, name := range hosts {
		vars[name] = map[string]string{"ansible_host": name}
	}
	return map[string]any{"_meta": map[string]any{"hostvars": vars}, "all": map[string]any{"children": []string{"sambaadm", "ungrouped"}}, "ungrouped": map[string]any{"hosts": []string{}}, "sambaadm": map[string]any{"hosts": hosts}}
}
func (s *Server) ansibleFeed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := os.Getenv("SAMBAADM_ANSIBLE_TOKEN")
	if r.TLS == nil || len(token) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, 200, s.ansibleList())
}

type computerPolicy struct {
	Name, ID, Status string
	Version          uint32
}

type deviceCertificate struct {
	Subject, Issuer string
	Until           time.Time
}
type windowsInventory struct {
	Admins                                       []string
	Certificates                                 []deviceCertificate
	Machine                                      bool
	UserAt                                       time.Time
	User                                         string
	UserPolicies                                 []computerPolicy
	Settings                                     []policySetting
	PendingUpdates                               *int
	History                                      []inventoryChange
	Node, OS, Vendor, Model, Serial, CPU, Source string
	Policies                                     []computerPolicy
	RAM                                          uint64
	At                                           time.Time
	Disks, Network, Packages                     []string
}

func parseWindows(raw string, now time.Time) (windowsInventory, error) {
	var item windowsInventory
	if len(raw) > 1<<20 || json.Unmarshal([]byte(strings.TrimPrefix(raw, "\ufeff")), &item) != nil || !enrollmentDNS(item.Node) || !strings.Contains(strings.ToLower(item.OS), "windows") || item.At.IsZero() || item.At.After(now.Add(5*time.Minute)) || len(item.Packages) > 5000 || len(item.Disks) > 128 || len(item.Network) > 256 {
		return item, errOperation
	}
	item.Node = strings.ToLower(item.Node)
	item.Source = "file"
	item.History = nil
	item.UserAt = time.Time{}
	if item.Machine && (item.User != "" || len(item.UserPolicies) > 0) {
		return item, errOperation
	}
	if !item.Machine && item.User != "" {
		item.UserAt = item.At
	}
	if len(item.Admins) > 256 || len(item.Certificates) > 128 {
		return item, errOperation
	}
	for _, v := range item.Certificates {
		if v.Until.IsZero() || len(v.Subject)+len(v.Issuer) > 2048 || strings.ContainsAny(v.Subject+v.Issuer, "\r\n\x00") {
			return item, errOperation
		}
	}
	if len(item.Settings) > 2048 || len(item.User) > 256 || strings.ContainsAny(item.User, "\x00\r\n") || item.PendingUpdates != nil && (*item.PendingUpdates < 0 || *item.PendingUpdates > 100000) {
		return item, errOperation
	}
	for _, v := range item.Settings {
		if item.Machine && v.Scope == "user" || !slices.Contains([]string{"computer", "user"}, v.Scope) || v.Key == "" || v.GPO == "" || len(v.Key+v.Name+v.GPO) > 1024 || strings.ContainsAny(v.Key+v.Name+v.GPO, "\x00\r\n") || v.Priority < 1 || v.Priority > 65535 {
			return item, errOperation
		}
	}
	if len(item.Policies) > 1024 || len(item.UserPolicies) > 1024 {
		return item, errOperation
	}
	for _, p := range slices.Concat(item.Policies, item.UserPolicies) {
		if len(p.Name) > 512 || len(p.ID) > 512 || strings.TrimSpace(p.Name) == "" || strings.ContainsAny(p.Name+p.ID, "\r\n\x00") || !slices.Contains([]string{"applied", "disabled", "denied", "filtered", "unknown"}, p.Status) {
			return item, errOperation
		}
	}
	for _, list := range [][]string{{item.OS, item.Vendor, item.Model, item.Serial, item.CPU}, item.Disks, item.Network, item.Packages, item.Admins} {
		for _, v := range list {
			if len(v) > 512 || strings.ContainsAny(v, "\r\n\x00") {
				return item, errOperation
			}
		}
	}
	return item, nil
}

type virtualMachine struct {
	Name               string
	VMID               int
	Node, Type, Status string
}

func proxmoxMatches(raw string, hosts []string) (map[string][]virtualMachine, error) {
	var list struct{ Data []virtualMachine }
	if json.Unmarshal([]byte(raw), &list) != nil || list.Data == nil || len(list.Data) > 10000 {
		return nil, errOperation
	}
	names := map[string][]string{}
	for _, host := range hosts {
		short, _, _ := strings.Cut(host, ".")
		names[short] = append(names[short], host)
		names[host] = []string{host}
	}
	matches := map[string][]virtualMachine{}
	for _, vm := range list.Data {
		if vm.Type != "qemu" && vm.Type != "lxc" || vm.VMID <= 0 {
			continue
		}
		h := names[strings.ToLower(vm.Name)]
		if len(h) == 1 {
			matches[h[0]] = append(matches[h[0]], vm)
		}
	}
	return matches, nil
}

var zabbixID = regexp.MustCompile("^[1-9][0-9]{0,18}$")

func createMonitorHost(ctx context.Context, node string) error {
	group, template := os.Getenv("SAMBAADM_ZABBIX_GROUP_ID"), os.Getenv("SAMBAADM_ZABBIX_TEMPLATE_ID")
	if !zabbixID.MatchString(group) || !zabbixID.MatchString(template) {
		return errors.New("Укажите числовые идентификаторы группы и шаблона Zabbix")
	}
	params := map[string]any{"host": node, "groups": []map[string]string{{"groupid": group}}, "templates": []map[string]string{{"templateid": template}}}
	raw, e := connector(ctx, "ZABBIX", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "host.create", "params": params})
	if e != nil {
		return e
	}
	var answer struct {
		ID     int
		Error  json.RawMessage
		Result struct{ HostIDs []string }
	}
	if json.Unmarshal(raw, &answer) != nil || len(answer.Error) != 0 || answer.ID != 1 || len(answer.Result.HostIDs) != 1 || !zabbixID.MatchString(answer.Result.HostIDs[0]) {
		return errors.New("Zabbix не подтвердил создание. Проверьте узел перед повтором")
	}
	return nil
}
func glpiInventory(d fleetSnapshot) map[string]any {
	return map[string]any{"action": "inventory", "deviceid": "sambaadm-" + d.Node, "itemtype": "Computer", "partial": true, "content": map[string]any{
		"versionclient": "sambaadm", "hardware": map[string]string{"name": d.Node},
		"bios":            map[string]string{"smanufacturer": d.Vendor, "smodel": d.Model, "ssn": d.Serial},
		"operatingsystem": map[string]string{"name": d.OS},
	}}
}
func (s *Server) exchange(ctx context.Context, db *opsdb.Store, in controlInput, actor string) (any, error) {
	hosts := s.exchangeHosts()
	now := time.Now().UTC()
	switch in.Action {
	case "":
		history, e := records(ctx, db, "exchangeLog", 50)
		if e != nil {
			return nil, e
		}
		win, e := db.Index(ctx, "windowsInventory")
		if e != nil {
			return nil, e
		}
		agents, e := db.Index(ctx, windowsAgentKind)
		names := make([]string, 0, len(win))
		for name := range win {
			names = append(names, name)
		}
		slices.Sort(names)
		return map[string]any{"Hosts": hosts, "Windows": names, "Received": win, "Agents": agents, "History": history, "Ansible": s.ansibleList()}, e
	case "issueWindows", "revokeWindows":
		return changeWindowsAgent(ctx, db, in)
	case "proxmox":
		return proxmoxMatches(in.File, hosts)
	case "windows":
		item, e := parseWindows(in.File, now)
		if e != nil || !in.Confirm {
			return nil, errOperation
		}
		return item, saveWindows(ctx, db, item, now)
	case "readWindows":
		var item windowsInventory
		_, e := db.Get(ctx, "windowsInventory", in.ID, &item)
		return item, e
	case "glpi", "glpi-send":
		var d fleetSnapshot
		if in.Kind == "windows" {
			var item windowsInventory
			if _, e := db.Get(ctx, "windowsInventory", in.ID, &item); e != nil {
				return nil, e
			}
			d = fleetSnapshot{Node: item.Node, OS: item.OS, Vendor: item.Vendor, Model: item.Model, Serial: item.Serial}
		} else if _, e := db.Get(ctx, "device", in.ID, &d); e != nil || !slices.Contains(hosts, in.ID) || d.Node != in.ID || !d.OK {
			return nil, errors.New("Сначала выполните инвентаризацию узла")
		}
		payload := glpiInventory(d)
		if in.Action == "glpi-send" {
			if !in.Confirm {
				return nil, errOperation
			}
			_, e := connector(ctx, "GLPI", payload)
			if e == nil {
				e = logRecord(ctx, db, "exchangeLog", map[string]any{"Node": d.Node, "Actor": actor, "Kind": "GLPI", "OK": true})
			}
			return e == nil, e
		}
		return payload, nil
	case "zabbix":
		if !in.Confirm || !slices.Contains(hosts, in.ID) {
			return nil, errOperation
		}
		e := createMonitorHost(ctx, in.ID)
		audit := logRecord(ctx, db, "exchangeLog", map[string]any{"Service": "Zabbix", "Node": in.ID, "Actor": actor, "OK": e == nil})
		if e != nil {
			return nil, e
		}
		if audit != nil {
			return nil, errors.New("Узел создан, журнал недоступен. Не повторяйте запрос")
		}
		return true, nil
	}
	return nil, errOperation
}
