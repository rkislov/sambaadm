package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"sambaadm/internal/config"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type fleetSnapshot struct {
	CPU                                      string
	RAM                                      uint64
	ChangeCount                              int
	Node, OS, Vendor, Model, Serial, Version string
	At                                       time.Time
	OK, Reboot, LowSpace, PolicyFailure      bool
	Updates                                  int
}
type fleetFilter struct{ Text, OU, OS, Package, State string }
type fleetDevice struct {
	Forbidden      []string
	PackageUnknown bool
	fleetSnapshot
	DN, State                     string
	Registered, Wake, Workstation bool
}

func schedulableFleet(t service.FleetInput) bool {
	return slices.Contains([]string{"package", "service", "repository"}, t.Action) || t.Action == "station" && t.Target == "upgrade"
}
func saveFleetSnapshot(ctx context.Context, db *opsdb.Store, r fleetRow, now time.Time) error {
	v := r.Result
	a := fleetSnapshot{Node: r.Node, At: now, OK: r.Error == "", Version: r.Version, OS: v.OS, Vendor: v.Vendor, Model: v.Model, Serial: v.Serial, Reboot: v.RebootMarker, LowSpace: v.Disk > 0 && v.FreeDisk < v.Disk/10, PolicyFailure: strings.Contains(v.Policy, "Result=exit-code") || strings.Contains(v.Policy, "Result=timeout"), Updates: -1}
	if v.Updates != "" && len(v.Updates) < 32768 {
		n := 0
		for _, line := range strings.Split(v.Updates, "\n") {
			if strings.HasPrefix(line, "Inst ") {
				n++
			}
		}
		if n > 0 || strings.Contains(v.Updates, "0 upgraded,") {
			a.Updates = n
		}
	}
	// No sessions, journal contents or configuration files in the persisted index.
	if a.OK {
		a.CPU, a.RAM = v.CPU, v.RAM
		var detail estateDetail
		if _, e := db.Get(ctx, "stationPolicy", r.Node, &detail); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		detail.Admins = v.Admins
		detail.GPResult, detail.Policy = v.GPResult, v.Policy
		var old fleetSnapshot
		if _, e := db.Get(ctx, "device", r.Node, &old); e == nil && !old.At.IsZero() {
			var prior []string
			_, _ = db.Get(ctx, "packageIndex", r.Node, &prior)
			hw := func(d fleetSnapshot) equipment { return equipment{d.Vendor, d.Model, d.Serial, d.CPU, d.RAM} }
			detail.History = changes(detail.History, now, hw(old), hw(a), prior, v.Packages)
		}

		a.ChangeCount = len(detail.History)
		if _, e := db.Put(ctx, "stationPolicy", r.Node, "*", now, detail); e != nil {
			return e
		}
		if _, e := db.Put(ctx, "packageIndex", r.Node, "*", now, v.Packages); e != nil {
			return e
		}
	} else {
		var last fleetSnapshot
		if _, e := db.Get(ctx, "device", r.Node, &last); e == nil {
			last.OK = false
			last.At = now
			a = last
		}
	}
	_, e := db.Put(ctx, "device", r.Node, "*", now, a)
	return e
}
func fleetState(a fleetDevice, now time.Time) string {
	switch {
	case !a.Registered:
		return "missing"
	case a.At.IsZero():
		return "unknown"
	case now.Sub(a.At) > 24*time.Hour:
		return "stale"
	case !a.OK:
		return "offline"
	default:
		return "online"
	}
}
func matchStation(a fleetDevice, f fleetFilter) bool {
	contains := func(value, part string) bool {
		return strings.Contains(strings.ToLower(value), strings.ToLower(strings.TrimSpace(part)))
	}
	if !contains(a.OS, f.OS) || !contains(a.DN, f.OU) || !contains(a.Node+" "+a.Serial+" "+a.Vendor+" "+a.Model, f.Text) {
		return false
	}
	switch f.State {
	case "":
		return true
	case "forbidden":
		return len(a.Forbidden) > 0
	case "unverified":
		return a.PackageUnknown
	case "updates":
		return a.Updates > 0
	case "policy":
		return a.PolicyFailure
	case "reboot":
		return a.Reboot
	case "low":
		return a.LowSpace
	default:
		return f.State == a.State
	}
}
func magicPacket(w config.WakeTarget) ([]byte, *net.UDPAddr, error) {
	mac, e := net.ParseMAC(w.MAC)
	ip := net.ParseIP(w.Destination).To4()
	if e != nil || len(mac) != 6 || mac[0]&1 != 0 || ip == nil || !ip.IsPrivate() {
		return nil, nil, errOperation
	}
	out := []byte{255, 255, 255, 255, 255, 255}
	for range 16 {
		out = append(out, mac...)
	}
	return out, &net.UDPAddr{IP: ip, Port: 9}, nil
}
func (s *Server) fleetOverview(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	cfg := s.cfg.Server
	if in.Action == "wake" || in.Action == "journal" {
		if !slices.Contains(cfg.Workstations, in.ID) {
			return nil, errOperation
		}
		if in.Action == "wake" {
			if !in.Confirm {
				return nil, errOperation
			}
			i := slices.IndexFunc(cfg.Wake, func(w config.WakeTarget) bool { return w.Node == in.ID })
			if i < 0 {
				return nil, errOperation
			}
			raw, dst, e := magicPacket(cfg.Wake[i])
			if e != nil {
				return nil, e
			}
			conn, e := net.DialUDP("udp4", nil, dst)
			if e != nil {
				return nil, e
			}
			defer conn.Close()
			conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, e = conn.Write(raw)
			return "Пакет Wake-on-LAN отправлен", e
		}
		var v service.FleetResult
		if s.svcs == nil || s.svcs.Helpers == nil || !s.svcs.Helpers.Has(in.ID) {
			return nil, errOperation
		}
		e := s.svcs.Helpers.Call(ctx, in.ID, "fleet.journal", service.FleetInput{Target: in.Kind, Value: in.Comment}, &v)
		return v.Summary, e
	}
	if in.Action == "device" {
		if !enrollmentDNS(in.ID) {
			return nil, errOperation
		}
		return s.deviceProfile(ctx, db, in.ID)
	}
	if in.Action == "saveFilter" {
		if strings.TrimSpace(in.Label) == "" || len(in.Label) > 120 {
			return nil, errOperation
		}
		return db.Put(ctx, "deviceFilter", notificationDigest([]string{in.Label}), "", time.Now(), map[string]any{"Label": in.Label, "Filter": in.Filter})
	}
	if in.Action == "deleteFilter" && in.Confirm && in.Revision != "" {
		return nil, db.Delete(ctx, "deviceFilter", in.ID, in.Revision)
	}
	if in.Action != "" && in.Action != "filter" {
		return nil, errOperation
	}
	index := map[string]fleetDevice{}
	add := func(name string, registered bool) {
		name = strings.ToLower(name)
		v := index[name]
		v.Node = name
		v.Registered = v.Registered || registered
		v.Workstation = slices.Contains(cfg.Workstations, name)
		v.Wake = v.Workstation && slices.ContainsFunc(cfg.Wake, func(w config.WakeTarget) bool { return w.Node == name })
		index[name] = v
	}
	for _, name := range cfg.Workstations {
		add(name, false)
	}
	for _, name := range s.fullBackupNodes() {
		add(name, true)
	}
	var warning string
	if s.svcs != nil && s.svcs.Computers != nil {
		computers, e := s.svcs.Computers.List(ctx, "")
		if e != nil {
			warning = "Каталог недоступен. Показаны настроенные узлы."
		}
		for _, c := range computers {
			name := strings.ToLower(c.DNSHostName)
			if !enrollmentDNS(name) {
				continue
			}
			v := index[name]
			v.Node = name
			v.DN = c.DN
			v.OS = c.OS
			index[name] = v
		}
	}
	rows, e := records(ctx, db, "device", 4096)
	if e != nil {
		return nil, e
	}
	for _, r := range rows {
		name := strings.ToLower(r.ID)
		v, ok := index[name]
		if !ok {
			continue
		}
		var a fleetSnapshot
		if json.Unmarshal(r.Data, &a) != nil || !strings.EqualFold(name, a.Node) {
			return nil, errOperation
		}
		if a.OS == "" {
			a.OS = v.OS
		}
		v.fleetSnapshot = a
		index[name] = v
	}
	matching := map[string]bool{}
	if len(cfg.ForbiddenPackages) > 0 || in.Filter.Package != "" {
		deny := packagePolicy(cfg.ForbiddenPackages)
		for k, v := range index {
			v.PackageUnknown = len(deny) > 0 && v.Registered
			index[k] = v
		}
		e := db.WalkIDs(ctx, "packageIndex", time.Time{}, time.Now().Add(time.Minute), func(id string, at time.Time, raw []byte) error {
			k := strings.ToLower(id)
			v, ok := index[k]
			if !ok || v.At.IsZero() {
				return nil
			}
			var packages []string
			if json.Unmarshal(raw, &packages) != nil {
				return errOperation
			}
			v.PackageUnknown = len(deny) > 0 && (len(packages) == 0 || !v.OK || time.Since(at) > 24*time.Hour)
			v.Forbidden = deny.blocked(packages)
			index[k] = v
			if in.Filter.Package != "" && v.Registered {
				matching[k] = slices.ContainsFunc(packages, func(p string) bool { return strings.HasPrefix(p, in.Filter.Package+" ") })
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	now := time.Now()
	counts := map[string]int{}
	var matches []string
	for k, v := range index {
		v.State = fleetState(v, now)
		index[k] = v
		counts[v.State]++
		if len(v.Forbidden) > 0 {
			counts["forbidden"]++
		}
		if v.PackageUnknown {
			counts["unverified"]++
		}
		if v.PolicyFailure {
			counts["policy"]++
		}
		if v.Updates > 0 {
			counts["updates"]++
		}
		if v.LowSpace {
			counts["low"]++
		}
		if v.Reboot {
			counts["reboot"]++
		}
		if !matchStation(v, in.Filter) {
			continue
		}
		if in.Filter.Package != "" && !matching[k] {
			continue
		}
		matches = append(matches, k)
	}
	slices.Sort(matches)
	start := max(0, min(in.Wave, len(matches)))
	var devices []fleetDevice
	for _, k := range matches[start:min(start+100, len(matches))] {
		devices = append(devices, index[k])
	}
	filters, e := records(ctx, db, "deviceFilter", 250)
	return map[string]any{"Devices": devices, "Filters": filters, "Count": len(matches), "Total": len(index), "Counts": counts, "Warning": warning}, e
}
func (s *Server) deviceProfile(ctx context.Context, db *opsdb.Store, node string) (any, error) {
	out := map[string]any{"Node": node}
	var packages []string
	if _, e := db.Get(ctx, "packageIndex", node, &packages); e == nil {
		out["Packages"] = packages
		out["Forbidden"] = packagePolicy(s.cfg.Server.ForbiddenPackages).blocked(packages)
	}
	if s.svcs != nil && s.svcs.Computers != nil {
		c, e := s.svcs.Computers.List(ctx, node)
		if e == nil {
			for _, pc := range c {
				if strings.EqualFold(pc.DNSHostName, node) {
					out["Computer"] = pc
					if certs, e := s.directoryCertificates(ctx, pc.DN); e == nil {
						out["Certificates"] = certs
					} else {
						out["CertificateWarning"] = "Не удалось прочитать сертификаты AD"
					}
					if s.svcs.GPO != nil {
						if model, e := s.svcs.GPO.Model(ctx, service.GPModelInput{Computer: pc.DN, Security: "unknown", WMI: "unknown", Loopback: "none"}); e == nil {
							out["Model"] = model
						}
					}
					break
				}
			}
		}
	}
	if out["Computer"] == nil && !slices.Contains(s.fullBackupNodes(), node) && !slices.Contains(s.cfg.Server.Workstations, node) {
		return nil, errOperation
	}
	if s.svcs != nil && s.svcs.Helpers != nil && s.svcs.Helpers.Has(node) {
		var v service.FleetResult
		check, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if e := s.svcs.Helpers.Call(check, node, "fleet.inventory", service.FleetInput{}, &v); e == nil {
			out["Inventory"] = v
		}
	}
	return out, nil
}

type packageSet map[string]bool

func packagePolicy(names []string) packageSet {
	p := packageSet{}
	for _, name := range names {
		if v := strings.TrimSpace(name); v != "" {
			p[v] = true
		}
	}
	return p
}
func (p packageSet) blocked(packages []string) []string {
	var out []string
	if len(p) == 0 {
		return nil
	}
	for _, line := range packages {
		name, _, _ := strings.Cut(line, " ")
		if p[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Server) softwareFinding(ctx context.Context, db *opsdb.Store) service.Finding {
	f := service.Finding{Name: "Запрещённое ПО", Weight: 5, Advice: "Сверьте результаты инвентаризации за сутки и согласуйте удаление"}
	pending := map[string]bool{}
	for _, node := range s.fullBackupNodes() {
		pending[strings.ToLower(node)] = true
	}
	policy := packagePolicy(s.cfg.Server.ForbiddenPackages)
	f.Unknown = len(pending) == 0
	now := time.Now()
	e := db.WalkIDs(ctx, "packageIndex", now.Add(-24*time.Hour), now.Add(time.Minute), func(node string, _ time.Time, raw []byte) error {
		key := strings.ToLower(node)
		if !pending[key] {
			return nil
		}
		var packages []string
		if json.Unmarshal(raw, &packages) != nil || len(packages) == 0 {
			return nil
		}
		delete(pending, key)
		for _, pkg := range policy.blocked(packages) {
			f.Objects = append(f.Objects, node+" · "+pkg)
		}
		return nil
	})
	f.Unknown = f.Unknown || e != nil || len(pending) > 0
	slices.Sort(f.Objects)
	return f
}

func fleetMetrics(ctx context.Context, db *opsdb.Store, nodes []string, now time.Time) (map[string]int, error) {
	pending := map[string]bool{}
	for _, name := range nodes {
		pending[strings.ToLower(name)] = true
	}
	counts := map[string]int{"configured": len(pending), "unavailable": 0, "stale": 0, "updates": 0, "reboot": 0, "low_disk": 0, "policy_failure": 0}
	err := db.WalkIDs(ctx, "device", time.Time{}, now.Add(time.Second), func(id string, at time.Time, data []byte) error {
		key := strings.ToLower(id)
		if !pending[key] {
			return nil
		}
		var d fleetSnapshot
		if json.Unmarshal(data, &d) != nil || !strings.EqualFold(id, d.Node) {
			return errOperation
		}
		delete(pending, key)
		switch {
		case d.At.IsZero() || d.At.After(now):
			counts["unknown"]++
		case now.Sub(d.At) > 24*time.Hour:
			counts["stale"]++
		case !d.OK:
			counts["unavailable"]++
		default:
			counts["updates"] += intFlag(d.Updates > 0)
			counts["reboot"] += intFlag(d.Reboot)
			counts["low_disk"] += intFlag(d.LowSpace)
			counts["policy_failure"] += intFlag(d.PolicyFailure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	counts["unknown"] += len(pending)
	return counts, nil
}
