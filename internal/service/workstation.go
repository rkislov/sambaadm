package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

// Only expose the machine-local inventory. Do not query domain group enumeration or sudo policy.
func stationInventory(ctx context.Context, r *FleetResult) {
	read := func(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }
	r.Vendor = read("/sys/class/dmi/id/sys_vendor")
	r.Model = read("/sys/class/dmi/id/product_name")
	_, err := os.Stat("/run/reboot-required")
	r.RebootMarker = err == nil
	r.Serial = read("/sys/class/dmi/id/product_serial")
	r.Sessions = fleetCommand(ctx, "/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager")
	for _, line := range strings.Split(read("/etc/group"), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 4 && (f[0] == "wheel" || f[0] == "sudo") {
			r.Admins = append(r.Admins, f[0]+" · "+f[3])
		}
	}
	for _, line := range strings.Split(read("/etc/passwd"), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 7 && f[2] == "0" {
			r.Admins = append(r.Admins, "UID 0 · "+f[0])
		}
	}
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	for _, z := range zones {
		if t, e := strconv.Atoi(read(z)); e == nil {
			r.Thermal = append(r.Thermal, fmt.Sprintf("%s %.1f °C", read(filepath.Join(filepath.Dir(z), "type")), float64(t)/1000))
		}
	}
	if avg, e := load.AvgWithContext(ctx); e == nil {
		r.Load = fmt.Sprintf("%.2f / %.2f / %.2f", avg.Load1, avg.Load5, avg.Load15)
	}
	if m, e := mem.VirtualMemoryWithContext(ctx); e == nil {
		r.Memory = fmt.Sprintf("%.1f%%", m.UsedPercent)
	}
}

func stationPlan(ctx context.Context, cfg *config.Config, in FleetInput) (string, func() error, error) {
	bad := errors.New("операция доступна только на разрешённой рабочей станции")
	if !cfg.Helper.Workstation || (in.Value != "" && in.Target != "wheel-add" && in.Target != "wheel-remove" && in.Target != "usb-hide") {
		return "", nil, bad
	}
	if _, err := os.Stat("/var/lib/samba/private/sam.ldb"); !os.IsNotExist(err) {
		return "", nil, bad
	}
	var args []string
	var note string
	switch in.Target {
	case "wheel-add", "wheel-remove":
		if len(cfg.Helper.ManagedWheel) == 0 {
			return "", nil, bad
		}
		if st, e := os.Stat("/usr/bin/gpasswd"); e != nil || !st.Mode().IsRegular() {
			return "", nil, bad
		}
		users, e := os.ReadFile("/etc/passwd")
		if e != nil {
			return "", nil, e
		}
		groups, e := os.ReadFile("/etc/group")
		if e != nil {
			return "", nil, e
		}
		return wheelPlan(ctx, cfg.Helper.ManagedWheel, in.Value, in.Target == "wheel-add", string(users), string(groups))
	case "usb-hide", "usb-restore":
		if !cfg.Helper.USBStoragePolicy {
			return "", nil, bad
		}
		return usbPolicyWithExceptions(usbRulePath, in.Target == "usb-hide", in.Value)
	case "lock", "reboot", "poweroff":
		method, params, err := stationLoginCall(in.Target)
		if err != nil {
			return "", nil, err
		}
		if in.Target != "lock" {
			note = " · активные сеансы будут прерваны"
		}
		return method + note, func() error {
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			conn, err := dbus.ConnectSystemBus(dbus.WithContext(call))
			if err != nil {
				return err
			}
			defer conn.Close()
			manager := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1")
			return manager.CallWithContext(call, method, 0, params...).Err
		}, nil
	case "gpupdate":
		args = []string{"/usr/bin/gpupdate", "--force"}
	case "upgrade":
		preview := fleetCommand(ctx, "/usr/bin/apt-get", "-s", "--no-remove", "upgrade")
		if preview == "" || len(preview) >= 32768 {
			return "", nil, errors.New("нет полного плана обновления APT")
		}
		args = []string{"/usr/bin/apt-get", "-y", "--no-remove", "upgrade"}
		note = "\n" + preview
	case "remove-zabbix-agent", "remove-smartmontools", "remove-cups-client":
		pkg := strings.TrimPrefix(in.Target, "remove-")
		if err := stationRemoval(ctx, pkg); err != nil {
			return "", nil, err
		}
		args = []string{"/usr/bin/rpm", "-e", pkg}
		note = " · " + fleetCommand(ctx, "/usr/bin/rpm", "-q", pkg)
	default:
		return "", nil, bad
	}
	if st, e := os.Stat(args[0]); e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return "", nil, errors.New("нет программы на рабочей станции")
	}
	if in.Target == "upgrade" {
		return strings.Join(args, " ") + note, func() error {
			return (systemd.Transient{Name: "sambaadm-upgrade.service", Args: args, Type: "oneshot", Collect: true, NoBlock: true, NoCoreDump: true}).Start(ctx)
		}, nil
	}
	return strings.Join(args, " ") + note, func() error { return fleetRun(ctx, args...) }, nil
}

func stationRemoval(ctx context.Context, pkg string) error {
	check, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	return exec.CommandContext(check, "/usr/bin/rpm", "-e", "--test", pkg).Run()
}

// login1 distinguishes a non-interactive power request from a screen lock.
func stationLoginCall(target string) (string, []any, error) {
	const manager = "org.freedesktop.login1.Manager."
	switch target {
	case "lock":
		return manager + "LockSessions", nil, nil
	case "reboot":
		return manager + "Reboot", []any{false}, nil
	case "poweroff":
		return manager + "PowerOff", []any{false}, nil
	}
	return "", nil, errors.New("неизвестная операция logind")
}

func filterJournal(raw, q string) string {
	var rows []string
	for _, line := range strings.Split(raw, "\n") {
		low := strings.ToLower(line)
		sensitive := false
		for _, word := range []string{"password", "passwd", "парол", "secret", "keytab", "key=", "token", "authorization", "private key", "credential"} {
			if strings.Contains(low, word) {
				sensitive = true
				break
			}
		}
		if !sensitive && strings.Contains(low, strings.ToLower(q)) {
			rows = append(rows, line)
		}
	}
	return strings.Join(rows, "\n")
}
