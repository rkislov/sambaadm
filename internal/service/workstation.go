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
)

// Only expose the machine-local inventory. Do not query domain group enumeration or sudo policy.
func stationInventory(ctx context.Context, r *FleetResult) {
	read := func(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }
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
	if !cfg.Helper.Workstation || in.Value != "" {
		return "", nil, bad
	}
	if _, err := os.Stat("/var/lib/samba/private/sam.ldb"); !os.IsNotExist(err) {
		return "", nil, bad
	}
	var args []string
	var note string
	switch in.Target {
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
	case "remove-zabbix-agent":
		if err := stationRemoval(ctx); err != nil {
			return "", nil, err
		}
		args = []string{"/usr/bin/rpm", "-e", "zabbix-agent"}
		note = " · " + fleetCommand(ctx, "/usr/bin/rpm", "-q", "zabbix-agent")
	default:
		return "", nil, bad
	}
	if st, e := os.Stat(args[0]); e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return "", nil, errors.New("нет программы на рабочей станции")
	}
	return strings.Join(args, " ") + note, func() error { return fleetRun(ctx, args...) }, nil
}

func stationRemoval(ctx context.Context) error {
	check, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	return exec.CommandContext(check, "/usr/bin/rpm", "-e", "--test", "zabbix-agent").Run()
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
