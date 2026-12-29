package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"

	"regexp"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
)

func fleetCommand(ctx context.Context, path string, args ...string) string {
	c, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	data, e := cmd.Output()
	if e != nil && path != "/usr/sbin/smartctl" {
		return ""
	}
	if len(data) > 32768 && path == "/usr/bin/apt-get" {
		return ""
	}
	return strings.TrimSpace(string(data[:min(32768, len(data))]))
}
func fleetPosture(ctx context.Context) FleetResult {
	read := func(name string) string {
		return strings.ToLower(fleetCommand(ctx, "/usr/bin/testparm", "-s", "--parameter-name="+name))
	}
	return FleetResult{Encryption: read("server smb encrypt"), MinSMB: read("server min protocol"), LDAPStrong: read("ldap server require strong auth"), Signing: read("server signing")}
}
func inspectFleet(ctx context.Context, out *FleetResult) {
	out.Samba = fleetCommand(ctx, "/usr/sbin/samba", "-V")
	if out.Samba == "" {
		out.Samba = fleetCommand(ctx, "/usr/sbin/smbd", "-V")
	}
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		addrs, _ := i.Addrs()
		out.Network = append(out.Network, fmt.Sprintf("%s · %v · %v", i.Name, i.Flags, addrs))
	}
	parts, _ := disk.PartitionsWithContext(ctx, false)
	for _, p := range parts {
		u, e := disk.UsageWithContext(ctx, p.Mountpoint)
		if e == nil {
			out.Disks = append(out.Disks, fmt.Sprintf("%s %s %s · %.1f%%", p.Device, p.Mountpoint, p.Fstype, u.UsedPercent))
		}
	}
	if data, e := os.ReadFile("/proc/mdstat"); e == nil {
		out.RAID = string(data)
	}
	out.Routes = fleetCommand(ctx, "/sbin/ip", "route", "show")
	if out.Routes == "" {
		out.Routes = fleetCommand(ctx, "/usr/sbin/ip", "route", "show")
	}
	blocks, _ := os.ReadDir("/sys/block")
	diskName := regexp.MustCompile("^(sd[a-z]+|nvme[0-9]+n[0-9]+)$")
	for _, d := range blocks {
		if diskName.MatchString(d.Name()) && len(out.SMART) < 16 {
			health := fleetCommand(ctx, "/usr/sbin/smartctl", "-H", "/dev/"+d.Name())
			if health == "" {
				health = "нет данных"
			}
			out.SMART = append(out.SMART, d.Name()+" · "+health)
		}
	}
	out.Updates = fleetCommand(ctx, "/usr/bin/apt-get", "-s", "--no-remove", "upgrade")
	if data, e := os.ReadFile("/etc/apt/sources.list.d/sambaadm.list"); e == nil {
		for _, branch := range []string{"p10", "p11"} {
			if strings.Contains(string(data), "/"+branch+"/branch ") {
				out.Repo = branch
			}
		}
	}
}

// A bounded manifest for comparison. No symlinks or policy contents cross the API.
func policyManifest(ctx context.Context, base string) (map[string]string, error) {
	root, e := os.OpenRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	result := map[string]string{}
	remaining := int64(256 << 20)
	e = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || !strings.Contains(strings.ToLower(path), "/policies/") {
			return nil
		}
		if !d.Type().IsRegular() || len(path) > 1024 || len(result) >= 5000 {
			return fmt.Errorf("недопустимый объект или слишком много файлов SYSVOL")
		}
		f, e := root.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(f, remaining+1))
		remaining -= n
		if e != nil || remaining < 0 {
			return fmt.Errorf("ошибка чтения или превышение лимита SYSVOL")
		}
		result[path] = fmt.Sprintf("%x", h.Sum(nil))
		return nil
	})
	if e != nil || len(result) == 0 {
		return nil, fmt.Errorf("неполный список файлов SYSVOL")
	}
	return result, nil
}

type FleetDependencies struct {
	Samba, Testparm, APT, RPM, SMART, GPUpdate, DBus, Python bool
}

func fleetDependencies() FleetDependencies {
	has := func(paths ...string) bool {
		for _, p := range paths {
			if f, e := os.Stat(p); e == nil && f.Mode().IsRegular() && f.Mode().Perm()&0111 != 0 {
				return true
			}
		}
		return false
	}
	bus, e := os.Stat("/run/dbus/system_bus_socket")
	return FleetDependencies{
		Samba: has("/usr/sbin/samba", "/usr/sbin/smbd"), Testparm: has("/usr/bin/testparm"),
		APT: has("/usr/bin/apt-get"), RPM: has("/usr/bin/rpm"), SMART: has("/usr/sbin/smartctl"),
		GPUpdate: has("/usr/bin/gpupdate", "/usr/sbin/gpupdate"), DBus: e == nil && bus.Mode()&os.ModeSocket != 0,
		Python: has("/usr/bin/python3"),
	}
}
