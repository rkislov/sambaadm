package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	"golang.org/x/crypto/ssh"
	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

type FleetInput struct{ Action, Target, Value, Revision string }
type FleetResult struct {
	GPResult                                                                    string
	Vendor, Model                                                               string
	RebootMarker                                                                bool
	Serial, Sessions, Load, Memory                                              string
	Admins, Thermal                                                             []string
	Encryption, MinSMB, LDAPStrong, Signing, Samba, Routes, RAID, Updates, Repo string
	Network, SMART, Disks                                                       []string
	Summary, Revision, Policy, OS, CPU                                          string
	RAM, Disk, FreeDisk                                                         uint64
	Packages                                                                    []string
	Units                                                                       []ServiceUnit
}
type FleetClock struct {
	Time   time.Time
	SYSVOL string
}

func fleetClock(ctx context.Context) FleetClock {
	// Compare relative paths and GPT.INI versions, never return policy content.
	const base = "/var/lib/samba/sysvol"
	h := sha256.New()
	count := 0
	err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !d.Type().IsRegular() || !strings.EqualFold(d.Name(), "gpt.ini") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 65536 {
			return errors.New("invalid policy metadata")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q:%x\n", strings.ToLower(strings.TrimPrefix(path, base)), sha256.Sum256(data))
		count++
		return nil
	})
	var digest string
	if err == nil && count > 0 {
		digest = fmt.Sprintf("%x", h.Sum(nil))
	}
	return FleetClock{time.Now().UTC(), digest}
}

func FleetOptions() map[string][]string {
	return map[string][]string{
		"station": {"lock", "gpupdate", "reboot", "poweroff", "remove-zabbix-agent", "remove-smartmontools", "remove-cups-client", "upgrade", "usb-hide", "usb-restore", "wheel-add", "wheel-remove"},
		"package": {"chrony", "gpupdate", "audit", "rsyslog", "zabbix-agent", "ca-certificates", "gpresult", "smartmontools", "cups-client"},
		"service": {"chronyd.service", "cups.service", "rsyslog.service", "zabbix-agent.service", "gpupdate.timer"},
		"action":  {"start", "restart", "stop", "enable", "disable"},
	}
}

func fleetInventory(ctx context.Context, cfg *config.Config) FleetResult {
	var out FleetResult
	if h, e := host.InfoWithContext(ctx); e == nil {
		out.OS = h.Platform + " " + h.PlatformVersion + " · " + h.KernelVersion + " " + h.KernelArch
	}
	if d, e := disk.UsageWithContext(ctx, "/"); e == nil {
		out.Disk = d.Total
		out.FreeDisk = d.Free
	}
	if m, e := mem.VirtualMemoryWithContext(ctx); e == nil {
		out.RAM = m.Total
	}
	if c, e := cpu.InfoWithContext(ctx); e == nil && len(c) > 0 {
		out.CPU = c[0].ModelName
	}
	if raw, e := exec.CommandContext(ctx, "/usr/bin/rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\\n").Output(); e == nil {
		out.Packages = strings.FieldsFunc(string(raw), func(r rune) bool { return r == '\n' })
		slices.Sort(out.Packages)
	}
	inspectFleet(ctx, &out)
	stationInventory(ctx, &out)
	if cfg.Helper.Workstation {
		out.GPResult = fleetCommand(ctx, "/usr/bin/gpresult", "-c", "-m")
	}
	out.Units = observeHostServices(ctx, cfg).Services
	for _, unit := range FleetOptions()["service"] {
		if value, e := systemd.Run(ctx, "show", "-p", "LoadState,ActiveState", "--value", unit); e == nil {
			fields := strings.Fields(value)
			if len(fields) == 2 && fields[0] == "loaded" {
				out.Units = append(out.Units, ServiceUnit{ID: unit, Unit: unit, State: fields[1]})
			}
		}
	}
	out.Policy = "Нет данных о запуске gpupdate"
	if value, e := systemd.Run(ctx, "show", "-p", "LoadState,Result,ExecMainStatus,ExecMainStartTimestamp", "gpupdate.service"); e == nil && strings.Contains(value, "LoadState=loaded") {
		out.Policy = value
		for _, line := range strings.Split(value, "\n") {
			if ts, found := strings.CutPrefix(line, "ExecMainStartTimestamp="); found && (ts == "" || ts == "0") {
				out.Policy = "Нет отметки запуска gpupdate"
			}
		}
	}
	out.Summary = "Инвентаризация завершена"
	return out
}

const fleetDir = "/etc/sambaadm-managed"

func fleetFile(in FleetInput) (string, string, error) {
	switch in.Action {
	case "profile":
		if len(in.Value) > 0 && len(in.Value) <= 16384 && !strings.ContainsAny(in.Value, "\x00\r\x1b") {
			return fleetDir + "/profile.conf", in.Value, nil
		}
	case "repository":
		const path = "/etc/apt/sources.list.d/sambaadm.list"
		if in.Value == "off" {
			return path, "", nil
		}
		if in.Value == "p10" || in.Value == "p11" {
			release, e := os.ReadFile("/etc/os-release")
			if e != nil {
				return "", "", e
			}
			for _, line := range strings.Split(string(release), "\n") {
				if v, ok := strings.CutPrefix(line, "VERSION_ID="); ok && "p"+strings.Split(strings.Trim(v, "\""), ".")[0] == in.Value {
					arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "386": "i586"}[runtime.GOARCH]
					if arch == "" {
						return "", "", errors.New("архитектура не поддерживается")
					}
					return path, fmt.Sprintf("rpm [alt] https://ftp.altlinux.org/pub/distributions/ALTLinux/%s/branch %s classic\nrpm [alt] https://ftp.altlinux.org/pub/distributions/ALTLinux/%s/branch noarch classic\n", in.Value, arch, in.Value), nil
				}
			}
		}
		return "", "", errors.New("укажите ветку установленной ОС p10 или p11")
	case "ssh":
		if in.Value == "" {
			return fleetDir + "/authorized_keys", "", nil
		}
		key, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(in.Value)))
		if err == nil && len(opts) == 0 && len(rest) == 0 && key.Type() == ssh.KeyAlgoED25519 && !strings.ContainsAny(strings.TrimSpace(in.Value), "\r\n") {
			return fleetDir + "/authorized_keys", string(ssh.MarshalAuthorizedKey(key)), nil
		}
	case "banner":
		if len(in.Value) <= 2048 && !strings.ContainsAny(in.Value, "\\\x00\r\x1b") {
			return fleetDir + "/issue", in.Value + "\n", nil
		}
	case "ca":
		block, rest := pem.Decode([]byte(in.Value))
		if block != nil && block.Type == "CERTIFICATE" && len(strings.TrimSpace(string(rest))) == 0 {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil && cert.IsCA && cert.BasicConstraintsValid && time.Now().After(cert.NotBefore) && time.Now().Before(cert.NotAfter) {
				return "/etc/pki/ca-trust/source/anchors/sambaadm-fleet.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
			}
		}
	}
	return "", "", errors.New("недопустимый формат управляемого файла")
}

func fleetWrite(path, value string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".sambaadm-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(value)
	if err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func fleetRun(ctx context.Context, args ...string) error {
	return (systemd.Transient{Name: "sambaadm-fleet.service", Args: args, Type: "oneshot", Collect: true, NoCoreDump: true}).Start(ctx)
}

// Rebuild the preview under the helper lock. No user-supplied path, executable,
// package outside the list, or arbitrary unit can reach a privileged operation.
func runFleet(ctx context.Context, cfg *config.Config, method string, in FleetInput) (FleetResult, error) {
	var out FleetResult
	if method == "fleet.journal" {
		if !cfg.Helper.Workstation || !slices.Contains([]string{"gpupdate.service", "sambaadm-upgrade.service", "chronyd.service", "sssd.service", "zabbix-agent.service"}, in.Target) || len(in.Value) > 150 {
			return out, errors.New("служба недоступна")
		}
		raw := fleetCommand(ctx, "/usr/bin/journalctl", "--no-pager", "-o", "short-iso", "-n", "150", "-u", in.Target)
		if raw == "" {
			return out, errors.New("журнал недоступен")
		}
		out.Summary = filterJournal(raw, in.Value)
		return out, nil
	}
	if method == "fleet.inventory" {
		return fleetInventory(ctx, cfg), nil
	}
	if method != "fleet.plan" && method != "fleet.apply" {
		return out, errors.New("unknown fleet operation")
	}
	options := FleetOptions()
	var apply func() error
	switch in.Action {
	case "station":
		var err error
		out.Summary, apply, err = stationPlan(ctx, cfg, in)
		if err != nil {
			return out, err
		}
	case "time":
		h, err := newTimeHost(cfg)
		if err != nil {
			return out, err
		}
		raw, _, err := h.read()
		if err != nil {
			return out, err
		}
		settings, err := parseTimeSettings(raw)
		if err != nil {
			return out, err
		}
		if settings.Mode != "sources" {
			return out, errors.New("для изолированной сети измените режим времени отдельно")
		}
		before := settings.Sources
		settings.Sources = nil
		for _, line := range strings.Split(strings.TrimSpace(in.Value), "\n") {
			source, err := validateTimeSource(line)
			if err != nil {
				return out, err
			}
			settings.Sources = append(settings.Sources, source)
		}
		request := TimeRequest{Settings: settings}
		plan, err := h.plan(ctx, request)
		if err != nil {
			return out, err
		}
		out.Summary = fmt.Sprintf("Источники chrony: %s → %s\n%s → %s", strings.Join(before, ", "), strings.Join(settings.Sources, ", "), plan.Revision, plan.ProposedRevision)
		apply = func() error {
			request.Revision = plan.Revision
			request.ProposedRevision = plan.ProposedRevision
			request.Confirm = true
			_, err := h.apply(ctx, request)
			return err
		}
	case "package":
		if !slices.Contains(options["package"], in.Target) {
			return out, errors.New("пакет не разрешён")
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/apt-get", "-s", "--no-remove", "install", in.Target)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		raw, e := cmd.Output()
		if e != nil {
			return out, errors.New("не удалось рассчитать установку APT")
		}
		out.Summary = string(raw)
		apply = func() error { return fleetRun(ctx, "/usr/bin/apt-get", "-y", "--no-remove", "install", in.Target) }
	case "service":
		if !slices.Contains(options["service"], in.Target) || !slices.Contains(options["action"], in.Value) {
			return out, errors.New("служба или операция не разрешена")
		}
		info, e := systemd.Run(ctx, "show", "-p", "LoadState,ActiveState,UnitFileState", in.Target)
		if e != nil || !strings.Contains(info, "LoadState=loaded") {
			return out, errors.New("служба недоступна")
		}
		out.Summary = in.Value + " " + in.Target + "\n" + info
		apply = func() error { _, err := systemd.Run(ctx, in.Value, in.Target); return err }
	case "ca", "profile", "banner", "ssh", "repository":
		path, value, e := fleetFile(in)
		if e != nil {
			return out, e
		}
		dir, e := os.Lstat(filepath.Dir(path))
		if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
			return out, errors.New("каталог не подготовлен или доступен для записи группе")
		}
		if f, e := os.Lstat(path); e == nil && (!f.Mode().IsRegular() || f.Size() > 65536) {
			return out, errors.New("недопустимый файл")
		}
		old, e := os.ReadFile(path)
		if e != nil && !os.IsNotExist(e) {
			return out, e
		}
		out.Summary = fmt.Sprintf("Замена %s · SHA256 %x → %x", path, sha256.Sum256(old), sha256.Sum256([]byte(value)))
		if in.Action == "ca" {
			if _, err := os.Stat("/usr/bin/update-ca-trust"); err != nil {
				return out, errors.New("требуется update-ca-trust")
			}
			block, _ := pem.Decode([]byte(value))
			out.Summary += fmt.Sprintf("\nСертификат SHA256 %x", sha256.Sum256(block.Bytes))
		}
		if in.Action == "ssh" && value != "" {
			key, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(value))
			out.Summary += "\n" + ssh.FingerprintSHA256(key)
		}
		if in.Action == "profile" || in.Action == "banner" || in.Action == "repository" {
			out.Summary += "\n" + value
		}
		apply = func() error {
			if err := fleetWrite(path, value); err != nil {
				return err
			}
			if in.Action == "ca" {
				if err := fleetRun(ctx, "/usr/bin/update-ca-trust", "extract"); err != nil {
					var rollback error
					if os.IsNotExist(e) {
						rollback = os.Remove(path)
					} else {
						rollback = fleetWrite(path, string(old))
					}
					return errors.Join(err, rollback, fleetRun(ctx, "/usr/bin/update-ca-trust", "extract"))
				}
			}
			return nil
		}
	default:
		return out, errors.New("операция не разрешена")
	}
	out.Revision = fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q", []string{cfg.Helper.Node, in.Action, in.Target, in.Value, out.Summary})))
	if method == "fleet.apply" {
		if in.Revision != out.Revision {
			return FleetResult{}, errors.New("состояние изменилось, повторите просмотр")
		}
		if err := apply(); err != nil {
			return FleetResult{}, err
		}
		out.Summary = "Выполнено"
		if in.Action == "station" && !strings.HasPrefix(in.Target, "usb-") && !strings.HasPrefix(in.Target, "wheel-") && !strings.HasPrefix(in.Target, "remove-") {
			out.Summary = "Запрос передан systemd. Проверьте состояние узла и результат запуска"
			if in.Target == "upgrade" {
				out.Summary = "Запуск запрошен. Проверьте журнал sambaadm-upgrade.service и повторите инвентаризацию"
			}
		}
	}
	return out, nil
}
