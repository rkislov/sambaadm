package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sambaadm/internal/systemd"
)

const usbRulePath = "/etc/udev/rules.d/99-sambaadm-usb.rules"
const usbRule = "# sambaadm: ignore newly attached USB storage in UDisks\nSUBSYSTEM==\"block\", ENV{ID_BUS}==\"usb\", ENV{UDISKS_IGNORE}=\"1\"\n"

func usbPolicy(path string, deny bool) (string, func() error, error) {
	return usbPolicyWithExceptions(path, deny, "")
}

var usbIDs = regexp.MustCompile("^[0-9a-f]{4}:[0-9a-f]{4}$")

const usbPrefix = "# sambaadm usb exceptions "

func usbRules(ids string) string {
	if ids == "" {
		return usbRule
	}
	pairs := strings.Split(strings.ToLower(ids), ",")
	if len(pairs) > 32 {
		return ""
	}
	slices.Sort(pairs)
	pairs = slices.Compact(pairs)
	rule := usbPrefix + strings.Join(pairs, ",") + "\n"
	for _, id := range pairs {
		if !usbIDs.MatchString(id) {
			return ""
		}
		rule += "SUBSYSTEM==\"block\", ENV{ID_BUS}==\"usb\", ATTRS{idVendor}==\"" + id[:4] + "\", ATTRS{idProduct}==\"" + id[5:] + "\", GOTO=\"sambaadm_usb_end\"\n"
	}
	return rule + usbRule + "LABEL=\"sambaadm_usb_end\"\n"
}
func usbPolicyWithExceptions(path string, deny bool, ids string) (string, func() error, error) {
	rule := usbRules(ids)
	if rule == "" || (!deny && ids != "") {
		return "", nil, errors.New("Укажите до 32 пар VID:PID через запятую без пробелов")
	}
	bad := errors.New("Управление USB недоступно. Проверьте каталог правил udev и отсутствие стороннего правила с тем же именем")
	dir := filepath.Dir(path)
	if fi, e := os.Lstat(dir); e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return "", nil, bad
	}
	fi, e := os.Lstat(path)
	if e == nil {
		if !fi.Mode().IsRegular() || fi.Size() > 8192 {
			return "", nil, bad
		}
		data, err := os.ReadFile(path)
		if tail, ok := strings.CutPrefix(string(data), usbPrefix); ok {
			header, _, _ := strings.Cut(tail, "\n")
			rule = usbRules(header)
		}
		if err != nil || rule == "" || string(data) != rule {
			return "", nil, bad
		}
	} else if !os.IsNotExist(e) {
		return "", nil, bad
	}
	if deny == (e == nil) {
		return "", nil, errors.New("Политика USB уже установлена в выбранное состояние")
	}
	if !deny {
		return "Снять правило UDisks для новых USB-накопителей", func() error {
			current, e := os.Lstat(path)
			if e != nil || !os.SameFile(fi, current) {
				return bad
			}
			data, e := os.ReadFile(path)
			if e != nil || string(data) != rule {
				return bad
			}
			return os.Remove(path)
		}, nil
	}
	summary := "Скрыть новые USB-накопители в UDisks. Не запрещает ручное монтирование"
	if ids != "" {
		summary += ". Исключения VID:PID " + ids
	}
	return summary, func() error {
		f, e := os.CreateTemp(dir, ".sambaadm-usb-*")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		_, e = f.WriteString(rule)
		if e = errors.Join(e, f.Chmod(0644), f.Sync(), f.Close()); e != nil {
			return e
		}
		return os.Link(f.Name(), path)
	}, nil
}

var localAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

func wheelPlan(ctx context.Context, allowed []string, login string, add bool, passwd, groups string) (string, func() error, error) {
	bad := errors.New("Проверьте разрешённые локальные записи, UID и состав wheel")
	if !localAccount.MatchString(login) || !slices.Contains(allowed, login) {
		return "", nil, bad
	}
	var uid, gid int
	for _, row := range strings.Split(passwd, "\n") {
		f := strings.Split(row, ":")
		if len(f) == 7 && f[0] == login {
			uid, _ = strconv.Atoi(f[2])
			gid, _ = strconv.Atoi(f[3])
		}
	}
	if uid < 1000 || uid == 65534 || gid <= 0 {
		return "", nil, bad
	}
	for _, row := range strings.Split(groups, "\n") {
		f := strings.Split(row, ":")
		if len(f) != 4 || f[0] != "wheel" {
			continue
		}
		groupID, e := strconv.Atoi(f[2])
		if e != nil || groupID == gid {
			return "", nil, bad
		}
		members := strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' })
		if slices.Contains(members, login) == add || !add && len(members) <= 1 {
			return "", nil, bad
		}
		option, op := "-d", "Убрать из wheel"
		if add {
			option, op = "-a", "Добавить в wheel"
		}
		return fmt.Sprintf("%s · %s (UID %d) · сейчас %s", op, login, uid, f[3]), func() error {
			return (systemd.Transient{Name: "sambaadm-local-wheel.service", Type: "oneshot", Collect: true, NoCoreDump: true, Args: []string{"/usr/bin/gpasswd", option, login, "wheel"}}).Start(ctx)
		}, nil
	}
	return "", nil, bad
}
