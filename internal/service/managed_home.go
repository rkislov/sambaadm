package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"sambaadm/internal/config"
)

type HomeRequest struct{ Login, Action, ID string }

var homeID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var homeLogin = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
var homeRealm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)
var homeMu sync.Mutex
var errHome = errors.New("проверьте выделенный каталог, домен, NSS и владельца домашней папки")

func homeIdentity(line, name string) (int, int, error) {
	f := strings.Split(line, ":")
	if len(f) != 7 || !strings.EqualFold(name, f[0]) {
		return 0, 0, errHome
	}
	uid, e := strconv.ParseUint(f[2], 10, 31)
	gid, g := strconv.ParseUint(f[3], 10, 31)
	if e != nil || g != nil || uid < 1000 || uid == 65534 || gid < 100 {
		return 0, 0, errHome
	}
	return int(uid), int(gid), nil
}

// A dedicated root, not an arbitrary share path. Never walk or recursively
// chown user-controlled files. Archiving moves the entire tree on this volume.
func managedHome(ctx context.Context, c config.HelperServerConfig, r HomeRequest) (string, error) {
	r.Login = strings.ToLower(r.Login)
	if runtime.GOOS != "linux" || c.Workstation || !homeRealm.MatchString(c.HomeDomain) || !homeLogin.MatchString(r.Login) || !strings.HasPrefix(c.HomeRoot, "/srv/samba/") || filepath.Clean(c.HomeRoot) != c.HomeRoot || !homeID.MatchString(r.ID) {
		return "", errHome
	}
	name := c.HomeDomain + "\\" + r.Login
	uid, gid, e := homeIdentity(fleetCommand(ctx, "/usr/bin/getent", "passwd", name), name)
	if e != nil {
		return "", e
	}
	return homeChange(c.HomeRoot, r, uid, gid)
}

func homeChange(path string, r HomeRequest, uid, gid int) (string, error) {
	homeMu.Lock()
	defer homeMu.Unlock()
	if !homeLogin.MatchString(r.Login) || !homeID.MatchString(r.ID) {
		return "", errHome
	}
	dir, e := os.Lstat(path)
	if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || !homeOwned(dir, os.Geteuid()) {
		return "", errHome
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return "", errHome
	}
	defer root.Close()
	info, err := root.Lstat(r.Login)
	switch r.Action {
	case "join":
		if !os.IsNotExist(err) {
			return "", errHome
		}
		if e = root.Mkdir(r.Login, 0700); e != nil {
			return "", errHome
		}
		if e = root.Chown(r.Login, uid, gid); e != nil {
			_ = root.Remove(r.Login)
			return "", errHome
		}
		return "Домашняя папка создана", nil
	case "offboard":
		if err != nil || !info.IsDir() || !homeOwned(info, uid) {
			return "", errHome
		}
		if e = root.Mkdir(".archive", 0700); e != nil && !os.IsExist(e) {
			return "", errHome
		}
		a, e := root.Lstat(".archive")
		if e != nil || !a.IsDir() || a.Mode().Perm() != 0700 || !homeOwned(a, os.Geteuid()) {
			return "", errHome
		}
		dest := fmt.Sprintf(".archive/%s-%s", r.Login, r.ID)
		if _, e = root.Lstat(dest); !os.IsNotExist(e) {
			return "", errHome
		}
		if e = root.Rename(r.Login, dest); e != nil {
			return "", errHome
		}
		return "Перемещено в " + dest, nil
	}
	return "", errHome
}
