package updates

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func status(message string) error {
	if err := os.WriteFile(Status+".tmp", []byte(message), 0644); err != nil {
		return err
	}
	return os.Rename(Status+".tmp", Status)
}

// Worker runs in a separate socket-activated unit so it survives a panel restart.
// Only a version is accepted. Resolve release metadata independently as root.
func Worker() error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64))
	tag := string(data)
	if err != nil || len(data) >= 64 || !(Release{Tag: tag}).Newer(Current()) {
		return fmt.Errorf("invalid update request")
	}
	if err = status("Проверка релиза " + tag); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(os.Stdout, "OK"); err != nil {
		return err
	}
	if err = install(tag); err != nil {
		_ = status("Ошибка обновления " + tag + ". Подробности в journalctl -u 'sambaadm-update@*'")
		return err
	}
	return status("Установлен релиз " + tag)
}
func install(tag string) error {
	ctx := context.Background()
	latest, err := Check(ctx, "")
	if err != nil {
		return err
	}
	if latest.Tag != tag {
		return fmt.Errorf("latest release changed")
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	current := Release{Tag: Current()}
	installed, err := exec.Command("rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm", "sambaadm").Output()
	if err != nil || string(installed) != current.ServerRPM() {
		return fmt.Errorf("installed RPM differs from running build")
	}
	dir, err := os.MkdirTemp("", "sambaadm-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err = latest.Download(ctx, dir, false, arch); err != nil {
		return err
	}
	args := []string{"update", filepath.Join(dir, latest.ServerRPM())}
	if _, err = os.Stat(filepath.Join("/var/cache/sambaadm-packages", current.ServerRPM())); os.IsNotExist(err) {
		previous, err := Check(ctx, current.Tag)
		if err != nil {
			return err
		}
		if err = previous.Download(ctx, dir, false, arch); err != nil {
			return err
		}
		args = append(args, "--previous-rpm", filepath.Join(dir, current.ServerRPM()))
	}
	if err = status("Установка " + tag + " и проверка службы"); err != nil {
		return err
	}
	cmd := exec.Command("/usr/sbin/sambaadm-package", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
