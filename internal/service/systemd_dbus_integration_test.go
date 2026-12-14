package service

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sambaadm/internal/systemd"
)

func TestSystemdDBusIntegration(t *testing.T) {
	if os.Getenv("SAMBAADM_SYSTEMD_TEST") != "1" {
		t.Skip("requires a disposable systemd container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("systemd integration test requires a container")
	}

	unit := fmt.Sprintf("sambaadm-dbus-test-%d.service", os.Getpid())
	path := filepath.Join("/lib/systemd/system", unit)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	worker := func(args ...string) string {
		t.Helper()
		var out, diagnostics bytes.Buffer
		code, handled := systemd.WorkerCommand(append([]string{"_systemd-unit"}, args...), &out, &diagnostics)
		if !handled || code != 0 {
			t.Fatalf("worker command %v: exit %d: %s", args, code, diagnostics.String())
		}
		return strings.TrimSpace(out.String())
	}
	reload := func() { worker("daemon-reload") }
	run := func(args ...string) string {
		t.Helper()
		out, err := runTimeCommand(ctx, "systemctl", args...)
		if err != nil {
			t.Fatalf("%v: %v (%s)", args, err, out)
		}
		return out
	}
	write := func(command string) {
		t.Helper()
		data := "[Unit]\nDescription=sambaadm D-Bus test unit\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=" + command + "\n[Install]\nWantedBy=multi-user.target\n"
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
		reload()
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = runTimeCommand(ctx, "systemctl", "disable", "--now", unit)
		_ = os.Remove(path)
		_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	})

	write(systemdTestExecutable(t, "true"))
	if got := run("show", unit, "--property=LoadState,ActiveState"); got != "LoadState=loaded\nActiveState=inactive" {
		t.Fatalf("unexpected inactive unit: %s", got)
	}
	if got := run("show", unit+"-absent.service", "--property=LoadState", "--value"); got != "not-found" {
		t.Fatalf("unexpected missing unit state: %s", got)
	}
	run("enable", "--now", unit)
	if got := run("is-enabled", unit); got != "enabled" {
		t.Fatalf("enable returned %q", got)
	}
	if got := run("is-active", unit); got != "active" {
		t.Fatalf("start returned %q", got)
	}
	run("restart", unit)
	run("disable", "--now", unit)
	// Python workers use the short form of service names and property flags.
	base := strings.TrimSuffix(unit, ".service")
	worker("mask", base)
	if got := worker("show", "-p", "LoadState", "--value", base); got != "masked" {
		t.Fatalf("mask returned %q", got)
	}
	worker("unmask", base)
	if got := worker("show", "-p", "LoadState", "--value", base); got != "loaded" {
		t.Fatalf("unmask returned %q", got)
	}
	for _, action := range []string{"is-active", "is-enabled"} {
		if _, err := runTimeCommand(ctx, "systemctl", action, unit); err == nil {
			t.Fatalf("%s reported success after disabling and stopping", action)
		}
	}

	write(systemdTestExecutable(t, "false"))
	if _, err := runTimeCommand(ctx, "systemctl", "start", unit); err == nil || !strings.Contains(err.Error(), "job result failed") {
		t.Fatalf("failed unit start returned %v", err)
	}
	if got := run("show", unit, "--property=ActiveState,Result,ExecMainStatus"); got != "ActiveState=failed\nResult=exit-code\nExecMainStatus=1" {
		t.Fatalf("unexpected failed unit state: %s", got)
	}
	run("reset-failed", unit)
}

func TestSystemdTransientIntegration(t *testing.T) {
	if os.Getenv("SAMBAADM_SYSTEMD_TEST") != "1" {
		t.Skip("requires a disposable systemd container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("systemd integration test requires a container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	probe := systemd.Transient{
		Runtime: 5 * time.Second, NoCoreDump: true, NoNewPrivileges: true,
		Environment: []string{"SAMBAADM_TEST_ENV=present"},
		Args:        []string{"/bin/sh", "-ec", "test \"$SAMBAADM_TEST_ENV\" = present; cat; printf stderr >&2"},
	}
	if out, err := probe.Output(ctx, []byte("private input"), 4096, false); err != nil || string(out) != "private input" {
		t.Fatalf("worker output %q, err %v", out, err)
	}
	probe.Args = []string{"/bin/sh", "-c", "printf failure >&2; exit 7"}
	if out, err := probe.Output(ctx, nil, 4096, true); err == nil || string(out) != "failure" {
		t.Fatalf("failed worker output %q, err %v", out, err)
	}
	probe.Runtime = time.Second
	probe.StopLimit = time.Second
	probe.Args = []string{systemdTestExecutable(t, "sleep"), "10"}
	probe.Name = fmt.Sprintf("sambaadm-timeout-%d.service", os.Getpid())
	started := time.Now()
	if _, err := probe.Output(ctx, nil, 4096, false); err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("worker deadline not enforced: %v", err)
	}
	log, err := exec.CommandContext(ctx, "journalctl", "--no-pager", "-b", "-u", probe.Name).Output()
	if err != nil || !strings.Contains(string(log), "result 'timeout'") {
		t.Fatalf("systemd did not time out the worker: %v (%s)", err, log)
	}

	scratch, err := os.MkdirTemp("/var/lib", "sambaadm-transient-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(scratch)
	result := filepath.Join(scratch, "worker-input")
	worker := systemd.Transient{
		Name: fmt.Sprintf("sambaadm-with-input-%d.service", os.Getpid()), Runtime: 10 * time.Second,
		Args: []string{"/bin/sh", "-ec", "sleep 1; cat > \"$1\"", "sh", result},
	}
	request, cancelRequest := context.WithCancel(ctx)
	done, err := worker.StartInput(request, []byte("detached payload"))
	cancelRequest()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if raw, err := os.ReadFile(result); err != nil || string(raw) != "detached payload" {
		t.Fatalf("detached worker read %q, err %v", raw, err)
	}

	hosts := filepath.Join(scratch, "hosts with spaces")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 isolated.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	check := filepath.Join(scratch, "isolated")
	worker = systemd.Transient{
		Name: fmt.Sprintf("sambaadm-isolated-%d.service", os.Getpid()), Type: "exec", Runtime: 10 * time.Second,
		UMask: 0077, IsolatedHosts: hosts, Collect: true,
		Args: []string{"/bin/sh", "-ec", "grep -q isolated.example /etc/hosts; test ! -S /run/systemd/private; test \"$(readlink /proc/self/ns/net)\" != \"$1\"; touch \"$2\"", "sh", namespace, check},
	}
	if err := worker.Start(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, err := os.Stat(check); err == nil && st.Mode().Perm() == 0600 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("isolated worker did not report success")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func systemdTestExecutable(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}
