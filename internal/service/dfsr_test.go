package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

func TestDFSRValidationAndEnvironment(t *testing.T) {
	good := DFSRInput{Interval: 60, RetryMin: 5, RetryMax: 300, Confirm: true}
	for _, in := range []DFSRInput{{}, {Interval: 60, RetryMin: 10, RetryMax: 5}, {Interval: 86401, RetryMin: 1, RetryMax: 1}} {
		if in.Validate() == nil {
			t.Fatalf("accepted %+v", in)
		}
	}
	for _, p := range []string{"relative", "/etc/bad\nINJECT=yes", "/etc/%n", "/etc/\x00"} {
		if _, e := dfsrEnvironmentData(dfsrForkTool, p, good); e == nil {
			t.Fatalf("accepted %q", p)
		}
	}
	data, e := dfsrEnvironmentData(dfsrForkTool, `/etc/samba/test "conf".conf`, good)
	if e != nil || !strings.Contains(string(data), "SAMBA_TOOL="+dfsrForkTool+"\n") || !strings.Contains(string(data), `SMB_CONF="/etc/samba/test \"conf\".conf"`) || !strings.Contains(string(data), "INTERVAL=60\n") {
		t.Fatalf("%s %v", data, e)
	}
}
func TestDFSRCommandAllowlistAndConcurrency(t *testing.T) {
	cfg := &config.Config{}
	cfg.Samba.SMBConf = "/etc/samba/smb.conf"
	support := true
	busy := false
	var commands []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		commands = append(commands, cmd)
		if name == dfsrForkTool {
			return "", os.ErrNotExist
		}
		if name == dfsrSystemTool {
			if !support {
				return "", fmt.Errorf("not supported")
			}
			return "--interval --state-file --retry-min --retry-max", nil
		}
		if name == "systemctl" && args[0] == "show" {
			if busy && args[1] == dfsrUnit {
				return "LoadState=loaded\nActiveState=active\n", nil
			}
			return "LoadState=not-found\n", nil
		}
		return "", nil
	}
	start := func(job systemd.Transient, _ context.Context) error {
		if job.Name != dfsrOnce || !job.NoBlock || job.Type != "oneshot" {
			t.Fatalf("unexpected transient unit: %+v", job)
		}
		commands = append(commands, strings.Join(job.Args, " "))
		return nil
	}
	ctx := context.Background()
	confirmed := DFSRInput{Confirm: true}
	for _, op := range []string{"shell", "../../stop", "inspect;id"} {
		if _, e := executeDFSR(ctx, cfg, op, confirmed, run, start); e == nil {
			t.Fatal("accepted unknown method")
		}
	}
	if _, e := executeDFSR(ctx, cfg, "run", DFSRInput{}, run, start); e == nil {
		t.Fatal("confirmation required")
	}
	support = false
	if _, e := executeDFSR(ctx, cfg, "run", confirmed, run, start); e == nil {
		t.Fatal("unsupported command was run")
	}
	support = true
	busy = true
	if _, e := executeDFSR(ctx, cfg, "run", confirmed, run, start); e == nil {
		t.Fatal("overlapped periodic service")
	}
	busy = false
	commands = nil
	if _, e := executeDFSR(ctx, cfg, "run", confirmed, run, start); e != nil {
		t.Fatal(e)
	}
	all := strings.Join(commands, "\n")
	for _, want := range []string{"/usr/bin/flock --nonblock", dfsrSystemTool + " domain dfsr sync -P", "--state-file=" + dfsrState + "/state.sqlite"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %s: %s", want, all)
		}
	}
	if strings.Contains(all, "--password") || strings.Contains(all, "sh -c") {
		t.Fatal("unsafe command")
	}
	commands = nil
	if _, e := executeDFSR(ctx, cfg, "stop", confirmed, run, start); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(strings.Join(commands, "\n"), "stop "+dfsrOnce) {
		t.Fatal("attempted to stop an absent transient unit")
	}
}

func TestDFSRPublicSettingsExcludeSecretsAndSymlinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	if e := os.WriteFile(path, []byte("INTERVAL=60\nPASSWORD=secret\nSMB_CONF=private\nRETRY_MIN=5\nRETRY_MAX=300\nINTERVAL=secret\n"), 0600); e != nil {
		t.Fatal(e)
	}
	value := dfsrPublicSettings(path)
	if value != "INTERVAL=60\nRETRY_MIN=5\nRETRY_MAX=300" {
		t.Fatal(value)
	}
	link := path + ".link"
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if dfsrPublicSettings(link) != "" {
		t.Fatal("followed symlink")
	}
	os.Chmod(path, 0644)
	if dfsrPublicSettings(path) != "" {
		t.Fatal("accepted public environment file")
	}
}

func TestDFSRForkProbeAndTransientUnitUseSameExecutable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Samba.SMBConf = "/opt/samba-dfsr/etc/smb.conf"
	var seen []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		seen = append(seen, name+" "+strings.Join(args, " "))
		switch name {
		case dfsrForkTool:
			return "--interval --state-file --retry-min --retry-max", nil
		case dfsrSystemTool, "samba-tool":
			t.Fatalf("unexpected probe %q after a supported package tool", name)
		}
		return "", nil
	}
	start := func(job systemd.Transient, _ context.Context) error {
		seen = append(seen, strings.Join(job.Args, " "))
		return nil
	}
	if _, err := executeDFSR(context.Background(), cfg, "run", DFSRInput{Confirm: true}, run, start); err != nil {
		t.Fatal(err)
	}
	if seen[0] != dfsrForkTool+" domain dfsr sync --help" {
		t.Fatalf("unexpected probe: %v", seen)
	}
	if !strings.Contains(strings.Join(seen, "\n"), dfsrForkTool+" domain dfsr sync -P --configfile="+cfg.Samba.SMBConf) {
		t.Fatalf("transient unit did not reuse the probe path: %v", seen)
	}
}

func TestDFSRRejectsUnlistedExecutableInEnvironment(t *testing.T) {
	in := DFSRInput{Interval: 60, RetryMin: 5, RetryMax: 300, Confirm: true}
	if _, err := dfsrEnvironmentData("/tmp/samba-tool", "/etc/samba/smb.conf", in); err == nil {
		t.Fatal("accepted a path that was not an allowlisted executable")
	}
}
