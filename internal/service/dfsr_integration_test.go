package service

import (
	"context"
	"fmt"
	"os"
	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
	"strings"
	"testing"
	"time"
)

// This integration tests actual systemd/RPM wiring with a command-contract fixture.
// Real MS-FRS2 interoperability belongs to the Samba DFS-R project's test suite.
func TestDFSRSystemdIntegration(t *testing.T) {
	if os.Getenv("SAMBAADM_DFSR_SYSTEMD_TEST") != "1" {
		t.Skip("requires disposable systemd Docker container")
	}
	if _, e := os.Stat("/.dockerenv"); e != nil {
		t.Fatal("container required")
	}
	const forkRoot = "/opt/samba-dfsr"
	forkBinary := forkRoot + "/bin/samba-tool"
	for _, path := range []string{forkRoot, dfsrForkTool, dfsrSystemTool} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatalf("refusing to overwrite an installed Samba path %s: %v", path, e)
		}
	}
	// Match the ALT p11 fork RPM: an /opt executable and a /usr/bin symlink.
	// In particular, do not install a stub at the system Samba entry point.
	if e := os.MkdirAll(forkRoot+"/bin", 0755); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(forkRoot) })
	fixture := `#!/bin/bash
set -eu
if [[ "$*" == *--help* ]]; then echo '--interval --state-file --retry-min --retry-max'; exit 0; fi
printf '%s\n' "$@" > /var/lib/samba/sambaadm-dfsr/argv
[[ "$*" == *'domain dfsr sync -P'* ]]
echo 'peer.example: applied 4 updates to /srv/samba/replica'
touch /var/lib/samba/sambaadm-dfsr/state.sqlite
if [[ "$*" == *--interval=* ]]; then while true; do sleep 1; done; fi
`
	if e := os.WriteFile(forkBinary, []byte(fixture), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(forkBinary, dfsrForkTool); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Remove(dfsrForkTool) })
	t.Cleanup(func() { _, _ = runTimeCommand(context.Background(), "systemctl", "stop", dfsrUnit, dfsrOnce) })
	os.MkdirAll("/etc/samba", 0755)
	cfg := &config.Config{}
	cfg.Samba.SMBConf = "/opt/samba-dfsr/etc/dfsr test.conf"
	ctx := context.Background()
	confirmed := DFSRInput{Confirm: true}
	if status := dfsrInspect(ctx, runTimeCommand); !status.Supported || status.tool != dfsrForkTool {
		t.Fatalf("packaged fork not detected: %+v", status)
	}
	call := func(op string, in DFSRInput) {
		t.Helper()
		if _, e := helperDFSR(ctx, cfg, op, in); e != nil {
			t.Fatalf("%s: %v", op, e)
		}
	}
	call("run", confirmed)
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(dfsrState + "/argv")
		if strings.Contains(string(b), "--configfile=/opt/samba-dfsr/etc/dfsr test.conf") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("transient unit did not execute")
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	call("run", confirmed) // Successful transient units can run again.
	time.Sleep(500 * time.Millisecond)
	call("configure", DFSRInput{Confirm: true, Interval: 60, RetryMin: 5, RetryMax: 300})
	status := dfsrInspect(ctx, runTimeCommand)
	if !dfsrBusy(status.Periodic) || !strings.Contains(status.Periodic, "UnitFileState=enabled") {
		t.Fatalf("periodic not enabled/active: %+v", status)
	}
	argv, _ := os.ReadFile(dfsrState + "/argv")
	for _, s := range []string{"--configfile=/opt/samba-dfsr/etc/dfsr test.conf", "--interval=60", "--retry-min=5", "--retry-max=300"} {
		if !strings.Contains(string(argv), s) {
			t.Fatalf("missing %s: %s", s, argv)
		}
	}
	st, e := os.Stat(dfsrEnvironment)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("configuration not private", e)
	}
	if _, e := helperDFSR(ctx, cfg, "run", confirmed); e == nil {
		t.Fatal("overlapping sync accepted")
	}
	if _, e := helperDFSR(ctx, cfg, "configure", DFSRInput{Confirm: true, Interval: -1}); e == nil {
		t.Fatal("invalid config accepted")
	}
	previous, e := os.ReadFile(dfsrEnvironment)
	if e != nil || !strings.Contains(string(previous), "SAMBA_TOOL="+dfsrForkTool+"\n") {
		t.Fatalf("periodic configuration lost selected tool: %q, %v", previous, e)
	}
	injected := false
	failing := func(c context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "enable" && !injected {
			injected = true
			return "", fmt.Errorf("injected enable failure")
		}
		return runTimeCommand(c, name, args...)
	}
	if _, e := executeDFSR(ctx, cfg, "configure", DFSRInput{Confirm: true, Interval: 120, RetryMin: 10, RetryMax: 600}, failing, systemd.Transient.Start); e == nil {
		t.Fatal("injected failure hidden")
	}
	restored, _ := os.ReadFile(dfsrEnvironment)
	if string(restored) != string(previous) {
		t.Fatal("settings were not restored")
	}
	if state := dfsrInspect(ctx, runTimeCommand); !dfsrBusy(state.Periodic) {
		t.Fatal("prior running service was not restored")
	}
	call("stop", confirmed)
	status = dfsrInspect(ctx, runTimeCommand)
	if dfsrBusy(status.Periodic) || strings.Contains(status.Periodic, "UnitFileState=enabled") {
		t.Fatalf("not stopped/disabled %+v", status)
	}
	if _, e := os.Stat(dfsrState + "/state.sqlite"); e != nil {
		t.Fatal("stop discarded replication state")
	}
	if !strings.Contains(status.Journal, "applied 4 updates") {
		t.Fatalf("missing journal: %s", status.Journal)
	}
}
