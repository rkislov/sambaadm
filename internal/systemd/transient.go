package systemd

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	systemdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
)

// Transient describes a local background worker with a fixed executable and
// systemd-owned lifetime. A zero value leaves the corresponding unit default.
type Transient struct {
	Name            string
	Args            []string
	Type            string
	Runtime         time.Duration
	StopLimit       time.Duration
	Collect         bool
	NoBlock         bool
	NoCoreDump      bool
	NoNewPrivileges bool
	Environment     []string

	UMask              uint32
	StateDirectory     string
	StateDirectoryMode uint32

	// IsolatedHosts enables the filesystem and network isolation used by
	// cold domain backup and recovery. Its path becomes /etc/hosts in the unit.
	IsolatedHosts string
}

// MS_REC is the kernel recursive bind-mount flag encoded in systemd’s D-Bus ABI.
const recursiveBindFlag = 1 << 14

type bindPath struct {
	Source, Destination string
	IgnoreMissing       bool
	Flags               uint64
}

type temporaryFS struct {
	Path, Options string
}

func (u Transient) properties() ([]systemdbus.Property, error) {
	if !strings.HasSuffix(u.Name, ".service") || strings.ContainsAny(u.Name, "/\x00\r\n") || strings.HasPrefix(u.Name, "-") {
		return nil, fmt.Errorf("invalid transient service name %q", u.Name)
	}
	if len(u.Args) == 0 || !filepath.IsAbs(u.Args[0]) {
		return nil, fmt.Errorf("absolute transient executable required")
	}
	props := []systemdbus.Property{systemdbus.PropExecStart(u.Args, false)}
	add := func(name string, value any) {
		props = append(props, systemdbus.Property{Name: name, Value: dbus.MakeVariant(value)})
	}
	if u.Type != "" {
		switch u.Type {
		case "exec", "oneshot":
			add("Type", u.Type)
		default:
			return nil, fmt.Errorf("invalid transient service type %q", u.Type)
		}
	}
	if u.Runtime > 0 {
		add("RuntimeMaxUSec", uint64(u.Runtime.Microseconds()))
	}
	if u.StopLimit > 0 {
		add("TimeoutStopUSec", uint64(u.StopLimit.Microseconds()))
	}
	if u.Collect {
		add("CollectMode", "inactive-or-failed")
	}
	if u.NoCoreDump {
		add("LimitCORE", uint64(0))
		add("LimitCORESoft", uint64(0))
	}
	if u.NoNewPrivileges {
		add("NoNewPrivileges", true)
	}
	if len(u.Environment) != 0 {
		add("Environment", u.Environment)
	}
	if u.UMask != 0 {
		add("UMask", u.UMask)
	}
	if u.StateDirectory != "" {
		add("StateDirectory", []string{u.StateDirectory})
		add("StateDirectoryMode", u.StateDirectoryMode)
	}
	if u.Type == "oneshot" && u.NoBlock {
		// The DFS-R unit has a queue-only launch and no start deadline.
		add("TimeoutStartUSec", uint64(math.MaxUint64))
	}
	if u.IsolatedHosts != "" {
		if !filepath.IsAbs(u.IsolatedHosts) {
			return nil, fmt.Errorf("absolute isolated hosts path required")
		}
		add("PrivateNetwork", true)
		add("PrivateTmp", true)
		add("TemporaryFileSystem", []temporaryFS{{Path: "/run"}})
		add("BindReadOnlyPaths", []bindPath{{Source: u.IsolatedHosts, Destination: "/etc/hosts", Flags: recursiveBindFlag}})
		add("InaccessiblePaths", []string{"-/usr/bin/samba-tool"})
		add("KillMode", "control-group")
		add("StandardOutput", "null")
		add("StandardError", "null")
	}
	return props, nil
}

// Start submits the unit to systemd. The accepted worker runs independently
// of this context. NoBlock acknowledges enqueueing instead of job completion.
func (u Transient) Start(ctx context.Context) error {
	props, err := u.properties()
	if err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("systemd D-Bus is unavailable on %s", runtime.GOOS)
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := systemdbus.NewWithContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd D-Bus: %w", err)
	}
	defer conn.Close()
	var result chan string
	if !u.NoBlock {
		if err := conn.Subscribe(); err != nil {
			return fmt.Errorf("subscribe to systemd D-Bus jobs: %w", err)
		}
		result = make(chan string, 1)
	}
	if _, err := conn.StartTransientUnitContext(ctx, u.Name, "fail", props, result); err != nil {
		return fmt.Errorf("start transient unit %s: %w", u.Name, err)
	}
	if result == nil {
		return nil
	}
	return waitJob(ctx, result)
}
