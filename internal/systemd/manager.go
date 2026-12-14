// Package systemd manages local systemd units over D-Bus.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	systemdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
)

// Run implements the fixed set of service commands used by the panel's Go
// runners. The text format keeps their existing status fields and test seams.
func Run(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return run(ctx, args)
}

var errStatusMismatch = errors.New("no systemd unit satisfies the requested state")

func run(ctx context.Context, args []string) (string, error) {
	request, err := parseRequest(args)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("systemd D-Bus is unavailable on %s", runtime.GOOS)
	}
	// In early boot and systemd test containers, root can use the manager's
	// private D-Bus socket while the system bus service is unavailable.
	conn, err := systemdbus.NewWithContext(ctx)
	if err != nil {
		return "", fmt.Errorf("connect to systemd D-Bus: %w", err)
	}
	defer conn.Close()
	return request.execute(ctx, conn)
}

type unitRequest struct {
	action                 string
	units                  []string
	properties             []string
	quiet, valuesOnly, now bool
}

func parseRequest(args []string) (unitRequest, error) {
	if len(args) == 0 {
		return unitRequest{}, fmt.Errorf("systemd action required")
	}
	r := unitRequest{action: args[0]}
	if r.action == "daemon-reload" && len(args) == 1 {
		return r, nil
	}
	switch r.action {
	case "show", "is-active", "is-enabled", "start", "stop", "restart", "reload", "enable", "disable", "reset-failed", "mask", "unmask":
	default:
		return unitRequest{}, fmt.Errorf("unsupported systemd action %q", r.action)
	}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--quiet" && (r.action == "is-active" || r.action == "is-enabled"):
			r.quiet = true
		case arg == "--all" && r.action == "show":
		case arg == "--value" && r.action == "show":
			r.valuesOnly = true
		case arg == "-p" && r.action == "show" && i+1 < len(args):
			i++
			r.properties = append(r.properties, strings.Split(args[i], ",")...)
		case strings.HasPrefix(arg, "--property=") && r.action == "show":
			r.properties = append(r.properties, strings.Split(strings.TrimPrefix(arg, "--property="), ",")...)
		case arg == "--now" && (r.action == "enable" || r.action == "disable"):
			r.now = true
		case arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "/\x00\r\n*?[]"):
			return unitRequest{}, fmt.Errorf("invalid systemd argument %q", arg)
		default:
			r.units = append(r.units, serviceUnitName(arg))
		}
	}
	for _, property := range r.properties {
		switch property {
		case "Id", "Names", "LoadState", "ActiveState", "SubState", "UnitFileState", "Result", "ExecMainStatus", "ExecMainStartTimestamp":
		default:
			return unitRequest{}, fmt.Errorf("unsupported systemd property %q", property)
		}
	}
	if len(r.units) == 0 || (r.action == "show" && len(r.properties) == 0) {
		return unitRequest{}, fmt.Errorf("systemd units and selected properties required")
	}
	return r, nil
}

func serviceUnitName(name string) string {
	switch suffix := name[strings.LastIndex(name, ".")+1:]; suffix {
	case "service", "timer", "socket", "target", "mount", "automount", "path", "slice", "scope", "swap", "device":
		if suffix != name {
			return name
		}
	}
	return name + ".service"
}

func (r unitRequest) execute(ctx context.Context, conn *systemdbus.Conn) (string, error) {
	switch r.action {
	case "show", "is-active", "is-enabled":
		return r.read(ctx, conn)
	case "daemon-reload":
		return "", conn.ReloadContext(ctx)
	case "enable", "disable", "mask", "unmask":
		var err error
		switch r.action {
		case "enable":
			_, _, err = conn.EnableUnitFilesContext(ctx, r.units, false, false)
		case "disable":
			_, err = conn.DisableUnitFilesContext(ctx, r.units, false)
		case "mask":
			_, err = conn.MaskUnitFilesContext(ctx, r.units, false, false)
		case "unmask":
			_, err = conn.UnmaskUnitFilesContext(ctx, r.units, false)
		}
		if err != nil {
			return "", fmt.Errorf("systemd %s: %w", r.action, err)
		}
		if err := conn.ReloadContext(ctx); err != nil {
			return "", fmt.Errorf("systemd %s changed unit files but manager reload failed: %w", r.action, err)
		}
		if !r.now {
			return "", nil
		}
		if r.action == "enable" {
			r.action = "start"
		} else {
			r.action = "stop"
		}
	}
	if r.action != "reset-failed" {
		if err := conn.Subscribe(); err != nil {
			return "", fmt.Errorf("subscribe to systemd D-Bus jobs: %w", err)
		}
	}
	var actionErr error
	for _, unit := range r.units {
		var err error
		if r.action == "reset-failed" {
			err = conn.ResetFailedUnitContext(ctx, unit)
		} else {
			err = runJob(ctx, conn, r.action, unit)
		}
		if err != nil {
			actionErr = errors.Join(actionErr, fmt.Errorf("systemd %s %s: %w", r.action, unit, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return "", actionErr
}

func runJob(ctx context.Context, conn *systemdbus.Conn, action, unit string) error {
	var run func(context.Context, string, string, chan<- string) (int, error)
	switch action {
	case "start":
		run = conn.StartUnitContext
	case "stop":
		run = conn.StopUnitContext
	case "restart":
		run = conn.RestartUnitContext
	case "reload":
		run = conn.ReloadUnitContext
	default:
		return fmt.Errorf("unsupported systemd job %q", action)
	}
	result := make(chan string, 1)
	if _, err := run(ctx, unit, "replace", result); err != nil {
		return err
	}
	return waitJob(ctx, result)
}

func waitJob(ctx context.Context, result <-chan string) error {
	select {
	case state := <-result:
		if state != "done" {
			return fmt.Errorf("job result %s", state)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r unitRequest) read(ctx context.Context, conn *systemdbus.Conn) (string, error) {
	var blocks []string
	var readErr error
	matched := false
	for _, unit := range r.units {
		props, err := conn.GetUnitPropertiesContext(ctx, unit)
		if missingUnit(err) {
			props = map[string]any{"Id": unit, "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead"}
			err = nil
		}
		if err != nil {
			readErr = errors.Join(readErr, fmt.Errorf("read systemd unit %s: %w", unit, err))
			continue
		}
		if r.action == "show" {
			var lines []string
			for _, name := range r.properties {
				raw := props[name]
				switch name {
				case "Result", "ExecMainStatus", "ExecMainStartTimestamp":
					if props["LoadState"] != "not-found" {
						property, err := conn.GetServicePropertyContext(ctx, unit, name)
						if err != nil {
							readErr = errors.Join(readErr, fmt.Errorf("read systemd %s %s: %w", unit, name, err))
						} else {
							raw = property.Value.Value()
						}
					}
				}
				value := formatProperty(name, raw)
				if !r.valuesOnly {
					value = name + "=" + value
				}
				lines = append(lines, value)
			}
			blocks = append(blocks, strings.Join(lines, "\n"))
			continue
		}
		value, ok := unitStatus(r.action, props)
		matched = matched || ok
		if !r.quiet {
			blocks = append(blocks, value)
		}
	}
	if r.action != "show" && !matched && readErr == nil {
		readErr = fmt.Errorf("%s: %w", r.action, errStatusMismatch)
	}
	return strings.TrimSpace(strings.Join(blocks, "\n\n")), readErr
}

func missingUnit(err error) bool {
	var value dbus.Error
	var pointer *dbus.Error
	switch {
	case errors.As(err, &value):
	case errors.As(err, &pointer):
		value = *pointer
	default:
		return false
	}
	return value.Name == "org.freedesktop.systemd1.NoSuchUnit" || value.Name == "org.freedesktop.DBus.Error.UnknownObject"
}

func unitStatus(action string, properties map[string]any) (string, bool) {
	if action == "is-active" {
		state, _ := properties["ActiveState"].(string)
		switch state {
		case "active", "reloading", "refreshing":
			return state, true
		default:
			return state, false
		}
	}
	state, _ := properties["UnitFileState"].(string)
	switch state {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "static", "indirect", "generated", "transient":
		return state, true
	default:
		return state, false
	}
}

func formatProperty(name string, value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case []string:
		return strings.Join(v, " ")
	case uint64:
		if name == "ExecMainStartTimestamp" {
			if v == 0 {
				return ""
			}
			return time.UnixMicro(int64(v)).UTC().Format(time.RFC3339)
		}
	}
	return fmt.Sprint(value)
}
