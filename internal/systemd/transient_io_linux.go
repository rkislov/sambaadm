package systemd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	systemdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// StartInput passes worker input through an anonymous file descriptor. The
// returned channel reports worker completion even after the request returns.
func (u Transient) StartInput(ctx context.Context, payload []byte) (<-chan error, error) {
	return u.startWithIO(ctx, payload, nil, false)
}

// Output runs a bounded worker and captures up to limit bytes of stdout. With
// combined set, stderr goes to the same descriptor.
func (u Transient) Output(ctx context.Context, payload []byte, limit int64, combined bool) ([]byte, error) {
	if u.Name == "" {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, err
		}
		u.Name = "sambaadm-probe-" + hex.EncodeToString(nonce[:]) + ".service"
	}
	output, err := anonymousFile("sambaadm-worker-output")
	if err != nil {
		return nil, err
	}
	defer output.Close()
	done, err := u.startWithIO(ctx, payload, output, combined)
	if err != nil {
		return nil, err
	}
	select {
	case err = <-done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	data, readErr := io.ReadAll(io.NewSectionReader(output, 0, limit))
	if readErr != nil {
		return nil, readErr
	}
	return data, err
}

func (u Transient) startWithIO(ctx context.Context, payload []byte, output *os.File, combined bool) (<-chan error, error) {
	if u.Runtime <= 0 {
		return nil, fmt.Errorf("worker time limit required")
	}
	runtimeLimit := u.Runtime
	// A oneshot start job completes with the process exit status. Its deadline
	// is TimeoutStartUSec rather than RuntimeMaxUSec.
	u.Type, u.Runtime, u.Collect, u.NoBlock = "oneshot", 0, true, false
	props, err := u.properties()
	if err != nil {
		return nil, err
	}
	input, err := anonymousFile("sambaadm-worker-input")
	if err != nil {
		return nil, err
	}
	defer input.Close()
	if _, err := input.Write(payload); err != nil {
		return nil, err
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	props = append(props,
		systemdbus.Property{Name: "TimeoutStartUSec", Value: dbus.MakeVariant(uint64(runtimeLimit.Microseconds()))},
		systemdbus.Property{Name: "StandardInputFileDescriptor", Value: dbus.MakeVariant(dbus.UnixFD(input.Fd()))},
	)
	if output == nil {
		props = append(props, systemdbus.Property{Name: "StandardOutput", Value: dbus.MakeVariant("null")})
	} else {
		props = append(props, systemdbus.Property{Name: "StandardOutputFileDescriptor", Value: dbus.MakeVariant(dbus.UnixFD(output.Fd()))})
	}
	if output != nil && combined {
		props = append(props, systemdbus.Property{Name: "StandardErrorFileDescriptor", Value: dbus.MakeVariant(dbus.UnixFD(output.Fd()))})
	} else {
		props = append(props, systemdbus.Property{Name: "StandardError", Value: dbus.MakeVariant("null")})
	}

	launchCtx, finishLaunch := context.WithTimeout(ctx, 12*time.Second)
	defer finishLaunch()
	waitCtx, finishWait := context.WithTimeout(context.WithoutCancel(ctx), runtimeLimit+30*time.Second)
	cancelOnLaunch := context.AfterFunc(launchCtx, finishWait)
	conn, err := systemdbus.NewWithContext(waitCtx)
	if err != nil {
		cancelOnLaunch()
		finishWait()
		return nil, fmt.Errorf("connect to systemd D-Bus: %w", err)
	}

	result := make(chan string, 1)
	if err = conn.Subscribe(); err == nil {
		_, err = conn.StartTransientUnitContext(launchCtx, u.Name, "fail", props, result)
	}
	cancelOnLaunch()
	if err != nil {
		conn.Close()
		finishWait()
		return nil, fmt.Errorf("submit transient worker %s: %w", u.Name, err)
	}

	done := make(chan error, 1)
	go func() {
		defer finishWait()
		defer conn.Close()
		done <- waitJob(waitCtx, result)
	}()
	return done, nil
}

func anonymousFile(name string) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("create anonymous worker descriptor: %w", err)
	}
	return os.NewFile(uintptr(fd), name), nil
}
