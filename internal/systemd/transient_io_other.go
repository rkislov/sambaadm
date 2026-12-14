//go:build !linux

package systemd

import (
	"context"
	"fmt"
	"runtime"
)

func (u Transient) StartInput(context.Context, []byte) (<-chan error, error) {
	return nil, fmt.Errorf("systemd D-Bus workers are unavailable on %s", runtime.GOOS)
}

func (u Transient) Output(context.Context, []byte, int64, bool) ([]byte, error) {
	return nil, fmt.Errorf("systemd D-Bus workers are unavailable on %s", runtime.GOOS)
}
