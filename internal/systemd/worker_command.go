package systemd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const workerCommand = "_systemd-unit"

// WorkerEnvironment points bundled scripts at the same installed binary
// that launched them. Domain bootstrap can use sambaadm before installing the helper.
func WorkerEnvironment(values ...string) []string {
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		return values
	}
	return append(values, "SAMBAADM_SYSTEMD_BINARY="+executable)
}

// WorkerCommand handles the private local entry point used by bundled workers.
// It does not go through the web or helper RPC dispatchers.
func WorkerCommand(args []string, stdout, stderr io.Writer) (code int, handled bool) {
	if len(args) == 0 || args[0] != workerCommand {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := run(ctx, args[1:])
	if out != "" {
		fmt.Fprintln(stdout, out)
	}
	if err != nil {
		if !errors.Is(err, errStatusMismatch) {
			fmt.Fprintln(stderr, err)
		}
		return 1, true
	}
	return 0, true
}
