package systemd

import (
	"bytes"
	"strings"
	"testing"
)

func TestWorkerCommandLocalBoundary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if _, handled := WorkerCommand([]string{"serve"}, &stdout, &stderr); handled {
		t.Fatal("worker command intercepted a normal CLI mode")
	}

	for _, request := range [][]string{
		{"daemon-reexec"},
		{"daemon-reload", "samba.service"},
		{"start", "--system", "samba"},
		{"start", "../../samba.service"},
		{"stop", "samba*.service"},
		{"show", "--property=Environment", "samba.service"},
	} {
		stderr.Reset()
		code, handled := WorkerCommand(append([]string{"_systemd-unit"}, request...), &stdout, &stderr)
		if !handled || code != 1 || !strings.Contains(stderr.String(), "systemd") || stdout.Len() != 0 {
			t.Fatalf("unexpected result for %q: handled=%t code=%d stderr=%q", request, handled, code, stderr.String())
		}
	}
}
