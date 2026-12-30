// Command sambaadm-inventory runs the local, administrator-installed collector.
// It receives no commands, arguments or scripts from the network.
package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

const serviceName = "SambaadmInventory"

type agent struct{ exe, script string }

func (a agent) Execute(_ []string, controls <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	logging, _ := eventlog.Open(serviceName)
	if logging != nil {
		defer logging.Close()
	}
	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- current
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			limit, stop := context.WithTimeout(ctx, 4*time.Minute)
			cmd := exec.CommandContext(limit, a.exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", a.script, "-Send", "-Machine")
			cmd.Dir = filepath.Dir(a.script)
			err := cmd.Run()
			stop()
			interval := 6 * time.Hour
			if err != nil {
				interval = 15 * time.Minute
				if ctx.Err() == nil && logging != nil {
					_ = logging.Warning(2, "Inventory failed. Verify machine registration, DNS and HTTPS. Retrying in 15 minutes.")
				}
			} else if logging != nil {
				_ = logging.Info(1, "Inventory submitted")
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
	}()
	for q := range controls {
		switch q.Cmd {
		case svc.Interrogate:
			status <- current
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			return false, 0
		}
	}
	return false, 0
}
func main() {
	dir, e := windows.GetSystemDirectory()
	if e != nil {
		os.Exit(1)
	}
	self, e := os.Executable()
	if e != nil {
		os.Exit(1)
	}
	worker := agent{filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), filepath.Join(filepath.Dir(self), "windows-inventory.ps1")}
	if svc.Run(serviceName, worker) != nil {
		os.Exit(1)
	}
}
