package main

import (
	"fmt"
	"os"
	"sambaadm/internal/updates"

	"sambaadm/internal/cli"
	"sambaadm/internal/systemd"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "online-update-worker" {
		if err := updates.Worker(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if code, handled := systemd.WorkerCommand(os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
