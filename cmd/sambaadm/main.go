package main

import (
	"os"

	"sambaadm/internal/cli"
	"sambaadm/internal/systemd"
)

func main() {
	if code, handled := systemd.WorkerCommand(os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
