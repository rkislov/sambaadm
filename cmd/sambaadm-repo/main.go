// Command sambaadm-repo builds a signed ALT APT repository in a new directory.
// It is run by the repository operator, never by the web service.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"sambaadm/internal/updates"
)

func main() {
	source := flag.String("source", "", "directory with signed SHA256SUMS and RPMs")
	tag := flag.String("tag", "", "release tag (vX.Y.Z)")
	arch := flag.String("arch", "", "x86_64 or aarch64")
	public := flag.String("public", "/etc/sambaadm/release.pub", "trusted Ed25519 public key (PEM)")
	signing := flag.String("sign", "", "repository signing key fingerprint (GnuPG)")
	dest := flag.String("output", "", "new directory")
	flag.Parse()
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Minute)
	defer stop()
	if err := updates.BuildRepository(ctx, *source, *tag, *arch, *public, *signing, *dest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
