package updates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Copy only verified bytes to a private directory. The repository signature
// and release signature have distinct trust anchors.
func BuildRepository(ctx context.Context, source, tag, arch, public, signing, dest string) error {
	release := Release{Tag: tag}
	if _, err := hex.DecodeString(signing); err != nil || len(signing) != 40 || release.Package(true, arch) == "" || source == "" || dest == "" {
		return errors.New("specify source, tag, architecture, full signing key fingerprint and output")
	}
	target, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(target); !os.IsNotExist(err) {
		return errors.New("choose a new output directory")
	}
	key, err := os.ReadFile(public)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer root.Close()
	manifest, err := smallFile(root, "SHA256SUMS", 1<<20)
	if err != nil {
		return err
	}
	signature, err := smallFile(root, "SHA256SUMS.sig", 64)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(target), ".apt-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	rpms := filepath.Join(stage, arch, "RPMS.sambaadm")
	if err = os.MkdirAll(rpms, 0755); err != nil {
		return err
	}
	for _, helper := range []bool{false, true} {
		name := release.Package(helper, arch)
		b, e := smallFile(root, name, 64<<20)
		if e != nil {
			return e
		}
		if e = verifyManifest(key, manifest, signature, name, fmt.Sprintf("sha256:%x", sha256.Sum256(b))); e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(rpms, name), b, 0644); e != nil {
			return e
		}
	}
	cmd := exec.CommandContext(ctx, "genbasedir", "--create", "--sign", "--default-key="+signing, "--topdir="+stage, arch, "sambaadm")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return err
	}
	index := filepath.Join(stage, arch, "base", "release")
	// genbasedir appends an ASCII-armored detached signature to the exact
	// release bytes. Verify the pair, leaving the original index intact.
	raw, err := os.ReadFile(index)
	if err != nil {
		return err
	}
	n := bytes.Index(raw, []byte("-----BEGIN PGP SIGNATURE-----"))
	if n <= 0 {
		return errors.New("unsigned repository index")
	}
	sig, err := os.CreateTemp(stage, ".check-")
	if err != nil {
		return err
	}
	_, err = sig.Write(raw[n:])
	if err = errors.Join(err, sig.Close()); err != nil {
		return err
	}
	verify := exec.CommandContext(ctx, "gpg", "--batch", "--status-fd", "1", "--verify", sig.Name(), "-")
	verify.Stdin = bytes.NewReader(raw[:n])
	verify.Stderr = os.Stderr
	status, err := verify.Output()
	if err != nil {
		return fmt.Errorf("repository signature verification: %w", err)
	}
	matched := false
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "[GNUPG:]" && fields[1] == "VALIDSIG" && (strings.EqualFold(fields[2], signing) || strings.EqualFold(fields[len(fields)-1], signing)) {
			matched = true
		}
	}
	if !matched {
		return errors.New("unexpected repository signer")
	}
	if err = os.Remove(sig.Name()); err != nil {
		return err
	}
	return os.Rename(stage, target)
}
