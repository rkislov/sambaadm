package updates

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedManifest(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	h := strings.Repeat("a", 64)
	msg := []byte(h + "  panel.rpm\n")
	sig := ed25519.Sign(key, msg)
	if verifyManifest(trust, msg, sig, "panel.rpm", "sha256:"+h) != nil {
		t.Fatal("valid manifest")
	}
	if verifyManifest(trust, msg, sig, "other.rpm", "sha256:"+h) == nil {
		t.Fatal("wrong asset")
	}
	msg[0] = 'b'
	if verifyManifest(trust, msg, sig, "panel.rpm", "sha256:"+string(msg[:64])) == nil {
		t.Fatal("modified manifest")
	}
}

func TestSignedManifestTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.pub")
	key, e := trustedKey(path)
	if e != nil || string(key) != builtinKey || len(key) == 0 {
		t.Fatal(e)
	}
	a := Asset{Name: "sambaadm-helper-0.69.0-alt1.x86_64.rpm", Digest: "sha256:be736551ac1748bf03b783bdef592888e825396b62397bc07bb9cf7104d369f3"}
	if !pinnedRollback("v0.69.0", a, key) || pinnedRollback("v0.70.0", a, key) || pinnedRollback("v0.69.0", a, nil) {
		t.Fatal("pin scope")
	}
	a.Digest += "1"
	if pinnedRollback("v0.69.0", a, key) {
		t.Fatal("altered")
	}
	if os.WriteFile(path, key, 0600) != nil || os.Chmod(path, 0666) != nil {
		t.Fatal("setup")
	}
	if _, e = trustedKey(path); e == nil {
		t.Fatal("writable anchor")
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := trustedKey(path); (e == nil) != (os.Geteuid() == 0) {
		t.Fatal("unexpected override ownership result", e)
	}
	if e := os.Symlink(path, path+".link"); e == nil {
		if _, e := trustedKey(path + ".link"); e == nil {
			t.Fatal("symlink anchor")
		}
	}
}
