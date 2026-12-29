package updates

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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
