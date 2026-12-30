package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const releaseKey = "/etc/sambaadm/release.pub"

var errSignature = errors.New("нет действительной подписи релиза для пакета")

func verifyManifest(key, manifest, sig []byte, name, digest string) error {
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return errSignature
	}
	raw, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := raw.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(pub, manifest, sig) {
		return errSignature
	}
	count := 0
	for _, line := range strings.Split(string(manifest), "\n") {
		hash, file, ok := strings.Cut(line, "  ")
		if !ok || file != name {
			continue
		}
		if len(hash) != 64 || "sha256:"+hash != digest {
			return errSignature
		}
		count++
	}
	if count != 1 {
		return errSignature
	}
	return nil
}

//go:embed release.pub
var builtinKey string

func Fingerprint() string {
	key, e := mirrorKey()
	block, rest := pem.Decode(key)
	if e != nil || block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return ""
	}
	raw, e := x509.ParsePKIXPublicKey(block.Bytes)
	if _, ok := raw.(ed25519.PublicKey); !ok || e != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
}

func (r Release) Preflight(ctx context.Context) error {
	a, e := r.Find(r.ServerRPM())
	if e != nil {
		return e
	}
	if Offline() {
		verified, e := localCheck(r.Tag)
		if e != nil {
			return e
		}
		other, e := verified.Find(a.Name)
		if e != nil || other != a {
			return errSignature
		}
		return nil
	}
	key, e := mirrorKey()
	if e != nil {
		return e
	}
	return r.signedAsset(ctx, a, key, "")
}
func (r Release) signedAsset(ctx context.Context, a Asset, key []byte, proof string) error {
	if pinnedRollback(r.Tag, a, key) {
		return nil
	}
	getFile := func(file string, max int64) ([]byte, error) {
		body, e := get(ctx, Repo+"/releases/download/"+r.Tag+"/"+file)
		if e != nil {
			return nil, e
		}
		defer body.Close()
		data, e := io.ReadAll(io.LimitReader(body, max+1))
		if e != nil || int64(len(data)) > max {
			return nil, fmt.Errorf("ошибка чтения %s", file)
		}
		return data, nil
	}
	sums, e := getFile("SHA256SUMS", 1<<20)
	if e != nil {
		return e
	}
	sig, e := getFile("SHA256SUMS.sig", ed25519.SignatureSize)
	if e != nil {
		return e
	}
	if err := verifyManifest(key, sums, sig, a.Name, a.Digest); err != nil {
		return err
	}
	if proof == "" {
		return nil
	}
	f, e := os.CreateTemp(filepath.Dir(proof), ".proof-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(append(sig, sums...))
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), proof)
}

// The last unsigned helper is needed to roll back the first signed upgrade.
// Only these exact bytes from v0.69.0 are trusted with the built-in anchor.
func pinnedRollback(tag string, a Asset, key []byte) bool {
	if tag != "v0.69.0" || !bytes.Equal(key, []byte(builtinKey)) {
		return false
	}
	switch a.Name {
	case "sambaadm-helper-0.69.0-alt1.x86_64.rpm":
		return a.Digest == "sha256:be736551ac1748bf03b783bdef592888e825396b62397bc07bb9cf7104d369f3"
	case "sambaadm-helper-0.69.0-alt1.aarch64.rpm":
		return a.Digest == "sha256:577e56ab9ef42c969244e38e8191ea46ce924529261e4cea8dfc930de7690df7"
	}
	return false
}
func cachedProof(path string, key []byte, a Asset) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20+ed25519.SignatureSize {
		return errSignature
	}
	data, e := os.ReadFile(path)
	if e != nil || len(data) <= ed25519.SignatureSize {
		return errSignature
	}
	return verifyManifest(key, data[ed25519.SignatureSize:], data[:ed25519.SignatureSize], a.Name, a.Digest)
}
