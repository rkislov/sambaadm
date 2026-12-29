package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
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

// The locally installed trust anchor cannot be replaced by a release asset.
func (r Release) signedAsset(ctx context.Context, a Asset) error {
	info, err := os.Lstat(releaseKey)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 4096 {
		return errSignature
	}
	key, err := os.ReadFile(releaseKey)
	if err != nil {
		return errSignature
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
	return verifyManifest(key, sums, sig, a.Name, a.Digest)
}
