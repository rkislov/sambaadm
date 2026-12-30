package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestReleaseDownload(t *testing.T) {
	r := Release{Tag: "v0.62.0"}
	if !r.Newer("v0.9.9") || r.Newer("v0.62.0") || r.Newer("v0.63.0") || r.Newer("dev") {
		t.Fatal("version comparison")
	}
	name := r.Package(true, "aarch64")
	if name != "sambaadm-helper-0.62.0-alt1.aarch64.rpm" || r.Package(true, "../") != "" {
		t.Fatal(name)
	}
	dir := t.TempDir()
	original := http.DefaultClient
	defer func() { http.DefaultClient = original }()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	sums := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte("rpm")), name)
	files := map[string]string{"SHA256SUMS": sums, "SHA256SUMS.sig": string(ed25519.Sign(key, []byte(sums))), name: "rpm"}
	http.DefaultClient = &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		data, ok := files[strings.TrimPrefix(req.URL.String(), Repo+"/releases/download/v0.62.0/")]
		if !ok {
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	r.Assets = []Asset{{Name: name, Size: 3, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("bad")))}}
	if r.download(context.Background(), dir, true, "aarch64", trust) == nil {
		t.Fatal("accepted wrong digest")
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("published incomplete file")
	}
	r.Assets[0].Digest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("rpm")))
	if err := r.Download(context.Background(), dir, true, "aarch64"); err == nil {
		t.Fatal("untrusted signature")
	}
	files[name] = "bad"
	if err := r.download(context.Background(), dir, true, "aarch64", trust); err == nil {
		t.Fatal("modified RPM")
	}
	files[name] = "rpm"
	if err := r.download(context.Background(), dir, true, "aarch64", trust); err != nil {
		t.Fatal(err)
	}
	proof := filepath.Join(dir, name+".proof")
	if cachedProof(proof, trust, r.Assets[0]) != nil {
		t.Fatal("missing proof")
	}
	a := r.Assets[0]
	a.Digest = "sha256:" + strings.Repeat("0", 64)
	if cachedProof(proof, trust, a) == nil {
		t.Fatal("tampered package")
	}
}
