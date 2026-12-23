package updates

import (
	"context"
	"crypto/sha256"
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
	http.DefaultClient = &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != Repo+"/releases/download/v0.62.0/"+name {
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("rpm"))}, nil
	})}
	r.Assets = []Asset{{Name: name, Size: 3, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("bad")))}}
	if r.Download(context.Background(), dir, true, "aarch64") == nil {
		t.Fatal("accepted wrong digest")
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("published incomplete file")
	}
	r.Assets[0].Digest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("rpm")))
	if err := r.Download(context.Background(), dir, true, "aarch64"); err != nil {
		t.Fatal(err)
	}
}
