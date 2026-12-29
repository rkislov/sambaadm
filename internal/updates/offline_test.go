package updates

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflinePackages(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	r := Release{Tag: "v1.0.1"}
	makeBundle := func(bad string) *bytes.Buffer {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		add := func(name string, v []byte) {
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(v))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(v); err != nil {
				t.Fatal(err)
			}
		}
		msg := ""
		for _, arch := range []string{"x86_64", "aarch64"} {
			for _, helper := range []bool{false, true} {
				name := r.Package(helper, arch)
				data := []byte(name)
				msg += fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
				if bad == "tamper" {
					data[0] ^= 1
				}
				if bad == "traversal" {
					name = "../" + name
				}
				if bad == "missing" && arch == "x86_64" {
					continue
				}
				add(name, data)
			}
		}
		add("SHA256SUMS", []byte(msg))
		sig := ed25519.Sign(key, []byte(msg))
		if bad == "sig" {
			sig[0] ^= 1
		}
		add("SHA256SUMS.sig", sig)
		if bad == "duplicate" {
			add("SHA256SUMS", []byte(msg))
		}
		if e := tw.Close(); e != nil {
			t.Fatal(e)
		}
		if bad == "trailing" {
			b.WriteByte(1)
		}
		return &b
	}
	base := t.TempDir()
	for _, bad := range []string{"tamper", "traversal", "missing", "sig", "duplicate", "trailing"} {
		if _, e := importBundle(base, trust, makeBundle(bad)); e == nil {
			t.Fatal(bad)
		}
		if entries, _ := os.ReadDir(base); len(entries) != 0 {
			t.Fatal("partial release")
		}
	}
	got, e := importBundle(base, trust, makeBundle(""))
	if e != nil || len(got.Assets) != 4 || got.Tag != r.Tag {
		t.Fatal(got, e)
	}
	if _, e = importBundle(base, trust, makeBundle("")); e == nil {
		t.Fatal("overwritten release")
	}
	if e = os.WriteFile(filepath.Join(base, r.Tag, got.Assets[0].Name), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readBundle(filepath.Join(base, r.Tag), r.Tag, trust, true); e == nil {
		t.Fatal("changed package")
	}
}

// The optional packaging test uses throwaway keys in an isolated ALT builder.
func TestALTRepository(t *testing.T) {
	src := os.Getenv("SAMBAADM_TEST_RPMS")
	if src == "" {
		t.Skip("requires ALT packaging fixture")
	}
	arch := os.Getenv("SAMBAADM_TEST_ARCH")
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	tag := "v0.67.0"
	rel := Release{Tag: tag}
	var manifest []byte
	for _, helper := range []bool{false, true} {
		name := rel.Package(helper, arch)
		b, e := os.ReadFile(filepath.Join(src, name))
		if e != nil {
			t.Fatal(e)
		}
		write(name, b)
		manifest = fmt.Appendf(manifest, "%x  %s\n", sha256.Sum256(b), name)
	}
	write("SHA256SUMS", manifest)
	write("SHA256SUMS.sig", ed25519.Sign(priv, manifest))
	build := func(target string) error {
		return BuildRepository(t.Context(), dir, tag, arch, filepath.Join(dir, "public.pem"), os.Getenv("SAMBAADM_TEST_SIGN"), filepath.Join(dir, target))
	}
	if e = build("repo"); e != nil {
		t.Fatal(e)
	}
	if e = build("repo"); e == nil {
		t.Fatal("overwriting output")
	}
	write(rel.Package(true, arch), []byte("tampered"))
	if e = build("tampered"); e == nil {
		t.Fatal("accepted modified RPM")
	}
}
