package updates

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Both the unprivileged web service and the socket activated updater
// independently consult a root-managed switch. Never fall back to GitHub.
const mirror = "/var/lib/sambaadm/releases"
const OfflineLimit = 259 << 20

var offlineRPM = regexp.MustCompile("^sambaadm-(?:helper-)?([0-9]+[.][0-9]+[.][0-9]+)-alt1[.](?:aarch64|x86_64)[.]rpm$")
var errOffline = errors.New("нужен подписанный tar с четырьмя RPM одной версии, SHA256SUMS и SHA256SUMS.sig")

func Offline() bool {
	_, err := os.Lstat("/etc/sambaadm/offline")
	return !os.IsNotExist(err)
}
func mirrorKey() ([]byte, error) {
	return trustedKey(releaseKey)
}
func trustedKey(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return []byte(builtinKey), nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 4096 {
		return nil, errSignature
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errSignature
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0022 != 0 || !trustedKeyOwner(opened) {
		return nil, errSignature
	}
	data, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(data) > 4096 {
		return nil, errSignature
	}
	return data, nil
}
func ImportOffline(input io.Reader) (Release, error) {
	if !Offline() {
		return Release{}, errOffline
	}
	key, e := mirrorKey()
	if e != nil {
		return Release{}, e
	}
	return importBundle(mirror, key, input)
}
func importBundle(base string, key []byte, input io.Reader) (Release, error) {
	var empty Release
	if e := os.MkdirAll(base, 0700); e != nil {
		return empty, e
	}
	tmp, e := os.MkdirTemp(base, ".import-")
	if e != nil {
		return empty, e
	}
	defer os.RemoveAll(tmp)
	stream := &io.LimitedReader{R: input, N: OfflineLimit + 1}
	archive := tar.NewReader(stream)
	tag := ""
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil || header.Typeflag != tar.TypeReg || header.Size < 1 || len(seen) >= 6 || seen[header.Name] {
			return empty, errOffline
		}
		name := header.Name
		size := int64(64<<20) - 1
		switch name {
		case "SHA256SUMS":
			size = 1 << 20
		case "SHA256SUMS.sig":
			size = 64
		default:
			match := offlineRPM.FindStringSubmatch(name)
			if match == nil || len(name) > 100 || !Stable("v"+match[1]) || tag != "" && tag != "v"+match[1] {
				return empty, errOffline
			}
			tag = "v" + match[1]
		}
		if header.Size > size {
			return empty, errOffline
		}
		seen[name] = true
		f, e := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return empty, e
		}
		_, e = io.CopyN(f, archive, header.Size)
		if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
			return empty, e
		}
	}
	if len(seen) != 6 || stream.N <= 0 {
		return empty, errOffline
	}
	// tar writers may append zero blocks. Disallow concatenated archives.
	var tail [4096]byte
	for {
		n, e := stream.Read(tail[:])
		for _, v := range tail[:n] {
			if v != 0 {
				return empty, errOffline
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return empty, e
		}
	}
	if stream.N <= 0 {
		return empty, errOffline
	}
	r, e := readBundle(tmp, tag, key, true)
	if e != nil {
		return empty, e
	}
	if e = os.Rename(tmp, filepath.Join(base, tag)); e != nil {
		return empty, errors.New("не удалось добавить выпуск, проверьте наличие версии и место на диске")
	}
	return r, nil
}
func smallFile(root *os.Root, name string, limit int64) ([]byte, error) {
	st, e := root.Lstat(name)
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errOffline
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(raw)) > limit {
		return nil, errOffline
	}
	return raw, e
}
func readBundle(path, tag string, key []byte, verify bool) (Release, error) {
	r := Release{Tag: tag, Body: "Локальное зеркало · подпись манифеста проверена"}
	if !Stable(tag) {
		return r, errOffline
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return r, errOffline
	}
	defer root.Close()
	manifest, e := smallFile(root, "SHA256SUMS", 1<<20)
	if e != nil {
		return r, e
	}
	sig, e := smallFile(root, "SHA256SUMS.sig", 64)
	if e != nil {
		return r, e
	}
	for _, arch := range []string{"x86_64", "aarch64"} {
		for _, helper := range []bool{false, true} {
			name := r.Package(helper, arch)
			digest := ""
			for _, line := range strings.Split(string(manifest), "\n") {
				if sum, file, ok := strings.Cut(line, "  "); ok && name == file {
					digest = "sha256:" + sum
				}
			}
			if verifyManifest(key, manifest, sig, name, digest) != nil {
				return r, errSignature
			}
			st, e := root.Lstat(name)
			if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() >= 64<<20 {
				return r, errOffline
			}
			if verify {
				f, e := root.Open(name)
				if e != nil {
					return r, e
				}
				h := sha256.New()
				n, e := io.Copy(h, io.LimitReader(f, st.Size()+1))
				if errors.Join(e, f.Close()) != nil || n != st.Size() || fmt.Sprintf("sha256:%x", h.Sum(nil)) != digest {
					return r, errSignature
				}
			}
			r.Assets = append(r.Assets, Asset{Name: name, Size: st.Size(), Digest: digest})
		}
	}
	return r, nil
}
func localCheck(tag string) (Release, error) {
	key, e := mirrorKey()
	if e != nil {
		return Release{}, e
	}
	if tag == "" {
		dirs, e := os.ReadDir(mirror)
		if e != nil {
			return Release{}, errOffline
		}
		for _, d := range dirs {
			if d.IsDir() && Stable(d.Name()) && (tag == "" || (Release{Tag: d.Name()}).Newer(tag)) {
				tag = d.Name()
			}
		}
	}
	if !Stable(tag) {
		return Release{}, errOffline
	}
	return readBundle(filepath.Join(mirror, tag), tag, key, false)
}
func LocalHelperPath(tag, arch string) (string, error) {
	r, e := localCheck(tag)
	if e != nil {
		return "", e
	}
	a, e := r.Find(r.Package(true, arch))
	if e != nil {
		return "", e
	}
	return filepath.Join(mirror, tag, a.Name), nil
}
func localSource(tag string, a Asset) (io.ReadCloser, error) {
	r, e := localCheck(tag)
	if e != nil {
		return nil, e
	}
	verified, e := r.Find(a.Name)
	if e != nil || a != verified {
		return nil, errSignature
	}
	root, e := os.OpenRoot(filepath.Join(mirror, tag))
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return root.Open(a.Name)
}

// Recheck the exact bytes about to go to a helper, including rollback RPMs.
func VerifyLocalHelper(ctx context.Context, dir, tag, arch string, rpm []byte) error {
	if !Offline() {
		r := Release{Tag: tag}
		a := Asset{Name: r.Package(true, arch), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(rpm))}
		key, e := mirrorKey()
		if e != nil || a.Name == "" {
			return errSignature
		}
		proof := filepath.Join(dir, a.Name+".proof")
		if pinnedRollback(tag, a, key) || cachedProof(proof, key, a) == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		return r.signedAsset(ctx, a, key, proof)
	}
	r, e := localCheck(tag)
	if e != nil {
		return e
	}
	a, e := r.Find(r.Package(true, arch))
	if e != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(rpm)) != a.Digest {
		return errSignature
	}
	return nil
}
