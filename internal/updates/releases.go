package updates

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	goversion "go/version"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"sambaadm/internal/version"
)

const Socket = "/run/sambaadm-update.sock"
const Status = "/run/sambaadm-update.status"
const Repo = "https://github.com/rkislov/sambaadm"

var stable = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type Asset struct {
	Name   string
	Digest string
	Size   int64
}
type Release struct {
	Tag               string `json:"tag_name"`
	Body              string
	Draft, Prerelease bool
	Assets            []Asset
}

func Stable(tag string) bool { return stable.MatchString(tag) }

func Current() string { return "v" + strings.TrimPrefix(version.Version, "v") }
func (r Release) Newer(current string) bool {
	if !stable.MatchString(r.Tag) || !stable.MatchString(current) {
		return false
	}
	return goversion.Compare("go"+r.Tag[1:], "go"+current[1:]) > 0
}
func (r Release) Package(helper bool, arch string) string {
	if !stable.MatchString(r.Tag) || (arch != "x86_64" && arch != "aarch64") {
		return ""
	}
	prefix := "sambaadm-"
	if helper {
		prefix += "helper-"
	}
	return prefix + r.Tag[1:] + "-alt1." + arch + ".rpm"
}
func (r Release) ServerRPM() string {
	return r.Package(false, map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH])
}
func (r Release) Find(name string) (Asset, error) {
	for _, a := range r.Assets {
		if name != "" && a.Name == name && a.Size > 0 && a.Size < 64<<20 && strings.HasPrefix(a.Digest, "sha256:") && len(a.Digest) == 71 {
			return a, nil
		}
	}
	return Asset{}, fmt.Errorf("RPM с SHA-256 отсутствует в релизе")
}
func get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("нет связи с GitHub")
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}
func Check(ctx context.Context, tag string) (Release, error) {
	if Offline() {
		return localCheck(tag)
	}
	var r Release
	endpoint := "latest"
	if tag != "" {
		if !stable.MatchString(tag) {
			return r, fmt.Errorf("нужна стабильная версия")
		}
		endpoint = "tags/" + tag
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	body, err := get(ctx, "https://api.github.com/repos/rkislov/sambaadm/releases/"+endpoint)
	if err != nil {
		return r, err
	}
	defer body.Close()
	if json.NewDecoder(io.LimitReader(body, 2<<20)).Decode(&r) != nil || r.Draft || r.Prerelease || !stable.MatchString(r.Tag) || (tag != "" && r.Tag != tag) {
		return Release{}, fmt.Errorf("не удалось проверить версию релиза")
	}
	return r, nil
}
func (r Release) Download(ctx context.Context, dir string, helper bool, arch string) error {
	key, err := mirrorKey()
	if err != nil {
		return err
	}
	return r.download(ctx, dir, helper, arch, key)
}
func (r Release) download(ctx context.Context, dir string, helper bool, arch string, key []byte) error {
	name := r.Package(helper, arch)
	a, err := r.Find(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var body io.ReadCloser
	if Offline() {
		body, err = localSource(r.Tag, a)
	} else {
		proof := ""
		if helper {
			proof = filepath.Join(dir, name+".proof")
		}
		if err = r.signedAsset(ctx, a, key, proof); err != nil {
			return err
		}
		body, err = get(ctx, Repo+"/releases/download/"+r.Tag+"/"+name)
	}
	if err != nil {
		return err
	}
	defer body.Close()
	f, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, a.Size+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || n != a.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != a.Digest {
		return fmt.Errorf("ошибка проверки размера или SHA-256 пакета")
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

func (r Release) Lines() []string { return strings.Split(r.Body, "\n") }
