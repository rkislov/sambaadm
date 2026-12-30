package web

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-ldap/ldap/v3"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	ldapproto "sambaadm/internal/ldap"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"sambaadm/internal/agent"
	"sambaadm/internal/auth"
	"sambaadm/internal/bootstrap"
	"sambaadm/internal/config"
	"sambaadm/internal/service"
	"sambaadm/internal/updates"
	"sambaadm/internal/version"
)

type helperInstallNode struct {
	Node        string   `json:"node"`
	Fingerprint string   `json:"fingerprint"`
	Phase       string   `json:"phase"`
	Logs        []string `json:"logs"`
	Error       string   `json:"error,omitempty"`
}
type helperInstallJob struct {
	OU      string              `json:"ou,omitempty"`
	Target  string              `json:"target,omitempty"`
	ID      string              `json:"id"`
	Actor   string              `json:"actor"`
	Created time.Time           `json:"created"`
	Updated time.Time           `json:"updated"`
	Port    int                 `json:"port"`
	Status  string              `json:"status"`
	Nodes   []helperInstallNode `json:"nodes"`
}

var installVersionPattern = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+)(?:-|$)`)
var installStagePattern = regexp.MustCompile(`^/var/tmp/sambaadm-install\.[A-Za-z0-9]+$`)

func helperInstallVersion() string {
	m := installVersionPattern.FindStringSubmatch(version.Version)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}
func (s *Server) installDir() (string, error) {
	dir := s.cfg.Server.EnrollmentDir
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("Укажите server.enrollment_dir для автоматической регистрации helper")
	}
	dir = filepath.Join(dir, "install-jobs")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return "", e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("Каталог установки требует прав 0700")
	}
	return dir, nil
}
func (s *Server) saveInstall(j *helperInstallJob) error {
	dir, e := s.installDir()
	if e != nil {
		return e
	}
	j.Updated = time.Now().UTC()
	data, e := json.MarshalIndent(j, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".job-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, j.ID+".json"))
}
func (s *Server) readInstall(id string) (*helperInstallJob, error) {
	if _, e := uuid.Parse(id); e != nil {
		return nil, fmt.Errorf("Некорректный номер установки")
	}
	dir, e := s.installDir()
	if e != nil {
		return nil, e
	}
	raw, e := os.ReadFile(filepath.Join(dir, id+".json"))
	if e != nil {
		return nil, e
	}
	var j helperInstallJob
	e = json.Unmarshal(raw, &j)
	return &j, e
}
func (s *Server) helperPackage(arch string) (string, error) {
	if arch != "x86_64" && arch != "aarch64" {
		return "", fmt.Errorf("Поддерживаются x86_64 и aarch64")
	}
	v := helperInstallVersion()
	if v == "" {
		return "", fmt.Errorf("Для установки нужна релизная версия sambaadm")
	}
	if updates.Offline() {
		return updates.LocalHelperPath("v"+v, arch)
	}
	name := "sambaadm-helper-" + v + "-alt1." + arch + ".rpm"
	for _, p := range []string{filepath.Join(s.cfg.Server.EnrollmentDir, "packages", name), filepath.Join("/usr/share/sambaadm/helper-packages", name)} {
		if st, e := os.Stat(p); e == nil && st.Mode().IsRegular() && st.Size() > 0 && st.Size() < 64<<20 {
			return p, nil
		}
	}
	return "", fmt.Errorf("Загрузите RPM helper версии %s для %s в мастере установки", v, arch)
}
func redactInstall(line string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			line = strings.ReplaceAll(line, secret, "[скрыто]")
		}
	}
	line = strings.Map(func(r rune) rune {
		if r < 32 && r != '\t' {
			return -1
		}
		return r
	}, line)
	if len(line) > 2000 {
		line = line[:2000] + "…"
	}
	return line
}
func (s *Server) installLog(j *helperInstallJob, n int, phase, line string, secrets ...string) {
	s.helperInstallMu.Lock()
	defer s.helperInstallMu.Unlock()
	node := &j.Nodes[n]
	if phase != "" {
		node.Phase = phase
	}
	if line != "" {
		node.Logs = append(node.Logs, time.Now().Format("15:04:05")+" · "+redactInstall(line, secrets...))
		if len(node.Logs) > 400 {
			node.Logs = node.Logs[len(node.Logs)-400:]
		}
	}
	_ = s.saveInstall(j)
}

// validateHelperInstallNodes normalizes the selection in place before it is used
// for SSH and registration.
func validateHelperInstallNodes(nodes []string, newNode, domain string, dcs []service.Controller) error {
	allowed := make(map[string]bool, len(dcs))
	for _, dc := range dcs {
		allowed[strings.ToLower(dc.DNS)] = true
	}
	for i, name := range nodes {
		nodes[i] = strings.ToLower(name)
	}
	if newNode != "" {
		newNode = strings.ToLower(newNode)
		domain = strings.ToLower(domain)
		if len(nodes) != 1 || nodes[0] != newNode || !enrollmentDNS(newNode) || !strings.HasSuffix(newNode, "."+domain) || allowed[newNode] {
			return errors.New("Укажите полное имя одного нового сервера в текущем домене")
		}
		allowed[newNode] = true
	}
	selected := make(map[string]bool, len(nodes))
	for _, name := range nodes {
		if !allowed[name] || !enrollmentDNS(name) || selected[name] {
			return errors.New("Выберите уникальные DNS-имена контроллеров из каталога")
		}
		selected[name] = true
	}
	return nil
}

func (s *Server) stationNodes(ctx context.Context, ou string) ([]string, error) {
	dir, e := ldap.ParseDN(ou)
	base, f := ldap.ParseDN(s.cfg.LDAP.BaseDN)
	if e != nil || f != nil || !base.AncestorOfFold(dir) || len(s.cfg.Server.Workstations) == 0 || !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
		return nil, errOperation
	}
	if _, e = s.ldap.SearchOne(ctx, ldapproto.SearchOptions{BaseDN: ou, Scope: ldapproto.ScopeBase(), Filter: "(objectClass=organizationalUnit)", Attributes: []string{"dn"}}); e != nil {
		return nil, errOperation
	}
	dcs, e := s.svcs.Sites.Controllers(ctx)
	if e != nil || len(dcs) == 0 {
		return nil, errOperation
	}
	rows, e := s.ldap.Search(ctx, ldapproto.SearchOptions{BaseDN: ou, Scope: ldapproto.ScopeSubtree(), Filter: "(&(objectClass=computer)(dNSHostName=*))", Attributes: []string{"dNSHostName", "userAccountControl"}})
	if e != nil {
		return nil, errOperation
	}
	domain := "." + strings.ToLower(dnsFromBaseDN(s.cfg.LDAP.BaseDN))
	var out []string
	for _, row := range rows {
		name := strings.ToLower(row.GetAttributeValue("dNSHostName"))
		uac, err := strconv.ParseUint(row.GetAttributeValue("userAccountControl"), 10, 32)
		if err != nil || uac&0x1000 == 0 || uac&(0x2|0x2000|0x4000000) != 0 || !enrollmentDNS(name) || !strings.HasSuffix(name, domain) || !slices.Contains(s.cfg.Server.Workstations, name) {
			continue
		}
		if slices.ContainsFunc(dcs, func(d service.Controller) bool { return strings.EqualFold(name, d.DNS) }) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}
func (s *Server) handleHelperInstall(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if _, e := s.installDir(); e != nil {
		writeJSON(w, 409, map[string]string{"error": e.Error()})
		return
	}
	actor := sessionFrom(r).Username
	if r.Method == http.MethodGet {
		s.helperInstallMu.Lock()
		defer s.helperInstallMu.Unlock()
		page, pageSize, err := installPageQuery(r)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		jobs, total, pages, page, running, err := s.installPage(actor, page, pageSize)
		if err != nil {
			upstreamError(w, err)
			return
		}
		packages := map[string]bool{}
		for _, a := range []string{"x86_64", "aarch64"} {
			_, e := s.helperPackage(a)
			packages[a] = e == nil
		}
		writeJSON(w, 200, map[string]any{"jobs": jobs, "packages": packages, "version": helperInstallVersion(), "page": page, "pageSize": pageSize, "total": total, "pages": pages, "running": running})
		return
	}
	var in struct {
		UpdateOnly   bool     `json:"updateOnly"`
		OU           string   `json:"ou"`
		NewNode      string   `json:"newNode"`
		Action       string   `json:"action"`
		ID           string   `json:"id"`
		Nodes        []string `json:"nodes"`
		Port         int      `json:"port"`
		User         string   `json:"user"`
		Password     string   `json:"password"`
		RootPassword string   `json:"rootPassword"`
		PrivateKey   string   `json:"privateKey"`
		Passphrase   string   `json:"passphrase"`
		Confirm      bool     `json:"confirm"`
		Replace      bool     `json:"replace"`
	}
	if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); e != nil {
		writeJSON(w, 400, map[string]string{"error": "Некорректный запрос"})
		return
	}
	if in.Action == "stations" {
		names, e := s.stationNodes(r.Context(), in.OU)
		if e != nil {
			writeJSON(w, 400, map[string]string{"error": "Проверьте DN подразделения, LDAPS и server.workstations"})
			return
		}
		writeJSON(w, 200, map[string]any{"names": names})
		return
	}
	if in.Action == "probe" {
		if len(in.Nodes) == 0 || len(in.Nodes) > 16 {
			writeJSON(w, 400, map[string]string{"error": "Выберите от 1 до 16 контроллеров"})
			return
		}
		if in.Port == 0 {
			in.Port = 22
		}
		if in.Port < 1 || in.Port > 65535 {
			writeJSON(w, 400, map[string]string{"error": "Некорректный порт SSH"})
			return
		}
		var target string
		var err error
		if in.OU != "" {
			names, e := s.stationNodes(r.Context(), in.OU)
			if e != nil || in.NewNode != "" || in.UpdateOnly {
				err = errOperation
			}
			for i, n := range in.Nodes {
				if !slices.Contains(names, n) || slices.Contains(in.Nodes[:i], n) {
					err = errOperation
				}
			}
		} else if in.UpdateOnly {
			target = updates.Current()
			if in.NewNode != "" || !updates.Stable(target) {
				writeJSON(w, 400, map[string]string{"error": "Нужна релизная панель и зарегистрированные узлы"})
				return
			}
			err = s.validateUpdateNodes(in.Nodes)
		} else {
			dcs, e := s.svcs.Sites.Controllers(r.Context())
			if e != nil {
				upstreamError(w, e)
				return
			}
			err = validateHelperInstallNodes(in.Nodes, in.NewNode, dnsFromBaseDN(s.cfg.LDAP.BaseDN), dcs)
		}
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		j := &helperInstallJob{OU: in.OU, Target: target, ID: uuid.NewString(), Actor: actor, Created: time.Now().UTC(), Status: "ready", Port: in.Port, Nodes: []helperInstallNode{}}
		j.Nodes = make([]helperInstallNode, len(in.Nodes))
		var probes sync.WaitGroup
		for i, n := range in.Nodes {
			probes.Add(1)
			go func(i int, n string) {
				defer probes.Done()
				ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
				defer cancel()
				key, e := bootstrap.Probe(ctx, n, in.Port)
				node := helperInstallNode{Node: n, Fingerprint: key, Phase: "ready", Logs: []string{"Ключ SSH получен без передачи пароля"}}
				if e != nil {
					node.Phase = "failed"
					node.Error = "Не удалось получить ключ SSH: " + redactInstall(e.Error())
				}
				j.Nodes[i] = node
			}(i, n)
		}
		probes.Wait()
		ready := 0
		for _, node := range j.Nodes {
			if node.Phase == "ready" {
				ready++
			}
		}
		if ready == 0 || (j.Target != "" && ready != len(j.Nodes)) {
			j.Status = "failed"
		}
		s.helperInstallMu.Lock()
		e := s.saveInstall(j)
		s.helperInstallMu.Unlock()
		if e != nil {
			upstreamError(w, e)
			return
		}
		writeJSON(w, 200, j)
		return
	}
	if in.Action != "start" || !in.Confirm || strings.TrimSpace(in.User) == "" || len(in.User) > 128 || strings.ContainsAny(in.User, "\x00\r\n") || len(in.Password) > 1024 || len(in.RootPassword) > 1024 || strings.ContainsAny(in.Password+in.RootPassword, "\x00\r\n") || (in.User != "root" && in.RootPassword == "") {
		writeJSON(w, 400, map[string]string{"error": "Укажите SSH-логин и данные для повышения прав, подтвердите ключи узлов и установку"})
		return
	}
	var signer ssh.Signer
	if in.PrivateKey != "" {
		if r.TLS == nil {
			writeJSON(w, 400, map[string]string{"error": "Для загрузки закрытого SSH-ключа откройте панель по HTTPS"})
			return
		}
		if in.Password != "" || len(in.PrivateKey) > 32<<10 || len(in.Passphrase) > 1024 {
			writeJSON(w, 400, map[string]string{"error": "Укажите только закрытый SSH-ключ размером до 32 КиБ и его парольную фразу при необходимости"})
			return
		}
		var err error
		if in.Passphrase == "" {
			signer, err = ssh.ParsePrivateKey([]byte(in.PrivateKey))
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(in.PrivateKey), []byte(in.Passphrase))
		}
		in.PrivateKey, in.Passphrase = "", ""
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "Не удалось прочитать закрытый SSH-ключ. Проверьте формат файла и парольную фразу"})
			return
		}
	} else if in.Password == "" || in.Passphrase != "" {
		writeJSON(w, 400, map[string]string{"error": "Укажите пароль SSH или загрузите закрытый SSH-ключ"})
		return
	}
	s.helperInstallMu.Lock()
	j, e := s.readInstall(in.ID)
	if e != nil || j.Actor != actor {
		s.helperInstallMu.Unlock()
		writeJSON(w, 404, map[string]string{"error": "План установки не найден"})
		return
	}
	if j.Target != "" && (in.Replace || j.Target != updates.Current()) {
		s.helperInstallMu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "Перепривязка или смена версии требует нового плана"})
		return
	}
	if s.panelUpdating || s.helperInstallActive || j.Status != "ready" || time.Since(j.Created) > 15*time.Minute {
		s.helperInstallMu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "План уже использован, истёк или другая установка ещё выполняется. Проверьте контроллеры заново."})
		return
	}
	j.Status = "running"
	if e = s.saveInstall(j); e != nil {
		s.helperInstallMu.Unlock()
		upstreamError(w, e)
		return
	}
	s.helperInstallActive = true
	s.helperInstallMu.Unlock()
	snapshot := *j // worker owns the live job; the response has no credentials.
	writeJSON(w, 202, snapshot)
	if s.audit != nil {
		s.audit.Success(actor, "helper.install.start", j.ID, r.RemoteAddr)
	}
	go s.runHelperInstall(j, in.User, in.Password, in.RootPassword, signer, in.Replace, r.RemoteAddr)
}
func (s *Server) handleHelperPackage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if _, e := s.installDir(); e != nil {
		writeJSON(w, 409, map[string]string{"error": e.Error()})
		return
	}
	if updates.Offline() {
		writeJSON(w, 409, map[string]string{"error": "Используйте подписанный комплект из локального зеркала"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	if e := r.ParseMultipartForm(1 << 20); e != nil {
		writeJSON(w, 400, map[string]string{"error": "Размер RPM должен быть не больше 64 МиБ"})
		return
	}
	defer r.MultipartForm.RemoveAll()
	file, _, e := r.FormFile("package")
	if e != nil {
		writeJSON(w, 400, map[string]string{"error": "Выберите RPM helper"})
		return
	}
	defer file.Close()
	dir := filepath.Join(s.cfg.Server.EnrollmentDir, "packages")
	if e = os.MkdirAll(dir, 0700); e != nil {
		upstreamError(w, e)
		return
	}
	tmp, e := os.CreateTemp(dir, ".rpm-*")
	if e != nil {
		upstreamError(w, e)
		return
	}
	defer os.Remove(tmp.Name())
	_, e = io.Copy(tmp, file)
	e = errors.Join(e, tmp.Close())
	if e != nil {
		upstreamError(w, e)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	output, e := exec.CommandContext(ctx, "rpm", "-qp", "--qf", "%{NAME} %{VERSION} %{RELEASE} %{ARCH}", tmp.Name()).Output()
	fields := strings.Fields(string(output))
	if e != nil || len(fields) != 4 || fields[0] != "sambaadm-helper" || fields[1] != helperInstallVersion() || fields[2] != "alt1" || (fields[3] != "x86_64" && fields[3] != "aarch64") {
		writeJSON(w, 400, map[string]string{"error": "Нужен RPM sambaadm-helper той же версии, что панель, для x86_64 или aarch64"})
		return
	}
	name := fmt.Sprintf("%s-%s-%s.%s.rpm", fields[0], fields[1], fields[2], fields[3])
	if e = os.Rename(tmp.Name(), filepath.Join(dir, name)); e != nil {
		upstreamError(w, e)
		return
	}
	if s.audit != nil {
		s.audit.Success(sessionFrom(r).Username, "helper.package.upload", name, r.RemoteAddr)
	}
	writeJSON(w, 200, map[string]string{"status": "ok", "name": name})
}
func (s *Server) runHelperInstall(j *helperInstallJob, user, password, rootPassword string, signer ssh.Signer, replace bool, ip string) {
	defer func() {
		password = ""
		rootPassword = ""
		s.helperInstallMu.Lock()
		s.helperInstallActive = false
		s.helperInstallMu.Unlock()
	}()
	success := 0
	action := "helper.install.node"
	if j.Target != "" {
		action = "helper.update.node"
	}
	for i := range j.Nodes {
		if j.Nodes[i].Phase == "failed" {
			continue
		}
		s.installLog(j, i, "connecting", "Подключение SSH с проверкой подтверждённого ключа")
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		e := s.installOneHelper(ctx, j, i, user, password, rootPassword, signer, replace)
		cancel()
		if e != nil {
			safe := redactInstall(e.Error(), password, rootPassword)
			s.helperInstallMu.Lock()
			j.Nodes[i].Error = safe
			s.helperInstallMu.Unlock()
			s.installLog(j, i, "failed", safe)
			if s.audit != nil {
				s.audit.Failure(j.Actor, action, j.Nodes[i].Node, ip, errors.New(safe))
			}
			if j.Target != "" {
				for k := i + 1; k < len(j.Nodes); k++ {
					s.installLog(j, k, "skipped", "Очередь остановлена после ошибки на предыдущем узле")
				}
				break
			}
		} else {
			success++
			message := "Helper установлен, подписанный запрос по HTTPS проверен, привязка готова"
			if j.Target != "" {
				message = "Helper " + j.Target + " проверен, привязка сохранена"
			}
			s.installLog(j, i, "complete", message)
			if s.audit != nil {
				s.audit.Success(j.Actor, action, j.Nodes[i].Node, ip)
			}
		}
	}
	s.helperInstallMu.Lock()
	defer s.helperInstallMu.Unlock()
	j.Status = "failed"
	if success == len(j.Nodes) {
		j.Status = "complete"
	} else if success > 0 {
		j.Status = "partial"
	}
	_ = s.saveInstall(j)
}

// registration files are staged; nodes.json is committed only after a signed
// HTTPS inventory call succeeds against the newly installed helper.
type installRegistration struct {
	config agent.Config
	files  map[string][]byte
	ca     []byte
	caPath string
}

func (s *Server) prepareInstallRegistration(node, csrPEM string, fileServer ...bool) (*installRegistration, error) {
	dir := s.cfg.Server.EnrollmentDir
	c, e := config.ManagedHelpers(dir)
	if e != nil {
		return nil, e
	}
	private := filepath.Join(dir, "management.key")
	key, e := agent.LoadPrivate(private)
	if errors.Is(e, os.ErrNotExist) && len(c.Nodes) == 0 {
		if e = agent.GenerateKey(private, filepath.Join(dir, "management.pub")); e != nil {
			return nil, e
		}
		key, e = agent.LoadPrivate(private)
	}
	if e != nil {
		return nil, e
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return nil, fmt.Errorf("Узел не вернул CSR")
	}
	csr, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || csr.CheckSignature() != nil {
		return nil, fmt.Errorf("Некорректная подпись CSR")
	}
	ca, cert, e := helperCertificate(node, csr)
	if e != nil {
		return nil, e
	}
	caPath := filepath.Join(dir, fmt.Sprintf("%x.pem", sha256.Sum256(ca)))
	entry := agent.Node{Workstation: len(fileServer) > 1 && fileServer[1], Name: node, Transport: "https", Endpoint: "https://" + node + ":8444", CACert: caPath}
	found := false
	for i, n := range c.Nodes {
		if n.Workstation && strings.EqualFold(n.Name, c.HostNode) && !entry.Workstation {
			c.HostNode = node
		}
		if n.Name == node {
			if n.Workstation != entry.Workstation {
				return nil, fmt.Errorf("Для смены профиля сначала удалите прежнюю привязку helper")
			}
			c.Nodes[i] = entry
			found = true
		}
	}
	if !found {
		c.Nodes = append(c.Nodes, entry)
	}
	c.PrivateKey = private
	if c.HostNode == "" {
		c.HostNode = node
	}
	if e = c.Validate(); e != nil {
		return nil, e
	}
	domain := dnsFromBaseDN(s.cfg.LDAP.BaseDN)
	files := map[string][]byte{"management.pub": []byte(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) + "\n"), "tls.crt": cert}
	ldapSettings := map[string]any{"uri": "ldaps://" + node + ":636", "base_dn": s.cfg.LDAP.BaseDN, "bind": map[string]string{"user": s.cfg.LDAP.Bind.User, "password_env": "SAMBAADM_PASSWORD"}}
	if len(fileServer) > 0 && fileServer[0] {
		if !strings.HasPrefix(s.cfg.LDAP.URI, "ldaps://") {
			return nil, fmt.Errorf("Для helper файлового сервера укажите LDAPS контроллера в настройках панели")
		}
		ldapSettings["uri"] = s.cfg.LDAP.URI
		ldapSettings["allow_legacy_cn"] = s.cfg.LDAP.AllowLegacyCN
	}
	if caFile := s.cfg.LDAP.LDAPCAFile(); caFile != "" {
		raw, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		var certificates []byte
		for len(raw) > 0 {
			block, rest := pem.Decode(raw)
			if block == nil {
				break
			}
			raw = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			if _, err = x509.ParseCertificate(block.Bytes); err != nil {
				return nil, fmt.Errorf("Некорректный сертификат доверия LDAP")
			}
			certificates = append(certificates, pem.EncodeToMemory(block)...)
		}
		if len(certificates) == 0 {
			return nil, fmt.Errorf("Не найдены публичные сертификаты доверия LDAP")
		}
		files["domain-ca.pem"] = certificates
		ldapSettings["ca_cert"] = "/etc/sambaadm-helper/domain-ca.pem"
	}
	payload, e := json.MarshalIndent(map[string]any{"helper": map[string]any{"node": node, "workstation": entry.Workstation, "trusted_keys": []string{"/etc/sambaadm-helper/management.pub"}, "listen": ":8444", "tls": map[string]string{"cert": "/etc/sambaadm-helper/tls.crt", "key": "/etc/sambaadm-helper/tls.key"}, "sysvol_prefix": domain + "/Policies", "backup_root": "/var/lib/sambaadm-helper/backups", "state_dir": "/var/lib/sambaadm-helper"}, "ldap": ldapSettings, "samba": map[string]string{"shares_root": "/srv/samba"}, "audit": map[string]string{"file": "/var/log/sambaadm-helper/audit.log"}}, "", "  ")
	if e != nil {
		return nil, e
	}
	files["config.yaml"] = payload
	return &installRegistration{config: c, ca: ca, caPath: caPath, files: files}, nil
}
func (s *Server) commitInstallRegistration(p *installRegistration) error {
	dir := s.cfg.Server.EnrollmentDir
	data, e := json.MarshalIndent(p.config, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".nodes-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, "nodes.json"))
}
func installTar(files map[string][]byte) ([]byte, error) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for name, data := range files {
		if e := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); e != nil {
			return nil, e
		}
		if _, e := w.Write(data); e != nil {
			return nil, e
		}
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func (s *Server) installOneHelper(ctx context.Context, j *helperInstallJob, i int, user, password, rootPassword string, signer ssh.Signer, replace bool) error {
	node := j.Nodes[i]
	if j.OU != "" {
		names, err := s.stationNodes(ctx, j.OU)
		if err != nil || !slices.Contains(names, node.Node) {
			return errors.New("Состав подразделения изменился")
		}
	}
	var client *ssh.Client
	var e error
	if signer != nil {
		client, e = bootstrap.DialWithKey(ctx, node.Node, j.Port, user, node.Fingerprint, signer)
	} else {
		client, e = bootstrap.Dial(ctx, node.Node, j.Port, user, password, node.Fingerprint)
	}
	if e != nil {
		return fmt.Errorf("SSH: %w", e)
	}
	defer client.Close()
	output, e := bootstrap.Run(ctx, client, "printf '\\nSAMBAADM_ARCH=%s\\n' \"$(uname -m)\"")
	if e != nil {
		return fmt.Errorf("Не удалось определить архитектуру: %w", e)
	}
	arch, e := installArchitecture(output)
	if e != nil {
		return e
	}
	pkg, e := s.helperPackage(arch)
	if e != nil {
		return e
	}
	rpm, e := os.ReadFile(pkg)
	if e != nil {
		return e
	}
	if e = updates.VerifyLocalHelper(ctx, filepath.Join(s.cfg.Server.EnrollmentDir, "packages"), updates.Current(), arch, rpm); e != nil {
		return e
	}
	sha := sha256.Sum256(rpm)
	s.installLog(j, i, "copying", "Архитектура "+arch+". Копирование RPM "+helperInstallVersion())
	temp, e := bootstrap.Run(ctx, client, "umask 077; mktemp -d /var/tmp/sambaadm-install.XXXXXXXX")
	temp = strings.TrimSpace(temp)
	if e != nil || !installStagePattern.MatchString(temp) {
		return fmt.Errorf("Не удалось создать временный каталог SSH")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = bootstrap.Run(cleanup, client, "rm -rf -- "+bootstrap.Quote(temp))
	}()
	if e = bootstrap.Copy(ctx, client, temp+"/helper.rpm", rpm); e != nil {
		return fmt.Errorf("Копирование RPM: %w", e)
	}
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	cfg, e := config.ManagedHelpers(s.cfg.Server.EnrollmentDir)
	if e != nil {
		return e
	}
	registered := false
	for _, n := range cfg.Nodes {
		if strings.EqualFold(n.Name, node.Node) {
			registered = true
		}
	}
	log := func(line string) { s.installLog(j, i, "", line, password, rootPassword) }
	if j.Target != "" {
		if !registered || replace {
			return fmt.Errorf("регистрация изменилась, проверьте список узлов")
		}
		return s.upgradeHelper(ctx, j, i, client, &agent.Client{Config: cfg}, temp, arch, rootPassword, sha, log)
	}
	// Preflight is separate from installation: never alter a configured foreign helper silently.
	preflight := "set -eu\ncommand -v apt-get >/dev/null || { echo Настройте репозитории ALT Linux; exit 1; }\nrepo_log=$(mktemp)\ntrap 'rm -f -- \"$repo_log\"' EXIT\nif ! apt-get update >\"$repo_log\" 2>&1; then cat \"$repo_log\"; echo Настройте доступные репозитории ALT Linux; exit 1; fi\nif grep -E '^(Err|E:|W:.*(failed|fetch|resolve))|Some index files failed' \"$repo_log\"; then echo Настройте доступные репозитории ALT Linux; exit 1; fi\nfor package in coreutils systemd shadow-utils openssl python3; do apt-cache policy \"$package\" | grep -E 'Candidate:.*[^[:space:]]' | grep -v '(none)' >/dev/null || { echo Недоступен пакет \"$package\". Настройте репозитории; exit 1; }; done\nif [ -s /etc/sambaadm-helper/config.yaml ]; then echo SAMBAADM_EXISTING; fi\ncommand -v rpm >/dev/null\ncommand -v systemctl >/dev/null\n\n"
	preflight += "case \"$(testparm -s --parameter-name='server role' 2>/dev/null || :)\" in 'member server') printf '\\nSAMBAADM_ROLE=member\\n';; esac\n"
	if j.OU != "" {
		preflight += "test ! -e /var/lib/samba/private/sam.ldb || exit 1\n"
	}
	before, e := bootstrap.Su(ctx, client, preflight, rootPassword, nil)
	if e != nil {
		return fmt.Errorf("Повышение прав su - или проверка зависимостей не выполнены: %s", redactInstall(before, password, rootPassword))
	}
	if strings.Contains(before, "SAMBAADM_EXISTING") && !registered && !replace {
		return fmt.Errorf("На узле есть конфигурация helper другой регистрации. Для её замены отметьте перепривязку и подготовьте новый план")
	}
	s.installLog(j, i, "installing", "Права root подтверждены. Проверка SHA-256 и установка RPM")
	metadata := "sambaadm-helper " + helperInstallVersion() + " alt1 " + arch
	script := "set -eu\numask 077\nstage=$(mktemp -d /var/tmp/sambaadm-install.XXXXXXXX)\ntrap 'rm -rf -- \"$stage\"' EXIT\ninstall -m 0600 " + bootstrap.Quote(temp+"/helper.rpm") + " \"$stage/helper.rpm\"\nprintf '%s  %s\\n' " + bootstrap.Quote(hex.EncodeToString(sha[:])) + " \"$stage/helper.rpm\" | sha256sum -c -\ntest \"$(rpm -qp --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}' \"$stage/helper.rpm\")\" = " + bootstrap.Quote(metadata) + "\ndeps=\"\"\nfor package in python3 openssl; do rpm -q \"$package\" >/dev/null 2>&1 || deps=\"$deps $package\"; done\nif [ -n \"$deps\" ]; then\n apt-get -s install $deps >\"$stage/dependencies\"\n if grep -q '^Remv ' \"$stage/dependencies\"; then echo План зависимостей удаляет пакеты. Установка остановлена; exit 1; fi\n apt-get --download-only -y install $deps\n apt-get --no-download -y install $deps\nfi\nrpm -Uvh --test --replacepkgs \"$stage/helper.rpm\"\nrpm -Uvh --replacepkgs \"$stage/helper.rpm\"\n/usr/bin/sambaadm-helper version\n"
	if _, e = bootstrap.Su(ctx, client, script, rootPassword, log); e != nil {
		return fmt.Errorf("Установка RPM завершилась ошибкой: %w", e)
	}
	if registered && !replace {
		s.installLog(j, i, "verifying", "Существующие ключи и конфигурация сохранены")
		if _, e = bootstrap.Su(ctx, client, "set -eu\nsystemctl daemon-reload\nsystemctl enable sambaadm-helper\nsystemctl restart sambaadm-helper\nsystemctl is-active sambaadm-helper\n", rootPassword, log); e != nil {
			return e
		}
		verify := &agent.Client{Config: cfg}
		return verifyInstalledHelper(ctx, verify, node.Node)
	}
	s.installLog(j, i, "registering", "Подготовка нового ключа TLS и CSR на контроллере")
	stage, e := bootstrap.Su(ctx, client, "set -eu\numask 077\nstage=$(mktemp -d /var/tmp/sambaadm-install.XXXXXXXX)\ntrap 'rm -rf -- \"$stage\"' EXIT\nopenssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out \"$stage/tls.key\" 2>/dev/null\nprintf 'SAMBAADM_STAGE=%s\\n' \"$stage\"\nopenssl req -new -key \"$stage/tls.key\" -subj /CN=helper -out \"$stage/helper.csr\"\ncat \"$stage/helper.csr\"\ntrap - EXIT\n", rootPassword, nil)
	if e != nil {
		return fmt.Errorf("Не удалось создать ключ TLS на узле: %w", e)
	}
	rootStage := ""
	for _, line := range strings.Split(stage, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "SAMBAADM_STAGE=") {
			rootStage = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "SAMBAADM_STAGE="))
		}
	}
	if !installStagePattern.MatchString(rootStage) {
		return fmt.Errorf("Не получен временный каталог root")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = bootstrap.Su(cleanup, client, "rm -rf -- "+bootstrap.Quote(rootStage), rootPassword, nil)
	}()
	start := strings.Index(stage, "-----BEGIN CERTIFICATE REQUEST-----")
	if start < 0 {
		return fmt.Errorf("Не получен CSR узла")
	}
	isMember := strings.Contains("\n"+strings.ReplaceAll(before, "\r", ""), "\nSAMBAADM_ROLE=member\n")
	p, e := s.prepareInstallRegistration(node.Node, strings.ReplaceAll(stage[start:], "\r", ""), isMember || j.OU != "", j.OU != "")
	if e != nil {
		return e
	}
	bundle, e := installTar(p.files)
	if e != nil {
		return e
	}
	if e = bootstrap.Copy(ctx, client, temp+"/connection.tar", bundle); e != nil {
		return e
	}
	bundleHash := sha256.Sum256(bundle)
	caInstall := ""
	if _, ok := p.files["domain-ca.pem"]; ok {
		caInstall = "install -o root -g root -m 0600 " + bootstrap.Quote(rootStage+"/domain-ca.pem") + " /etc/sambaadm-helper/domain-ca.pem\n"
	}
	script = "set -eu\numask 077\ninstall -m 0600 " + bootstrap.Quote(temp+"/connection.tar") + " " + bootstrap.Quote(rootStage+"/connection.tar") + "\nprintf '%s  %s\\n' " + bootstrap.Quote(hex.EncodeToString(bundleHash[:])) + " " + bootstrap.Quote(rootStage+"/connection.tar") + " | sha256sum -c -\ntar -xf " + bootstrap.Quote(rootStage+"/connection.tar") + " -C " + bootstrap.Quote(rootStage) + "\ninstall -d -m 0700 /etc/sambaadm-helper\nbackup=$(mktemp -d /var/lib/sambaadm-helper/before-install.XXXXXXXX)\ncp -a /etc/sambaadm-helper/. \"$backup/\"\nprintf 'Резервная копия конфигурации: %s\\n' \"$backup\"\ninstall -o root -g root -m 0600 " + bootstrap.Quote(rootStage) + "/config.yaml " + bootstrap.Quote(rootStage) + "/management.pub " + bootstrap.Quote(rootStage) + "/tls.crt " + bootstrap.Quote(rootStage) + "/tls.key /etc/sambaadm-helper/\n" + caInstall + "systemctl daemon-reload\nsystemctl enable sambaadm-helper\nsystemctl restart sambaadm-helper\nsystemctl is-active sambaadm-helper\n"
	if _, e = bootstrap.Su(ctx, client, script, rootPassword, log); e != nil {
		return fmt.Errorf("Настройка сервиса не завершена; исходная конфигурация сохранена в before-install: %w", e)
	}
	if e = os.WriteFile(p.caPath, p.ca, 0600); e != nil {
		return e
	}
	s.installLog(j, i, "verifying", "Проверка HTTPS, сертификата и подписи запроса helper")
	verify := &agent.Client{Config: p.config}
	if e = verifyInstalledHelper(ctx, verify, node.Node); e != nil {
		return fmt.Errorf("Helper установлен, но проверка связи не пройдена. Привязка не сохранена: %w", e)
	}
	if e = s.commitInstallRegistration(p); e != nil {
		return fmt.Errorf("Проверка пройдена, но не удалось сохранить привязку: %w", e)
	}
	return nil
}

func verifyInstalledHelper(ctx context.Context, client *agent.Client, node string) error {
	var last error
	for attempt := 0; attempt < 10; attempt++ {
		var inventory struct {
			Controller string `json:"controller"`
		}
		probe, cancel := context.WithTimeout(ctx, 12*time.Second)
		last = client.Call(probe, node, "host.inventory", map[string]any{}, &inventory)
		cancel()
		if last == nil {
			if !strings.EqualFold(inventory.Controller, node) {
				return fmt.Errorf("Helper вернул другую идентичность контроллера")
			}
			return nil
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return last
}

func installArchitecture(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "SAMBAADM_ARCH=") {
			value := strings.TrimPrefix(line, "SAMBAADM_ARCH=")
			if value == "x86_64" || value == "aarch64" {
				return value, nil
			}
		}
	}
	return "", fmt.Errorf("Не удалось определить поддерживаемую архитектуру по ответу SSH (нужна x86_64 или aarch64)")
}

func installPageQuery(r *http.Request) (page, size int, err error) {
	page, size = 1, 10
	for key, target := range map[string]*int{"page": &page, "pageSize": &size} {
		if raw := r.URL.Query().Get(key); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil || n < 1 || key == "pageSize" && n > 50 {
				return 0, 0, fmt.Errorf("Укажите положительную страницу и размер от 1 до 50")
			}
			*target = n
		}
	}
	return page, size, nil
}

// Read only metadata while scanning history; retain full logs for the requested
// page only. The caller holds helperInstallMu while reconciling interrupted jobs.
func (s *Server) installPage(actor string, page, size int) (jobs []*helperInstallJob, total, pages, actualPage int, running bool, err error) {
	jobs = []*helperInstallJob{}
	dir, e := s.installDir()
	if e != nil {
		err = e
		return
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		err = e
		return
	}
	type metadata struct {
		ID      string
		Actor   string
		Created time.Time
		Status  string
	}
	records := []metadata{}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		f, e := os.Open(filepath.Join(dir, file.Name()))
		if e != nil {
			continue
		}
		var m metadata
		decoder := json.NewDecoder(f)
		token, decodeErr := decoder.Token()
		if decodeErr != nil || token != json.Delim('{') {
			f.Close()
			continue
		}
		// saveInstall writes header fields before nodes. Stop before the log
		// arrays, so a history scan reads a small header rather than every log.
		for decoder.More() {
			key, keyErr := decoder.Token()
			if keyErr != nil {
				decodeErr = keyErr
				break
			}
			if key == "nodes" {
				break
			}
			var target any
			switch key {
			case "id":
				target = &m.ID
			case "actor":
				target = &m.Actor
			case "created":
				target = &m.Created
			case "status":
				target = &m.Status
			default:
				target = new(json.RawMessage)
			}
			if decodeErr = decoder.Decode(target); decodeErr != nil {
				break
			}
		}
		e = decodeErr
		f.Close()
		if e != nil || m.Actor != actor || m.ID+".json" != file.Name() {
			continue
		}
		if _, e = uuid.Parse(m.ID); e != nil {
			continue
		}
		if m.Status == "running" && !s.helperInstallActive {
			j, e := s.readInstall(m.ID)
			if e != nil {
				continue
			}
			j.Status = "interrupted"
			if e = s.saveInstall(j); e != nil {
				err = e
				return
			}
			m.Status = j.Status
		}
		running = running || m.Status == "running"
		records = append(records, m)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Created.Equal(records[j].Created) {
			return records[i].ID > records[j].ID
		}
		return records[i].Created.After(records[j].Created)
	})
	total = len(records)
	pages = (total + size - 1) / size
	if pages == 0 {
		pages = 1
	}
	actualPage = page
	if actualPage > pages {
		actualPage = pages
	}
	start := (actualPage - 1) * size
	end := start + size
	if end > total {
		end = total
	}
	for _, m := range records[start:end] {
		j, e := s.readInstall(m.ID)
		if e != nil {
			err = e
			return
		}
		jobs = append(jobs, j)
	}
	return
}
