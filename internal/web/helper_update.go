package web

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"sambaadm/internal/agent"
	"sambaadm/internal/bootstrap"
	"sambaadm/internal/config"
	"sambaadm/internal/updates"
)

func (s *Server) validateUpdateNodes(nodes []string) error {
	cfg, err := config.ManagedHelpers(s.cfg.Server.EnrollmentDir)
	if err != nil {
		return err
	}
	registered := agent.Client{Config: cfg}
	seen := map[string]bool{}
	for i, name := range nodes {
		name = strings.ToLower(name)
		if !enrollmentDNS(name) || seen[name] || !registered.Has(name) {
			return fmt.Errorf("выберите уникальные зарегистрированные helper")
		}
		nodes[i] = name
		seen[name] = true
	}
	return nil
}

// Keep the previous package locally so the rollback itself never needs GitHub.
func (s *Server) previousHelper(ctx context.Context, tag, arch string) ([]byte, error) {
	dir := filepath.Join(s.cfg.Server.EnrollmentDir, "packages")
	name := (updates.Release{Tag: tag}).Package(true, arch)
	if name == "" {
		return nil, fmt.Errorf("неподдерживаемая версия или архитектура")
	}
	path := filepath.Join(dir, name)
	if updates.Offline() {
		var err error
		path, err = updates.LocalHelperPath(tag, arch)
		if err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		previous, err := updates.Check(ctx, tag)
		if err != nil {
			return nil, err
		}
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err = previous.Download(ctx, dir, true, arch); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() >= 64<<20 {
		return nil, fmt.Errorf("некорректный RPM отката %s", name)
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		err = updates.VerifyLocalHelper(ctx, dir, tag, arch, raw)
	}
	return raw, err
}

func helperRPMCheck(path, version, arch string, digest [32]byte) string {
	metadata := "sambaadm-helper " + version + " alt1 " + arch
	return fmt.Sprintf(`install -m 0600 %s "$stage/helper.rpm"
printf '%%s  %%s\n' %x "$stage/helper.rpm" | sha256sum -c -
rpm --checksig "$stage/helper.rpm"
test "$(rpm -qp --qf '%%{NAME} %%{VERSION} %%{RELEASE} %%{ARCH}' "$stage/helper.rpm")" = %s
`, bootstrap.Quote(path), digest, bootstrap.Quote(metadata))
}

const helperStage = `set -eu
umask 077
stage=$(mktemp -d /var/tmp/sambaadm-update.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
`
const restartHelper = `systemctl daemon-reload
systemctl restart sambaadm-helper
systemctl is-active --quiet sambaadm-helper
`

const helperVersionQuery = "rpm -q --qf '%{VERSION} %{RELEASE} %{ARCH}' sambaadm-helper"

func helperTransactions(temp, old, target, arch string, previousHash, targetHash [32]byte) (string, string) {
	checkOld := helperRPMCheck(temp+"/previous.rpm", old, arch, previousHash)
	checkNew := helperRPMCheck(temp+"/helper.rpm", target, arch, targetHash)
	expected := bootstrap.Quote(old + " alt1 " + arch)
	guard := "test \"$(" + helperVersionQuery + ")\" = " + expected + "\n"
	script := helperStage + checkOld + checkNew + guard + `rpm -Uvh --test "$stage/helper.rpm"
rpm -Uvh "$stage/helper.rpm"
` + restartHelper
	newExpected := bootstrap.Quote(target + " alt1 " + arch)
	rollback := helperStage + checkOld + "test \"$(" + helperVersionQuery + ")\" = " + newExpected + "\n" + `rpm -Uvh --oldpackage "$stage/helper.rpm"
` + restartHelper
	return script, rollback
}

func (s *Server) upgradeHelper(ctx context.Context, j *helperInstallJob, i int, client *ssh.Client, verify *agent.Client, temp, arch, rootPassword string, targetHash [32]byte, log func(string)) error {
	node := j.Nodes[i].Node
	health, err := readHelperHealth(ctx, verify, node)
	if err != nil {
		return fmt.Errorf("не удалось подтвердить связь с зарегистрированным helper: %w", err)
	}
	raw, err := bootstrap.Run(ctx, client, helperVersionQuery)
	fields := strings.Fields(raw)
	if err != nil || len(fields) != 3 || fields[1] != "alt1" || fields[2] != arch || !updates.Stable("v"+fields[0]) {
		return fmt.Errorf("не удалось определить установленный RPM helper")
	}
	old := fields[0]
	if j.Target != updates.Current() {
		return fmt.Errorf("версия панели изменилась, создайте новый план")
	}
	if "v"+old == j.Target {
		if "v"+strings.TrimPrefix(health.Version, "v") != j.Target {
			return fmt.Errorf("RPM уже установлен, но запущенная версия отличается. Проверьте службу helper")
		}
		return nil
	}
	if !(updates.Release{Tag: j.Target}).Newer("v" + old) {
		return fmt.Errorf("понижение версии helper запрещено")
	}
	log("Обновление с " + old + " до " + j.Target + ". Подготовка пакета для отката")
	previous, err := s.previousHelper(ctx, "v"+old, arch)
	if err != nil {
		return fmt.Errorf("не удалось подготовить откат до %s: %w", old, err)
	}
	if err = bootstrap.Copy(ctx, client, temp+"/previous.rpm", previous); err != nil {
		return err
	}
	s.installLog(j, i, "installing", "Проверка обоих RPM и обновление с сохранением привязки")
	script, rollback := helperTransactions(temp, old, helperInstallVersion(), arch, sha256.Sum256(previous), targetHash)
	_, err = bootstrap.Su(ctx, client, script, rootPassword, log)
	if err == nil {
		s.installLog(j, i, "verifying", "Проверка связи и запущенной версии helper")
		probe, cancel := context.WithTimeout(ctx, 45*time.Second)
		err = verifyInstalledHelper(probe, verify, node)
		if err == nil {
			health, err = readHelperHealth(probe, verify, node)
			if err == nil && "v"+strings.TrimPrefix(health.Version, "v") != j.Target {
				err = fmt.Errorf("запущена другая версия helper")
			}
		}
		cancel()
		if err == nil {
			return nil
		}
	}
	// Never overwrite an unrelated RPM installed by another administrator.
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	current, queryErr := bootstrap.Run(rollbackCtx, client, helperVersionQuery)
	if queryErr != nil {
		return fmt.Errorf("ошибка обновления: %v. Проверьте вручную состояние RPM и службы", err)
	}
	if strings.TrimSpace(current) == strings.TrimSpace(raw) {
		return fmt.Errorf("обновление остановлено, сохранён RPM %s: %w", old, err)
	}
	log("Ошибка обновления. Откат до " + old)
	_, rollbackErr := bootstrap.Su(rollbackCtx, client, rollback, rootPassword, log)
	if rollbackErr == nil {
		rollbackErr = verifyInstalledHelper(rollbackCtx, verify, node)
	}
	if rollbackErr != nil {
		return fmt.Errorf("обновление: %v. Откат не подтверждён: %w", err, rollbackErr)
	}
	return fmt.Errorf("восстановлена версия %s, связь проверена. Причина отката: %w", old, err)
}
