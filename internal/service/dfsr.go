package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

const dfsrUnit = "sambaadm-dfsr.service"
const dfsrOnce = "sambaadm-dfsr-once.service"
const dfsrState = "/var/lib/samba/sambaadm-dfsr"
const dfsrEnvironment = "/etc/samba/sambaadm-dfsr.env"
const dfsrForkTool = "/usr/bin/samba-tool-dfsr"
const dfsrSystemTool = "/usr/bin/samba-tool"

type DFSRInput struct {
	Interval int  `json:"interval"`
	RetryMin int  `json:"retryMin"`
	RetryMax int  `json:"retryMax"`
	Confirm  bool `json:"confirm"`
}

func (in DFSRInput) Validate() error {
	if in.Interval < 1 || in.Interval > 86400 || in.RetryMin < 1 || in.RetryMax < in.RetryMin || in.RetryMax > 86400 {
		return fmt.Errorf("интервал: 1–86400 с; повторы: 1 ≤ минимум ≤ максимум ≤ 86400 с")
	}
	return nil
}

type DFSRStatus struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
	Periodic  string `json:"periodic"`
	Once      string `json:"once"`
	Journal   string `json:"journal"`
	StateFile string `json:"stateFile"`
	Settings  string `json:"settings,omitempty"`
	tool      string
}

func DFSROperationAllowed(op string) bool {
	return op == "inspect" || op == "run" || op == "configure" || op == "stop"
}
func DFSRCall(ctx context.Context, c *agent.Client, node, op string, in DFSRInput, actor, ip string, out any) error {
	if !DFSROperationAllowed(op) || c == nil || !c.Has(node) {
		return fmt.Errorf("выберите зарегистрированный helper DFS-R")
	}
	return c.Call(ctx, node, "dfsr."+op, HostOperation{Input: hostInput(in), Actor: actor, IP: ip}, out)
}

type dfsrRunner func(context.Context, string, ...string) (string, error)

func dfsrQuote(v string) (string, error) {
	if !filepath.IsAbs(v) || strings.ContainsAny(v, "\r\n\x00%") {
		return "", fmt.Errorf("нужен абсолютный путь smb.conf без управляющих символов и %%")
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v) + `"`, nil
}
func dfsrEnvironmentData(tool, conf string, in DFSRInput) ([]byte, error) {
	if e := in.Validate(); e != nil {
		return nil, e
	}
	q, e := dfsrQuote(conf)
	if e != nil {
		return nil, e
	}
	if tool != dfsrForkTool && tool != dfsrSystemTool {
		return nil, fmt.Errorf("неподдерживаемый путь команды DFS-R")
	}
	return []byte(fmt.Sprintf("SAMBA_TOOL=%s\nSMB_CONF=%s\nINTERVAL=%d\nRETRY_MIN=%d\nRETRY_MAX=%d\n", tool, q, in.Interval, in.RetryMin, in.RetryMax)), nil
}
func dfsrInspect(ctx context.Context, run dfsrRunner) DFSRStatus {
	out := DFSRStatus{StateFile: dfsrState + "/state.sqlite"}
	// Only probe trusted package paths. The selected path is reused by both units.
	for _, tool := range []string{dfsrForkTool, dfsrSystemTool} {
		help, err := run(ctx, tool, "domain", "dfsr", "sync", "--help")
		if err == nil && strings.Contains(help, "--state-file") && strings.Contains(help, "--interval") && strings.Contains(help, "--retry-min") && strings.Contains(help, "--retry-max") {
			out.tool = tool
			break
		}
	}
	out.Supported = out.tool != ""
	if !out.Supported {
		out.Reason = "Установленная Samba не поддерживает samba-tool domain dfsr sync с управлением состоянием и повторами."
	}
	out.Periodic, _ = run(ctx, "systemctl", "show", dfsrUnit, "--property=LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainStatus")
	out.Once, _ = run(ctx, "systemctl", "show", dfsrOnce, "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus")
	out.Journal, _ = run(ctx, "journalctl", "--no-pager", "--output=short-iso", "--lines=100", "--unit="+dfsrUnit, "--unit="+dfsrOnce)
	out.Settings = dfsrPublicSettings(dfsrEnvironment)
	return out
}

// Only numeric scheduling settings may reach the browser, never arbitrary file contents.
func dfsrPublicSettings(path string) string {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || st.Mode().Perm()&0077 != 0 {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "INTERVAL" && key != "RETRY_MIN" && key != "RETRY_MAX") {
			continue
		}
		if n, err := strconv.Atoi(value); err == nil && n >= 1 && n <= 86400 {
			lines = append(lines, key+"="+strconv.Itoa(n))
		}
	}
	return strings.Join(lines, "\n")
}
func dfsrBusy(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		switch strings.TrimSpace(line) {
		case "ActiveState=active", "ActiveState=activating", "ActiveState=deactivating":
			return true
		}
	}
	return false
}

func helperDFSR(ctx context.Context, cfg *config.Config, op string, in DFSRInput) (any, error) {
	return executeDFSR(ctx, cfg, op, in, runTimeCommand, systemd.Transient.Start)
}
func executeDFSR(ctx context.Context, cfg *config.Config, op string, in DFSRInput, run dfsrRunner, start func(systemd.Transient, context.Context) error) (any, error) {
	if !DFSROperationAllowed(op) {
		return nil, fmt.Errorf("неизвестная операция DFS-R")
	}
	if op == "inspect" {
		return dfsrInspect(ctx, run), nil
	}
	if !in.Confirm {
		return nil, fmt.Errorf("подтвердите изменение DFS-R")
	}
	if op == "stop" {
		// Stop first: disabling autostart alone does not stop replication.
		if _, e := run(ctx, "systemctl", "stop", dfsrUnit); e != nil {
			return nil, e
		}
		once, e := run(ctx, "systemctl", "show", dfsrOnce, "--property=LoadState")
		if e == nil && !strings.Contains(once, "LoadState=not-found") {
			if _, e := run(ctx, "systemctl", "stop", dfsrOnce); e != nil {
				return nil, e
			}
		}
		if _, e := run(ctx, "systemctl", "disable", dfsrUnit); e != nil {
			return nil, e
		}
		return dfsrInspect(ctx, run), nil
	}
	status := dfsrInspect(ctx, run)
	if !status.Supported {
		return nil, fmt.Errorf("%s", status.Reason)
	}
	if dfsrBusy(status.Once) {
		return nil, fmt.Errorf("разовая синхронизация уже выполняется")
	}
	conf := cfg.Samba.SMBConf
	if _, e := dfsrQuote(conf); e != nil {
		return nil, e
	}
	if op == "run" {
		if dfsrBusy(status.Periodic) {
			return nil, fmt.Errorf("периодическая служба уже выполняет синхронизацию")
		}
		// A transient unit survives HTTP timeouts; the fixed name and flock prevent overlap.
		job := systemd.Transient{
			Name: dfsrOnce, Type: "oneshot", NoBlock: true, UMask: 0077,
			StateDirectory: "samba/sambaadm-dfsr", StateDirectoryMode: 0700,
			Environment: []string{"PYTHONUNBUFFERED=1"},
			Args: []string{"/usr/bin/flock", "--nonblock", dfsrState + "/sync.lock", status.tool,
				"domain", "dfsr", "sync", "-P", "--configfile=" + conf, "--state-file=" + dfsrState + "/state.sqlite"},
		}
		// A failed transient unit remains visible until the next run.
		_, _ = run(ctx, "systemctl", "reset-failed", dfsrOnce)
		if e := start(job, ctx); e != nil {
			return nil, e
		}
	} else {
		data, e := dfsrEnvironmentData(status.tool, conf, in)
		if e != nil {
			return nil, e
		}
		// The packaged unit is deliberately fixed; the API cannot supply executable or state paths.
		if !strings.Contains(status.Periodic, "LoadState=loaded") {
			return nil, fmt.Errorf("установите обновлённый RPM sambaadm-helper со службой DFS-R")
		}
		if st, e := os.Lstat(dfsrEnvironment); e == nil && !st.Mode().IsRegular() {
			return nil, fmt.Errorf("небезопасный файл настроек DFS-R")
		}
		old, readErr := os.ReadFile(dfsrEnvironment)
		if readErr != nil && !os.IsNotExist(readErr) {
			return nil, readErr
		}
		write := func(b []byte) error {
			f, e := os.CreateTemp(filepath.Dir(dfsrEnvironment), ".dfsr-*")
			if e != nil {
				return e
			}
			defer os.Remove(f.Name())
			if _, e = f.Write(b); e != nil {
				f.Close()
				return e
			}
			if e = f.Close(); e != nil {
				return e
			}
			return os.Rename(f.Name(), dfsrEnvironment)
		}
		if e = write(data); e != nil {
			return nil, e
		}
		_, e = run(ctx, "systemctl", "restart", dfsrUnit)
		if e == nil {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				e = ctx.Err()
			case <-timer.C:
			}
			timer.Stop()
			if e == nil {
				var state string
				state, e = run(ctx, "systemctl", "show", dfsrUnit, "--property=ActiveState,SubState,ExecMainStatus")
				if e == nil && !strings.Contains("\n"+state+"\n", "\nActiveState=active\n") {
					e = fmt.Errorf("служба DFS-R не работает: %s", state)
				}
			}
		}
		if e == nil {
			_, e = run(ctx, "systemctl", "enable", dfsrUnit)
		}
		if e != nil {
			recoveryCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var recovery error
			if readErr == nil {
				recovery = write(old)
			} else {
				recovery = os.Remove(dfsrEnvironment)
				if os.IsNotExist(recovery) {
					recovery = nil
				}
			}
			action := "stop"
			if recovery == nil && dfsrBusy(status.Periodic) {
				action = "restart"
			}
			_, restoreErr := run(recoveryCtx, "systemctl", action, dfsrUnit)
			recovery = errors.Join(recovery, restoreErr)
			bootAction := "disable"
			if strings.Contains("\n"+status.Periodic+"\n", "\nUnitFileState=enabled\n") {
				bootAction = "enable"
			}
			_, restoreErr = run(recoveryCtx, "systemctl", bootAction, dfsrUnit)
			recovery = errors.Join(recovery, restoreErr)
			if recovery != nil {
				return nil, fmt.Errorf("настройка DFS-R не применена (%v); восстановление требует проверки: %w", e, recovery)
			}
			return nil, fmt.Errorf("настройка DFS-R не применена, прежние настройки восстановлены: %w", e)
		}
	}
	// Execution results and update counts come from Samba's journal, not a fabricated percentage.
	return map[string]any{"accepted": true, "at": time.Now().UTC(), "unit": map[bool]string{true: dfsrOnce, false: dfsrUnit}[op == "run"]}, nil
}
