package service

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sambaadm/internal/agent"
	"sambaadm/internal/config"
	"sambaadm/internal/systemd"
)

//go:embed printing_worker.py
var printingWorker string

var printingOperations = map[string]bool{"inspect": true, "models": true, "jobs": true, "queue.plan": true, "queue.apply": true, "ppd.upload": true, "ppd.import": true, "job.cancel": true, "service": true, "install.plan": true, "install.start": true, "install.status": true, "security.plan": true, "security.apply": true, "keytab.upload": true, "windows.upload": true, "windows.catalog": true, "windows.register": true}
var printJobID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func PrintingOperationAllowed(operation string) bool { return printingOperations[operation] }
func PrintingCall(ctx context.Context, client *agent.Client, node, operation string, input map[string]any, actor, ip string, out any) error {
	if !printingOperations[operation] || client == nil || !client.Has(node) {
		return fmt.Errorf("недоступная операция или helper сервера печати")
	}
	return client.Call(ctx, node, "printing."+operation, HostOperation{Input: hostInput(input), Actor: actor, IP: ip}, out)
}
func printingServiceStatus(ctx context.Context) map[string]string {
	status := make(map[string]string, 2)
	for _, field := range []struct{ action, key string }{{"is-active", "state"}, {"is-enabled", "enabled"}} {
		value, _ := runTimeCommand(ctx, "systemctl", field.action, "cups.service")
		if value == "" {
			value = "unknown"
		}
		status[field.key] = value
	}
	return status
}

func (s *Services) helperPrinting(ctx context.Context, cfg *config.Config, method string, in HostOperation) (any, error) {
	operation := strings.TrimPrefix(method, "printing.")
	if !printingOperations[operation] {
		return nil, fmt.Errorf("неизвестная операция печати")
	}
	var value map[string]any
	if len(in.Input) > 0 {
		if err := json.Unmarshal(in.Input, &value); err != nil {
			return nil, err
		}
	}
	if value == nil {
		value = map[string]any{}
	}
	value["operation"] = operation
	value["_node"] = cfg.Helper.Node
	value["_state"] = cfg.Helper.StateDir
	value["_smbConf"] = cfg.Samba.SMBConf
	if cfg.Helper.StateDir == "" || !filepath.IsAbs(cfg.Helper.StateDir) {
		return nil, fmt.Errorf("не задан абсолютный helper.state_dir")
	}
	if operation == "service" {
		action, _ := value["action"].(string)
		switch action {
		case "start", "stop", "restart", "enable", "disable":
		default:
			return nil, fmt.Errorf("неизвестное действие службы печати")
		}
		if value["confirm"] != true {
			return nil, fmt.Errorf("подтвердите действие службы")
		}
		args := []string{action, "cups.service"}
		if action == "enable" {
			args = append(args, "--now")
		}
		if _, err := runTimeCommand(ctx, "systemctl", args...); err != nil {
			return nil, err
		}
		return printingServiceStatus(ctx), nil
	}
	if operation == "inspect" {
		value["_service"] = printingServiceStatus(ctx)
	}
	if operation == "install.status" {
		id, _ := value["id"].(string)
		if !printJobID.MatchString(id) {
			return nil, fmt.Errorf("неверный ID задания печати")
		}
		raw, err := os.ReadFile(filepath.Join(cfg.Helper.StateDir, "printing", "jobs", id, "status.json"))
		return json.RawMessage(raw), err
	}
	if operation == "install.start" {
		if value["confirm"] != true {
			return nil, fmt.Errorf("подтвердите установку CUPS")
		}
		// Obtain a fresh package plan without accepting any job path from the caller.
		planning := map[string]any{"operation": "install.plan", "_node": cfg.Helper.Node, "_state": cfg.Helper.StateDir}
		raw, err := printingWorkerCall(ctx, planning, false)
		if err != nil {
			return nil, err
		}
		var plan struct {
			Revision string `json:"revision"`
		}
		json.Unmarshal(raw, &plan)
		if plan.Revision == "" || value["revision"] != plan.Revision {
			return nil, ErrTopologyConflict
		}
		random := make([]byte, 16)
		if _, err = rand.Read(random); err != nil {
			return nil, err
		}
		id := hex.EncodeToString(random)
		dir := filepath.Join(cfg.Helper.StateDir, "printing", "jobs", id)
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		value["operation"] = "install.apply"
		input, _ := json.Marshal(value)
		for name, data := range map[string][]byte{"worker.py": []byte(printingWorker), "input.json": input, "status.json": []byte(`{"state":"queued","phase":"Ожидание установки CUPS"}`)} {
			if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				return nil, err
			}
		}
		job := systemd.Transient{
			Name: "sambaadm-cups-install-" + id + ".service", Collect: true,
			Runtime: 20 * time.Minute, NoCoreDump: true, Environment: systemd.WorkerEnvironment(),
			Args: []string{"/usr/bin/python3", filepath.Join(dir, "worker.py"), "install-job", dir},
		}
		if err = job.Start(ctx); err != nil {
			return nil, err
		}
		return map[string]string{"id": id, "state": "queued"}, nil
	}
	readonly := operation == "inspect" || operation == "models" || operation == "jobs" || operation == "queue.plan" || operation == "install.plan" || operation == "security.plan" || operation == "windows.catalog"
	result, err := printingWorkerCall(ctx, value, !readonly)
	if err != nil {
		return nil, err
	}
	if operation == "inspect" && s.Printers != nil {
		var observed map[string]any
		if json.Unmarshal(result, &observed) == nil {
			shares, shareErr := s.Printers.List(ctx)
			if shareErr == nil {
				for _, item := range observed["queues"].([]any) {
					row := item.(map[string]any)
					for _, share := range shares {
						if share.InSMBConf && share.PrinterName == row["name"] {
							row["publishSMB"] = true
						}
					}
				}
			}
			result, _ = json.Marshal(observed)
		}
	}
	if operation == "queue.apply" && s.Printers != nil {
		name, _ := value["name"].(string)
		action, _ := value["action"].(string)
		if value["publishSMB"] == true && (action == "save" || action == "") {
			shares, listErr := s.Printers.List(ctx)
			if listErr != nil {
				return nil, fmt.Errorf("очередь CUPS настроена, не удалось проверить SMB: %w", listErr)
			}
			exists := false
			for _, share := range shares {
				if share.InSMBConf && strings.EqualFold(share.Name, name) {
					if share.PrinterName != name {
						return nil, fmt.Errorf("очередь CUPS настроена; SMB-имя занято другой очередью")
					}
					exists = true
				}
			}
			if !exists {
				description, _ := value["description"].(string)
				if _, err = s.Printers.Create(ctx, CreatePrinterInput{Name: name, PrinterName: name, Comment: description, Mode: "1777"}, in.Actor, in.IP); err != nil {
					return nil, fmt.Errorf("очередь CUPS настроена, публикация SMB не завершена: %w", err)
				}
			}
		}
		if action == "delete" && value["removeSMB"] == true {
			if err = s.Printers.Delete(ctx, name, in.Actor, in.IP); err != nil {
				return nil, fmt.Errorf("очередь CUPS удалена, SMB-публикация не удалена: %w", err)
			}
		}
	}
	return result, nil
}
func printingWorkerCall(ctx context.Context, value map[string]any, transient bool) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	ctx, cancel := context.WithTimeout(ctx, 170*time.Second)
	defer cancel()
	args := []string{"/usr/bin/python3", "-c", printingWorker}
	var stdout []byte
	var runErr error
	if transient {
		unit := systemd.Transient{Runtime: 165 * time.Second, NoCoreDump: true,
			Args: args, Environment: systemd.WorkerEnvironment("LC_ALL=C"),
		}
		stdout, runErr = unit.Output(ctx, raw, 16<<20, false)
	} else {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stdin = bytes.NewReader(raw)
		cmd.Env = append(os.Environ(), systemd.WorkerEnvironment("LC_ALL=C")...)
		cmd.WaitDelay = 5 * time.Second
		stdout, runErr = cmd.Output()
	}
	var reply struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if json.Unmarshal(stdout, &reply) != nil {
		return nil, fmt.Errorf("worker печати не вернул результат; проверьте состояние службы")
	}
	if runErr != nil || !reply.OK {
		return nil, fmt.Errorf("%s", reply.Error)
	}
	return reply.Result, nil
}
