package cli

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sambaadm/internal/agent"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"net/url"
	"sambaadm/internal/audit"
	"sambaadm/internal/auth"
	"sambaadm/internal/config"
	ldapproto "sambaadm/internal/ldap"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/pki"
	"sambaadm/internal/service"
	"sambaadm/internal/version"
	"sambaadm/internal/web"
)

var (
	listen       string
	tlsCert      string
	tlsKey       string
	checkStartup bool
	eventLogFile string
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the web UI and REST API server",
	RunE: func(cmd *cobra.Command, args []string) (runErr error) {
		cfg := rootCfg
		if cmd.Flags().Changed("log-file") {
			cfg.Logging.File = eventLogFile
		}
		if listen != "" {
			cfg.Server.Listen = listen
		}
		if tlsCert != "" {
			cfg.Server.TLS.Cert = tlsCert
		}
		if tlsKey != "" {
			cfg.Server.TLS.Key = tlsKey
		}

		if checkStartup {
			cfg.Logging.Level = "debug"
		}
		level := slog.LevelInfo
		switch strings.ToLower(cfg.Logging.Level) {
		case "", "info":
		case "debug":
			level = slog.LevelDebug
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		default:
			return fmt.Errorf("invalid audit.logging.level %q (debug, info, warn, error)", cfg.Logging.Level)
		}
		logger, closeLog, err := newEventLogger(cfg, level, os.Stderr)
		if err != nil {
			return err
		}
		previousLogger := slog.Default()
		slog.SetDefault(logger)
		defer func() {
			if runErr != nil {
				slog.Error("server stopped with error", "err", runErr)
			} else {
				slog.Info("server stopped")
			}
			slog.SetDefault(previousLogger)
			if err := closeLog(); err != nil {
				fmt.Fprintf(os.Stderr, "close event log: %v\n", err)
			}
		}()
		slog.Info("sambaadm starting", "version", version.String(), "config", cfg.Source, "listen", cfg.Server.Listen, "event_log", cfg.Logging.File, "log_level", level.String())

		if err := cfg.ValidateWeb(); err != nil {
			return err
		}
		if checkStartup {
			if _, err := cfg.Auth.FactorKeys(); err != nil {
				return err
			}
		}
		ldapClient := ldapproto.NewServiceClient(cfg.LDAP, cfg.BindPassword)
		defer ldapClient.Close()
		if level == slog.LevelDebug {
			diagnosticErr := startupDiagnostics(cfg, ldapClient)
			if checkStartup {
				return diagnosticErr
			}
			if diagnosticErr != nil {
				slog.Warn("web server will start with unavailable domain operations", "hint", "correct configuration and retry; --check exits with failure for these errors")
			}
		}
		if (cfg.Server.TLS.Cert == "") != (cfg.Server.TLS.Key == "") {
			return fmt.Errorf("HTTP TLS requires both --tls-cert and --tls-key")
		}
		var leader *opsdb.Leader
		if cfg.Server.Standby {
			slog.Info("waiting for database leadership")
			var e error
			leader, e = web.WaitForLeadership(cmd.Context(), cfg)
			if e != nil {
				return e
			}
			defer leader.Close()
		}
		auditLog, err := audit.NewWithSyslog(cfg.Audit.File, cfg.Audit.Syslog)
		if err != nil {
			return fmt.Errorf("audit logger: %w", err)
		}
		defer auditLog.Close()

		helperClient := &agent.Client{Config: cfg.Helpers}
		if cfg.Server.EnrollmentDir != "" {
			helperClient.LoadConfig = func() (agent.Config, error) { return config.ManagedHelpers(cfg.Server.EnrollmentDir) }
		}
		svcs := service.NewWithOptions(ldapClient, auditLog, service.ServiceOptions{Username: cfg.LDAP.Bind.User, Password: cfg.BindPassword, GPO: cfg.GPO, Samba: cfg.Samba, Helpers: helperClient})
		sessions := auth.NewStore(cfg.Auth.SessionTTL)
		rbac := auth.NewRBAC(cfg.Auth.Roles)

		srv, err := web.New(web.Options{
			Config:   cfg,
			Services: svcs,
			Sessions: sessions,
			RBAC:     rbac,
			LDAP:     ldapClient,
			Audit:    auditLog,
		})
		if err != nil {
			return err
		}

		var handover <-chan struct{}
		if leader != nil {
			handover = srv.EnableHandover()
		}
		httpSrv := &http.Server{
			Addr:              cfg.Server.Listen,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
			Handler:           srv.Router(),
			ReadHeaderTimeout: 10 * time.Second,
		}

		// Bind before announcing readiness: an occupied port must never look healthy.
		var tlsConfig *tls.Config
		if cfg.Server.TLS.Cert != "" {
			u, _ := url.Parse(cfg.Server.PublicURL)
			cert, e := pki.LoadServerPair(cfg.Server.TLS.Cert, cfg.Server.TLS.Key, u.Hostname())
			if e != nil {
				return fmt.Errorf("load HTTP TLS certificate: %w", e)
			}
			tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
		listener, err := net.Listen("tcp", cfg.Server.Listen)
		if err != nil {
			return fmt.Errorf("listen %s: %w", cfg.Server.Listen, err)
		}
		defer listener.Close()
		scheme := "http"
		if tlsConfig != nil {
			listener = tls.NewListener(listener, tlsConfig)
			scheme = "https"
		}
		slog.Info("sambaadm listening", "addr", listener.Addr().String(), "scheme", scheme)
		errCh := make(chan error, 4)
		var metricsSrv *http.Server
		if addr := cfg.Server.MetricsHTTPListen; addr != "" {
			ml, e := net.Listen("tcp", addr)
			if e != nil {
				return fmt.Errorf("HTTP metrics listener: %w", e)
			}
			defer ml.Close()
			metricsSrv = &http.Server{Handler: srv.MetricsHTTPHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
			defer metricsSrv.Close()
			slog.Warn("HTTP metrics enabled, restrict access to trusted monitoring clients", "addr", ml.Addr().String())
			go func() {
				if e := metricsSrv.Serve(ml); e != nil && e != http.ErrServerClosed {
					errCh <- e
				}
			}()
		}
		var redirectSrv *http.Server
		if cfg.Server.HTTPRedirect != "" {
			redirectListener, e := net.Listen("tcp", cfg.Server.HTTPRedirect)
			if e != nil {
				return fmt.Errorf("HTTP redirect listener: %w", e)
			}
			defer redirectListener.Close()
			redirectSrv = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, strings.TrimSuffix(cfg.Server.PublicURL, "/")+r.URL.RequestURI(), http.StatusPermanentRedirect)
			})}
			go func() {
				if e := redirectSrv.Serve(redirectListener); e != nil && e != http.ErrServerClosed {
					errCh <- e
				}
			}()
		}
		monitorCtx, stopMonitor := context.WithCancel(cmd.Context())
		if leader != nil {
			go func() {
				if e := leader.Watch(monitorCtx); e != nil && monitorCtx.Err() == nil {
					stopMonitor()
					_ = httpSrv.Close()
					if metricsSrv != nil {
						_ = metricsSrv.Close()
					}
					if redirectSrv != nil {
						_ = redirectSrv.Close()
					}
					errCh <- e
				}
			}()
		}
		finished := make(chan struct{})
		go func() { defer close(finished); srv.MonitorAutomation(monitorCtx) }()
		defer func() { stopMonitor(); <-finished; srv.CloseOperations() }()
		go srv.MonitorUpdates(monitorCtx)
		go srv.MonitorOperations(monitorCtx)
		go srv.MonitorHA(monitorCtx)
		go srv.MonitorHAMail(monitorCtx)
		go srv.MonitorPrinting(monitorCtx)

		go func() {
			serveErr := httpSrv.Serve(listener)
			if serveErr != nil && serveErr != http.ErrServerClosed {
				errCh <- serveErr
			}
		}()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigCh)

		select {
		case <-handover:
			slog.Info("planned standby handover, draining active panel")
			stopMonitor()
		case sig := <-sigCh:
			slog.Info("shutdown signal", "signal", sig.String())
		case err := <-errCh:
			if err != nil {
				return err
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = ldapClient.Close()
		err = httpSrv.Shutdown(ctx)
		if metricsSrv != nil {
			if e := metricsSrv.Shutdown(ctx); err == nil {
				err = e
			}
		}
		if redirectSrv != nil {
			if e := redirectSrv.Shutdown(ctx); err == nil {
				err = e
			}
		}
		return err
	},
}

func init() {
	serveCmd.Flags().StringVar(&eventLogFile, "log-file", "", "append application events to this file as well as stderr")
	serveCmd.Flags().BoolVar(&checkStartup, "check", false, "check configuration, dependencies and LDAP then exit without starting HTTP")
	serveCmd.Flags().StringVar(&listen, "listen", "", "listen address (default :8080)")
	serveCmd.Flags().StringVar(&tlsCert, "tls-cert", "", "TLS certificate file")
	serveCmd.Flags().StringVar(&tlsKey, "tls-key", "", "TLS private key file")
}
