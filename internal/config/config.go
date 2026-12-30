package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/viper"

	"sambaadm/internal/agent"
	"sambaadm/internal/audit"
)

// Config holds all runtime settings. Priority: flags > ENV > file > defaults.
type Config struct {
	Source  string             `mapstructure:"-"`
	Server  ServerConfig       `mapstructure:"server"`
	LDAP    LDAPConfig         `mapstructure:"ldap"`
	Auth    AuthConfig         `mapstructure:"auth"`
	Audit   AuditConfig        `mapstructure:"audit"`
	Logging LoggingConfig      `mapstructure:"logging"`
	GPO     GPOConfig          `mapstructure:"gpo"`
	Samba   SambaConfig        `mapstructure:"samba"`
	Helpers agent.Config       `mapstructure:"helpers"`
	Helper  HelperServerConfig `mapstructure:"helper"`
}

type HelperServerConfig struct {
	HomeRoot             string    `mapstructure:"home_root"`
	HomeDomain           string    `mapstructure:"home_domain"`
	ManagedWheel         []string  `mapstructure:"managed_wheel"`
	USBStoragePolicy     bool      `mapstructure:"usb_storage_policy"`
	Workstation          bool      `mapstructure:"workstation"`
	KeaDDNSConfig        string    `mapstructure:"kea_ddns_config"`
	KeaDDNSKeytab        string    `mapstructure:"kea_ddns_keytab"`
	Kea4Config           string    `mapstructure:"kea4_config"`
	Kea6Config           string    `mapstructure:"kea6_config"`
	DNSConfig            string    `mapstructure:"dns_config"`
	DomainRestoreEnabled bool      `mapstructure:"domain_restore_enabled"`
	DomainRestoreRoot    string    `mapstructure:"domain_restore_root"`
	TimeConfig           string    `mapstructure:"time_config"`
	TimeService          string    `mapstructure:"time_service"`
	DomainBackupEnabled  bool      `mapstructure:"domain_backup_enabled"`
	Node                 string    `mapstructure:"node"`
	TrustedKeys          []string  `mapstructure:"trusted_keys"`
	Listen               string    `mapstructure:"listen"`
	TLS                  TLSConfig `mapstructure:"tls"`
	SYSVOLPrefix         string    `mapstructure:"sysvol_prefix"`
	AuthLog              string    `mapstructure:"auth_log"`
	PasswordFile         string    `mapstructure:"password_file"`
	BackupRoot           string    `mapstructure:"backup_root"`
	StateDir             string    `mapstructure:"state_dir"`
	ADMXRoot             string    `mapstructure:"admx_root"`
}

// SambaConfig controls local smb.conf / file-share administration.
type SambaConfig struct {
	SMBConf      string `mapstructure:"smb_conf"`
	SharesRoot   string `mapstructure:"shares_root"`
	CreateMode   string `mapstructure:"create_mode"` // octal, e.g. "0755"
	AllowAnyPath bool   `mapstructure:"allow_any_path"`
	ReloadCmd    string `mapstructure:"reload_cmd"` // e.g. "smbcontrol all reload-config"
}

// GPOConfig controls remote policy editing and SYSVOL distribution.
type GPOConfig struct {
	ManagedEditorFile  string        `mapstructure:"-"`
	ReplicationTimeout time.Duration `mapstructure:"replication_timeout"`
	DelegationStateDir string        `mapstructure:"delegation_state_dir"`
	ScriptBackupKeep   int           `mapstructure:"script_backup_keep"`
	ScriptBackupMaxMiB int           `mapstructure:"script_backup_max_mib"`
	RepairBackupKeep   int           `mapstructure:"repair_backup_keep"`
	RepairBackupMaxMiB int           `mapstructure:"repair_backup_max_mib"`
	SMBPort            int           `mapstructure:"smb_port"`
	EditorEnabled      bool          `mapstructure:"editor_enabled"`
	ADMXPath           string        `mapstructure:"admx_path"`
	SysvolPath         string        `mapstructure:"sysvol_path"` // Deprecated: remote editor ignores local SYSVOL.
	SyncMode           string        `mapstructure:"sync_mode"`   // drs | smb | both (legacy rsync aliases smb)
}

type DomainPeer struct {
	Name     string `mapstructure:"name"`
	URL      string `mapstructure:"url"`
	TokenEnv string `mapstructure:"token_env"`
}
type ArchiveTarget struct {
	RetentionWeeks  int    `mapstructure:"retention_weeks"`
	RetentionMonths int    `mapstructure:"retention_months"`
	RetentionDays   int    `mapstructure:"retention_days"`
	Directory       string `mapstructure:"directory"`
	Endpoint        string `mapstructure:"endpoint"`
	Bucket          string `mapstructure:"bucket"`
	AccessEnv       string `mapstructure:"access_env"`
	SecretEnv       string `mapstructure:"secret_env"`
}
type TLSMonitor struct {
	Name     string `mapstructure:"name"`
	Address  string `mapstructure:"address"`
	CAFile   string `mapstructure:"ca_file"`
	CRLFile  string `mapstructure:"crl_file"`
	OCSPFile string `mapstructure:"ocsp_file"`
}
type WakeTarget struct {
	Node        string `mapstructure:"node"`
	MAC         string `mapstructure:"mac"`
	Destination string `mapstructure:"destination"`
}
type ServerConfig struct {
	HomeNode          string              `mapstructure:"home_node"`
	JobResources      map[string][]string `mapstructure:"job_resources"`
	TLSMonitors       []TLSMonitor        `mapstructure:"tls_monitors"`
	RenewLDAPS        []string            `mapstructure:"renew_ldaps"`
	ForbiddenPackages []string            `mapstructure:"forbidden_packages"`
	HRInbox           string              `mapstructure:"hr_inbox"`
	Wake              []WakeTarget        `mapstructure:"wake"`
	PolicyHistory     bool                `mapstructure:"policy_history"`
	StandbySync       bool                `mapstructure:"standby_sync"`
	Standby           bool                `mapstructure:"standby"`
	ExternalCA        string              `mapstructure:"external_ca"`
	Archive           ArchiveTarget       `mapstructure:"archive"`
	OfficeHours       string              `mapstructure:"office_hours"`
	Timezone          string              `mapstructure:"timezone"`
	CriticalGroups    []string            `mapstructure:"critical_groups"`
	Workstations      []string            `mapstructure:"workstations"`
	OperationsDSNEnv  string              `mapstructure:"operations_dsn_env"`
	HistoryDays       int                 `mapstructure:"history_days"`
	Domains           []DomainPeer        `mapstructure:"domains"`
	LegacyOS          []string            `mapstructure:"legacy_os"`
	MetricsHTTPListen string              `mapstructure:"metrics_http_listen"`
	MetricsTokenEnv   string              `mapstructure:"metrics_token_env"`
	PublicURL         string              `mapstructure:"public_url"`
	HTTPRedirect      string              `mapstructure:"http_redirect"`
	BackupDir         string              `mapstructure:"backup_dir"`
	SettingsDir       string              `mapstructure:"settings_dir"`
	CertificateDir    string              `mapstructure:"certificate_dir"`
	EnrollmentDir     string              `mapstructure:"enrollment_dir"`
	SurveyDir         string              `mapstructure:"survey_dir"`
	Listen            string              `mapstructure:"listen"`
	TLS               TLSConfig           `mapstructure:"tls"`
	Metrics           bool                `mapstructure:"metrics"`
}

type TLSConfig struct {
	Cert string `mapstructure:"cert"`
	Key  string `mapstructure:"key"`
}

type LDAPConfig struct {
	ManagedCAFile  string     `mapstructure:"-"`
	ManagedTLSFile string     `mapstructure:"-"`
	AllowLegacyCN  bool       `mapstructure:"allow_legacy_cn"`
	CACert         string     `mapstructure:"ca_cert"`
	URI            string     `mapstructure:"uri"`
	BaseDN         string     `mapstructure:"base_dn"`
	Bind           BindConfig `mapstructure:"bind"`
}

type BindConfig struct {
	Type        string `mapstructure:"type"` // simple | kerberos
	User        string `mapstructure:"user"`
	PasswordEnv string `mapstructure:"password_env"`
}

type SSOConfig struct {
	Enabled   bool   `mapstructure:"enabled"`
	Keytab    string `mapstructure:"keytab"`
	Principal string `mapstructure:"principal"`
	Realm     string `mapstructure:"realm"`
}
type AuthConfig struct {
	ControlRoles    bool          `mapstructure:"control_roles"`
	ManagerApproval bool          `mapstructure:"manager_approval"`
	DualFleet       bool          `mapstructure:"dual_fleet"`
	PortalOnly      bool          `mapstructure:"portal_only"`
	TOTPEnv         string        `mapstructure:"totp_env"`
	TOTPRequired    string        `mapstructure:"totp_required"`
	SelfUnlock      bool          `mapstructure:"self_unlock"`
	AccessGroups    []string      `mapstructure:"access_groups"`
	Delegations     []Delegation  `mapstructure:"delegations"`
	SSO             SSOConfig     `mapstructure:"sso"`
	SessionTTL      time.Duration `mapstructure:"session_ttl"`
	Roles           RolesConfig   `mapstructure:"roles"`
}

type Delegation struct {
	Group string `mapstructure:"group"`
	OU    string `mapstructure:"ou"`
}
type RolesConfig struct {
	Observers []string `mapstructure:"observers"`
	Admins    []string `mapstructure:"admins"`
	Helpdesk  []string `mapstructure:"helpdesk"`
}

type AuditConfig struct {
	File   string             `mapstructure:"file"`
	Syslog audit.SyslogConfig `mapstructure:"syslog"`
}

type LoggingConfig struct {
	File  string `mapstructure:"file"`
	Level string `mapstructure:"level"`
}

// Load reads configuration from file, environment and applies defaults.
func Load(cfgFile string) (*Config, error) {
	v := viper.New()
	setDefaults(v)

	v.SetEnvPrefix("SAMBAADM")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if cfgFile != "" {
		v.SetConfigFile(cfgFile)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath(".")
		v.AddConfigPath("/etc/sambaadm")
	}

	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			// Explicit path that failed is an error; missing default file is OK.
			return nil, fmt.Errorf("read config: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	// Resolve the new keys per field so older YAML and environment variables
	// still work, including installations that have only migrated one field.
	for name, target := range map[string]*string{"file": &cfg.Logging.File, "level": &cfg.Logging.Level} {
		key := "audit.logging." + name
		env := strings.ToUpper(name)
		if err := v.BindEnv(key, "SAMBAADM_AUDIT_LOGGING_"+env, "SAMBAADM_LOGGING_"+env); err != nil {
			return nil, err
		}
		if v.IsSet(key) {
			*target = v.GetString(key)
		}
	}
	if cfg.GPO.ReplicationTimeout < time.Second || cfg.GPO.ReplicationTimeout > 30*time.Minute {
		return nil, fmt.Errorf("gpo.replication_timeout must be 1s..30m")
	}
	if cfg.GPO.ScriptBackupKeep < 1 || cfg.GPO.ScriptBackupKeep > 100 || cfg.GPO.ScriptBackupMaxMiB < 1 || cfg.GPO.ScriptBackupMaxMiB > 1024 {
		return nil, fmt.Errorf("gpo.script_backup_keep must be 1..100 and script_backup_max_mib 1..1024")
	}
	if err := cfg.Audit.Syslog.Validate(); err != nil {
		return nil, err
	}
	cfg.Source = v.ConfigFileUsed()
	if !filepath.IsAbs(cfg.Server.SettingsDir) {
		return nil, fmt.Errorf("server.settings_dir requires an absolute path")
	}
	cfg.GPO.ManagedEditorFile = filepath.Join(cfg.Server.SettingsDir, "gpo-editor.json")
	if !filepath.IsAbs(cfg.Server.CertificateDir) {
		return nil, fmt.Errorf("server.certificate_dir requires an absolute path")
	}
	cfg.LDAP.ManagedCAFile = filepath.Join(cfg.Server.CertificateDir, "ldap-ca.pem")
	cfg.LDAP.ManagedTLSFile = filepath.Join(cfg.Server.CertificateDir, "ldap-legacy-cn.json")
	if cfg.GPO.RepairBackupKeep < 1 || cfg.GPO.RepairBackupKeep > 100 || cfg.GPO.RepairBackupMaxMiB < 1 || cfg.GPO.RepairBackupMaxMiB > 10240 {
		return nil, fmt.Errorf("gpo.repair_backup_keep must be 1..100 and repair_backup_max_mib 1..10240")
	}
	if cfg.Server.EnrollmentDir != "" {
		if len(cfg.Helpers.Nodes) > 0 || cfg.Helpers.PrivateKey != "" || cfg.Helpers.HostNode != "" {
			return nil, fmt.Errorf("configure helpers or server.enrollment_dir separately")
		}
		var err error
		cfg.Helpers, err = ManagedHelpers(cfg.Server.EnrollmentDir)
		if err != nil {
			return nil, err
		}
	}
	if e := cfg.Helpers.Validate(); e != nil {
		return nil, e
	}
	return &cfg, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("server.history_days", 180)
	v.SetDefault("server.backup_dir", "/var/lib/sambaadm/backups")
	v.SetDefault("helper.state_dir", "/var/lib/sambaadm-helper")
	for _, key := range []string{"ldap.allow_legacy_cn", "ldap.ca_cert", "ldap.base_dn", "ldap.bind.user", "server.tls.cert", "server.tls.key", "audit.file", "logging.file"} {
		v.SetDefault(key, "")
	}
	v.SetDefault("gpo.editor_enabled", false)
	v.SetDefault("gpo.replication_timeout", "5m")
	v.SetDefault("gpo.delegation_state_dir", "/var/lib/sambaadm/delegation")
	v.SetDefault("gpo.script_backup_keep", 10)
	v.SetDefault("gpo.script_backup_max_mib", 64)
	v.SetDefault("gpo.repair_backup_keep", 10)
	v.SetDefault("gpo.repair_backup_max_mib", 512)
	certificateDir := "/var/lib/sambaadm/certificates"
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		certificateDir = filepath.Join(base, "sambaadm", "certificates")
	}
	v.SetDefault("server.certificate_dir", certificateDir)
	v.SetDefault("server.settings_dir", "/var/lib/sambaadm/settings")
	v.SetDefault("server.survey_dir", "/var/lib/sambaadm/surveys")
	v.SetDefault("server.listen", ":8080")
	v.SetDefault("server.public_url", "")
	v.SetDefault("server.http_redirect", "")
	v.SetDefault("auth.sso.enabled", false)
	v.SetDefault("auth.sso.keytab", "")
	v.SetDefault("auth.sso.principal", "")
	v.SetDefault("auth.sso.realm", "")
	v.SetDefault("server.metrics", true)
	v.SetDefault("ldap.uri", "ldapi://%2Fvar%2Frun%2Fsamba%2Fldapi")
	v.SetDefault("ldap.bind.type", "simple")
	v.SetDefault("ldap.bind.password_env", "SAMBAADM_PASSWORD")
	v.SetDefault("auth.session_ttl", "8h")
	v.SetDefault("audit.syslog.enabled", false)
	v.SetDefault("audit.syslog.network", "unixgram")
	v.SetDefault("audit.syslog.address", "/dev/log")
	v.SetDefault("logging.level", "info")
	v.SetDefault("gpo.admx_path", "")
	v.SetDefault("gpo.sysvol_path", "/var/lib/samba/sysvol")
	v.SetDefault("gpo.sync_mode", "both")
	v.SetDefault("gpo.smb_port", 445)
	v.SetDefault("samba.smb_conf", "/etc/samba/smb.conf")
	v.SetDefault("samba.shares_root", "/srv/samba")
	v.SetDefault("samba.create_mode", "0755")
	v.SetDefault("samba.allow_any_path", false)
	v.SetDefault("samba.reload_cmd", "smbcontrol all reload-config")
}

// BindPassword resolves the LDAP bind password from the configured env var.
func (c *Config) BindPassword() string {
	env := c.LDAP.Bind.PasswordEnv
	if env == "" {
		env = "SAMBAADM_PASSWORD"
	}
	return os.Getenv(env)
}

// LDAPCAFile selects the CA uploaded by an administrator, falling back to YAML.
func (c LDAPConfig) LDAPCAFile() string {
	if c.ManagedCAFile != "" {
		if _, err := os.Stat(c.ManagedCAFile); !os.IsNotExist(err) {
			return c.ManagedCAFile
		}
	}
	return c.CACert
}

func (c LDAPConfig) LegacyCNAllowed() (bool, error) {
	if c.ManagedTLSFile == "" {
		return c.AllowLegacyCN, nil
	}
	raw, err := os.ReadFile(c.ManagedTLSFile)
	if os.IsNotExist(err) {
		return c.AllowLegacyCN, nil
	}
	if err != nil {
		return false, err
	}
	var allow bool
	if err := json.Unmarshal(raw, &allow); err != nil {
		return false, fmt.Errorf("invalid managed LDAP TLS policy: %w", err)
	}
	return allow, nil
}
