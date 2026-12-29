package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentCrypto "github.com/certkit-io/certkit-agent/crypto"
	"github.com/certkit-io/certkit-agent/utils"
)

var CurrentConfig Config
var CurrentPath string

type Config struct {
	ApiBase                   string                     `json:"api_base"`
	Bootstrap                 *BootstrapCreds            `json:"bootstrap,omitempty"`
	Agent                     *AgentCreds                `json:"agent,omitempty"`
	CertificateConfigurations []CertificateConfiguration `json:"certificate_configurations,omitempty"`
	PrivateCAs                []PrivateCAConfig          `json:"private_cas,omitempty"`
	DomainMonitors            []DomainMonitorConfig      `json:"domain_monitors,omitempty"`
	Keystore                  *KeystoreConfig            `json:"keystore,omitempty"`
	InventorySent             bool                       `json:"inventory_sent,omitempty"`
	Auth                      *AuthCreds                 `json:"auth,omitempty"`
	Version                   VersionInfo                `json:"-"`
	SavePending               bool                       `json:"-"`
}

type BootstrapCreds struct {
	RegistrationKey string `json:"registration_key"`
	ServiceName     string `json:"service_name,omitempty"`
}

type AgentCreds struct {
	AgentId string `json:"agent_id"`
}

type AuthCreds struct {
	KeyPair *agentCrypto.KeyPair `json:"key_pair"`
}

type KeystoreConfig struct {
	Host      string `json:"host"`
	CACertPEM string `json:"ca_cert_pem"`
}

type CertificateConfiguration struct {
	Id                          string     `json:"config_id"`
	CertificateId               string     `json:"certificate_id,omitempty"`
	LastConfigurationUpdateDate *time.Time `json:"last_configuration_update_date,omitempty"`
	LastCertificateUpdateDate   *time.Time `json:"last_certificate_update_date,omitempty"`
	LatestCertificateSha1       string     `json:"latest_certificate_sha1,omitempty"`
	LastStatus                  string     `json:"last_status,omitempty"`
	DeployPending               bool       `json:"deploy_pending,omitempty"`     // a change from the server that has not been synchronized yet
	DeployStartedAt             *time.Time `json:"deploy_started_at,omitempty"`  // set while a deployment is running
	RunRequestedDate            *time.Time `json:"run_requested_date,omitempty"` // the latest "run" a user asked for in CertKit; a date not seen before runs the deployment once
	RunIgnoreWindow             bool       `json:"run_ignore_window,omitempty"`  // that request asked to skip the deploy window; only read when the request arrives, never from this file
	PemDestination              string     `json:"pem_destination,omitempty"`
	KeyDestination              string     `json:"key_destination,omitempty"`
	ChainDestination            string     `json:"chain_destination,omitempty"`
	OwnerUser                   string     `json:"owner_user,omitempty"`
	OwnerGroup                  string     `json:"owner_group,omitempty"`
	FilePermissions             string     `json:"file_permissions,omitempty"`
	UpdateWindow                string     `json:"update_window,omitempty"`
	UpdateCmd                   string     `json:"update_cmd,omitempty"`
	Name                        string     `json:"name,omitempty"`
	AllInOne                    bool       `json:"all_in_one,omitempty"`
	IsPfx                       bool       `json:"is_pfx"`
	ConfigType                  string     `json:"config_type"`
}

type PrivateCAConfig struct {
	Id               string     `json:"ca_id"`
	Name             string     `json:"name"`
	RootCAPEM        string     `json:"root_ca_pem"`
	RootSHA256       string     `json:"root_sha256"`
	AutoInstall      bool       `json:"auto_install"`
	LastStatus       string     `json:"last_status,omitempty"`
	InstalledByAgent bool       `json:"installed_by_agent,omitempty"`
	LastVerified     *time.Time `json:"last_verified,omitempty"`
}

type DomainMonitorConfig struct {
	DomainId            string     `json:"domain_id"`
	DomainName          string     `json:"domain_name"`
	Port                int        `json:"port"`
	SniHostName         string     `json:"sni_host_name,omitempty"` // host name override: sent as SNI and checked against the certificate in place of DomainName
	LastChecked         *time.Time `json:"last_checked,omitempty"`
	LastCheckNowHonored string     `json:"last_check_now_honored,omitempty"` // server's check_requested_date we already acted on
	PendingCheckNow     string     `json:"pending_check_now,omitempty"`      // check_requested_date from the latest poll response
}

func (c CertificateConfiguration) UsesWindowsCertStore() bool {
	ct := strings.ToLower(c.ConfigType)
	return ct == "windows-cert-store" || ct == "iis" || ct == "rdp" || ct == "rras" || ct == "direct-access" || ct == "exchange"
}

func (c CertificateConfiguration) IsJKS() bool {
	return strings.EqualFold(c.ConfigType, "jks")
}

type VersionInfo struct {
	Version string
	Commit  string
	Date    string
}

const (
	defaultAPIBase = "https://app.certkit.io"
)

func CreateInitialConfig(path string, registrationKey string, serviceName string) error {
	registrationKey = strings.TrimSpace(registrationKey)
	if registrationKey == "" {
		registrationKey = strings.TrimSpace(os.Getenv("REGISTRATION_KEY"))
	}
	if registrationKey == "" {
		return fmt.Errorf("registration key is required for first install (set REGISTRATION_KEY or pass --key)")
	}

	apiBase := os.Getenv("CERTKIT_API_BASE")
	if apiBase == "" {
		apiBase = defaultAPIBase
	}

	cfg := &Config{
		ApiBase: apiBase,
		Bootstrap: &BootstrapCreds{
			RegistrationKey: registrationKey,
			ServiceName:     strings.TrimSpace(serviceName),
		},
		Agent: nil,
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	// On Windows a new folder is readable by every user of the machine, so
	// restrict it before the registration key is written into it.
	if err := utils.RestrictDataDir(path); err != nil {
		log.Printf("Warning: failed to restrict access to the config folder: %v", err)
	}

	return SaveConfig(cfg, path)
}

func SetBootstrapServiceName(path string, serviceName string) error {
	serviceName = strings.TrimSpace(serviceName)
	if serviceName == "" {
		return nil
	}

	cfg, err := ReadConfigFile(path)
	if err != nil {
		return err
	}

	if cfg.Bootstrap == nil {
		cfg.Bootstrap = &BootstrapCreds{}
	}
	if cfg.Bootstrap.ServiceName == serviceName {
		return nil
	}

	cfg.Bootstrap.ServiceName = serviceName
	return SaveConfig(&cfg, path)
}

func SaveConfig(cfg *Config, path string) error {
	configBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	configBytes = append(configBytes, '\n')

	err = utils.WriteFileAtomic(path, configBytes, 0o600)
	cfg.SavePending = err != nil
	return err
}

func ReadConfigFile(path string) (Config, error) {
	var cfg Config

	if path == "" {
		return cfg, fmt.Errorf("config path is empty")
	}

	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("config file does not exist: %s", path)
		}
		return cfg, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	if len(bytes.TrimSpace(b)) == 0 {
		return cfg, fmt.Errorf("config file %s is empty", path)
	}

	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("failed to parse config file %s: %w", path, err)
	}

	return cfg, nil
}

func LoadConfig(path string, version VersionInfo) (Config, error) {
	cfg, err := ReadConfigFile(path)
	if err != nil {
		return cfg, err
	}

	// // Exactly one of Bootstrap or Agent should be present
	// if cfg.Bootstrap == nil && cfg.Agent == nil {
	// 	return cfg, fmt.Errorf(
	// 		"config %s: either bootstrap or agent credentials must be present",
	// 		path,
	// 	)
	// }

	if !hasKeyPair(&cfg) {
		log.Print("Generating new keypair...")
		keyPair, _ := agentCrypto.CreateNewKeyPair()
		cfg.Auth = &AuthCreds{
			KeyPair: keyPair,
		}
		if err := SaveConfig(&cfg, path); err != nil {
			return cfg, fmt.Errorf("failed to save new keypair to config file %s: %w", path, err)
		}
	}

	cfg.Version = version

	CurrentConfig = cfg
	CurrentPath = path

	return cfg, nil
}

func hasKeyPair(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Auth == nil {
		return false
	}
	if cfg.Auth.KeyPair == nil {
		return false
	}
	if cfg.Auth.KeyPair.PublicKey == "" || cfg.Auth.KeyPair.PrivateKey == "" {
		return false
	}
	return true
}

func LockFilePath(configPath string) string {
	return configPath + ".lock"
}

func IsLocked(configPath string) (bool, error) {
	lockPath := LockFilePath(strings.TrimSpace(configPath))
	if lockPath == ".lock" {
		return false, fmt.Errorf("config path is empty")
	}

	_, err := os.Stat(lockPath)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat lock file %s: %w", lockPath, err)
}

func CreateLockFile(configPath string) error {
	lockPath := LockFilePath(strings.TrimSpace(configPath))
	if lockPath == ".lock" {
		return fmt.Errorf("config path is empty")
	}

	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return fmt.Errorf("create lock file directory: %w", err)
	}

	return utils.WriteFileAtomic(lockPath, []byte{}, 0o600)
}

func RemoveLockFile(configPath string) error {
	lockPath := LockFilePath(strings.TrimSpace(configPath))
	if lockPath == ".lock" {
		return fmt.Errorf("config path is empty")
	}

	err := os.Remove(lockPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove lock file %s: %w", lockPath, err)
	}
	return nil
}
