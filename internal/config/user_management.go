package config

import "strings"

const (
	DefaultUserManagementStorage = "sqlite"
	DefaultUserQuotaPeriod       = "monthly"
)

type UserManagementConfig struct {
	Enabled      bool                        `yaml:"enabled" json:"enabled"`
	Registration UserRegistrationConfig      `yaml:"registration" json:"registration"`
	Storage      UserManagementStorageConfig `yaml:"storage" json:"storage"`
	Sessions     UserSessionConfig           `yaml:"sessions" json:"sessions"`
	Quota        UserQuotaConfig             `yaml:"quota" json:"quota"`
}

type UserRegistrationConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

type UserManagementStorageConfig struct {
	Driver string `yaml:"driver" json:"driver"`
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
}

type UserSessionConfig struct {
	TTL string `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

type UserQuotaConfig struct {
	DefaultPeriod               string `yaml:"default-period" json:"default-period"`
	DefaultMonthlyCredits       int64  `yaml:"default-monthly-credits" json:"default-monthly-credits"`
	MissingUsageCredits         int64  `yaml:"missing-usage-credits" json:"missing-usage-credits"`
	AllowUserViewTotalRemaining bool   `yaml:"allow-user-view-total-remaining" json:"allow-user-view-total-remaining"`
}

func (cfg *Config) NormalizeUserManagementConfig() {
	if cfg == nil {
		return
	}
	cfg.UserManagement.Storage.Driver = strings.ToLower(strings.TrimSpace(cfg.UserManagement.Storage.Driver))
	if cfg.UserManagement.Storage.Driver == "" {
		cfg.UserManagement.Storage.Driver = DefaultUserManagementStorage
	}
	cfg.UserManagement.Storage.Path = strings.TrimSpace(cfg.UserManagement.Storage.Path)
	cfg.UserManagement.Sessions.TTL = strings.TrimSpace(cfg.UserManagement.Sessions.TTL)
	cfg.UserManagement.Quota.DefaultPeriod = strings.ToLower(strings.TrimSpace(cfg.UserManagement.Quota.DefaultPeriod))
	if cfg.UserManagement.Quota.DefaultPeriod == "" {
		cfg.UserManagement.Quota.DefaultPeriod = DefaultUserQuotaPeriod
	}
	if cfg.UserManagement.Quota.DefaultMonthlyCredits < 0 {
		cfg.UserManagement.Quota.DefaultMonthlyCredits = 0
	}
	if cfg.UserManagement.Quota.MissingUsageCredits < 0 {
		cfg.UserManagement.Quota.MissingUsageCredits = 0
	}
}
