package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Scanner   ScannerConfig   `yaml:"scanner"`
	Whitelist WhitelistConfig `yaml:"whitelist"`
	Daemon    DaemonConfig    `yaml:"daemon"`
	Rules     RuleConfig      `yaml:"rules"`
}

type ScannerConfig struct {
	Concurrency   int      `yaml:"concurrency"`
	MaxFileSize   int64    `yaml:"max_file_size"`
	Extensions    []string `yaml:"extensions"`
	ExcludeDirs   []string `yaml:"exclude_dirs"`
	WhitelistFile string   `yaml:"whitelist_file"`
	CacheFile     string   `yaml:"cache_file"`
}

type WhitelistConfig struct {
	File string `yaml:"file"`
}

type DaemonConfig struct {
	Enabled       bool   `yaml:"enabled"`
	WatchInterval int    `yaml:"watch_interval"`
	LogFile       string `yaml:"log_file"`
}

type RuleConfig struct {
	Signatures []string `yaml:"signatures"`
	Static     []string `yaml:"static"`
	Entropy    []string `yaml:"entropy"`
	AST        []string `yaml:"ast"`
}

func DefaultConfig() *Config {
	return &Config{
		Scanner: ScannerConfig{
			Concurrency:   defaultConcurrency,
			MaxFileSize:   defaultMaxFileSize,
			Extensions:    append([]string(nil), defaultExtensions...),
			ExcludeDirs:   append([]string(nil), defaultExcludeDirs...),
			WhitelistFile: defaultWhitelist,
			CacheFile:     defaultCacheFile,
		},
		Whitelist: WhitelistConfig{
			File: defaultWhitelist,
		},
		Daemon: DaemonConfig{
			Enabled:       false,
			WatchInterval: 5,
			LogFile:       "",
		},
		Rules: RuleConfig{
			Signatures: append([]string(nil), defaultRuleFiles.Signatures...),
			Static:     append([]string(nil), defaultRuleFiles.Static...),
			Entropy:    append([]string(nil), defaultRuleFiles.Entropy...),
			AST:        append([]string(nil), defaultRuleFiles.AST...),
		},
	}
}

func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
