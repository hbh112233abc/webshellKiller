package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Scanner.Concurrency <= 0 {
		t.Error("Concurrency should be positive")
	}
	if cfg.Scanner.MaxFileSize <= 0 {
		t.Error("MaxFileSize should be positive")
	}
	if len(cfg.Rules.Signatures) == 0 {
		t.Error("Should have signature rules")
	}
	if len(cfg.Rules.Static) == 0 {
		t.Error("Should have static analysis rules")
	}
	if len(cfg.Rules.Entropy) == 0 {
		t.Error("Should have entropy rules")
	}
	if len(cfg.Rules.AST) == 0 {
		t.Error("Should have AST rules")
	}
	if cfg.Scanner.WhitelistFile == "" {
		t.Error("Should have default whitelist file")
	}
	if cfg.Scanner.CacheFile == "" {
		t.Error("Should have default cache file")
	}
}

func TestLoadConfig(t *testing.T) {
	cfg, err := LoadConfig("nonexistent.yaml")
	if err != nil {
		t.Errorf("LoadConfig should not error on missing file, got: %v", err)
	}
	if cfg == nil {
		t.Error("LoadConfig should return default config for missing file")
	}
}

func TestLoadConfigFromFile(t *testing.T) {
	content := `
scanner:
  concurrency: 8
  max_file_size: 5242880
  extensions:
    - ".php"
    - ".inc"
  exclude_dirs:
    - "vendor"
    - ".git"
whitelist:
  file: "/custom/whitelist.json"
rules:
  signatures:
    - "custom-sigs.yaml"
`
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("Failed to write test config: %v", err)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	if cfg.Scanner.Concurrency != 8 {
		t.Errorf("Concurrency = %d, want 8", cfg.Scanner.Concurrency)
	}
	if cfg.Scanner.MaxFileSize != 5242880 {
		t.Errorf("MaxFileSize = %d, want 5242880", cfg.Scanner.MaxFileSize)
	}
	if len(cfg.Scanner.Extensions) != 2 {
		t.Errorf("Extensions count = %d, want 2", len(cfg.Scanner.Extensions))
	}
	if len(cfg.Scanner.ExcludeDirs) != 2 {
		t.Errorf("ExcludeDirs count = %d, want 2", len(cfg.Scanner.ExcludeDirs))
	}
	if cfg.Whitelist.File != "/custom/whitelist.json" {
		t.Errorf("Whitelist.File = %s, want /custom/whitelist.json", cfg.Whitelist.File)
	}
	if len(cfg.Rules.Signatures) != 1 || cfg.Rules.Signatures[0] != "custom-sigs.yaml" {
		t.Errorf("Rules.Signatures not loaded correctly")
	}
}

func TestSaveConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Scanner.Concurrency = 16

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "test-config.yaml")

	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if loaded.Scanner.Concurrency != 16 {
		t.Errorf("Reloaded Concurrency = %d, want 16", loaded.Scanner.Concurrency)
	}
}

func TestMergeScannerConfig(t *testing.T) {
	cfg := DefaultConfig()
	originalConcurrency := cfg.Scanner.Concurrency

	cfg.Scanner.Concurrency = 32
	if cfg.Scanner.Concurrency != 32 {
		t.Errorf("Concurrency not set correctly")
	}

	cfg.Scanner.Concurrency = originalConcurrency
	if cfg.Scanner.Concurrency <= 0 {
		t.Error("Default concurrency should be positive")
	}
}
