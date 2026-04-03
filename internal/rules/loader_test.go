package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRuleFile(t *testing.T) {
	content := `rules:
  - id: TEST-001
    name: "Test Rule"
    type: signature
    severity: high
    pattern: 'test'
    description: "A test rule"
    weight: 0.5
`
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	rules, err := LoadRuleFile(path)
	if err != nil {
		t.Fatalf("LoadRuleFile failed: %v", err)
	}

	if len(rules) != 1 {
		t.Fatalf("Expected 1 rule, got %d", len(rules))
	}

	r := rules[0]
	if r.ID != "TEST-001" {
		t.Errorf("Rule ID = %s, want TEST-001", r.ID)
	}
	if r.Name != "Test Rule" {
		t.Errorf("Rule Name = %s, want Test Rule", r.Name)
	}
	if r.Type != "signature" {
		t.Errorf("Rule Type = %s, want signature", r.Type)
	}
	if r.Severity != "high" {
		t.Errorf("Rule Severity = %s, want high", r.Severity)
	}
	if r.Pattern != "test" {
		t.Errorf("Rule Pattern = %s, want test", r.Pattern)
	}
	if r.Weight != 0.5 {
		t.Errorf("Rule Weight = %f, want 0.5", r.Weight)
	}
}

func TestLoadRuleFileMissing(t *testing.T) {
	_, err := LoadRuleFile("nonexistent.yaml")
	if err == nil {
		t.Error("Expected error for missing rule file")
	}
}

func TestLoadRuleFileInvalidYAML(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "bad.yaml")
	if err := os.WriteFile(path, []byte("{{{invalid"), 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	_, err := LoadRuleFile(path)
	if err == nil {
		t.Error("Expected error for invalid YAML")
	}
}

func TestLoadRuleFiles(t *testing.T) {
	content1 := `rules:
  - id: R1
    name: "Rule 1"
    type: signature
    severity: high
    pattern: 'p1'
    description: "desc"
`
	content2 := `rules:
  - id: R2
    name: "Rule 2"
    type: static
    severity: medium
    pattern: 'p2'
    description: "desc"
`
	tmpDir := t.TempDir()
	p1 := filepath.Join(tmpDir, "r1.yaml")
	p2 := filepath.Join(tmpDir, "r2.yaml")
	os.WriteFile(p1, []byte(content1), 0644)
	os.WriteFile(p2, []byte(content2), 0644)

	rules, err := LoadRuleFiles([]string{p1, p2})
	if err != nil {
		t.Fatalf("LoadRuleFiles failed: %v", err)
	}

	if len(rules) != 2 {
		t.Fatalf("Expected 2 rules, got %d", len(rules))
	}

	if rules[0].ID != "R1" || rules[1].ID != "R2" {
		t.Errorf("Rules not loaded in expected order")
	}
}

func TestLoadRuleFileSkipsEmptyID(t *testing.T) {
	content := `rules:
  - id: ""
    name: "No ID Rule"
    type: signature
    severity: low
    pattern: 'x'
    description: "desc"
  - id: VALID
    name: "Valid Rule"
    type: signature
    severity: high
    pattern: 'y'
    description: "desc"
`
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.yaml")
	os.WriteFile(path, []byte(content), 0644)

	rules, err := LoadRuleFile(path)
	if err != nil {
		t.Fatalf("LoadRuleFile failed: %v", err)
	}

	if len(rules) != 1 {
		t.Fatalf("Expected 1 rule (empty ID skipped), got %d", len(rules))
	}
	if rules[0].ID != "VALID" {
		t.Errorf("Expected VALID rule, got %s", rules[0].ID)
	}
}
