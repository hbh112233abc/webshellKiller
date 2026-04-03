package engine

import (
	"testing"
)

func TestStaticAnalyzerDetect(t *testing.T) {
	ana := NewStaticAnalyzer()
	rules := []Rule{
		{ID: "STA-001", Name: "Variable variables", Type: "static", Severity: "high", Pattern: `\$\$\w+`, Description: "test"},
	}
	ana.LoadRules(rules)

	content := []byte("<?php\n$$var = 'test';\n")
	hits := ana.Detect(content, "test.php")

	if len(hits) != 1 {
		t.Fatalf("Expected 1 hit, got %d", len(hits))
	}
	if hits[0].RuleID != "STA-001" {
		t.Errorf("Expected STA-001, got %s", hits[0].RuleID)
	}
}

func TestStaticAnalyzerNoFalsePositives(t *testing.T) {
	ana := NewStaticAnalyzer()
	rules := []Rule{
		{ID: "STA-001", Name: "Variable variables", Type: "static", Severity: "high", Pattern: `\$\$\w+`, Description: "test"},
	}
	ana.LoadRules(rules)

	content := []byte("<?php\n$var = 'hello';\necho $var;\n")
	hits := ana.Detect(content, "clean.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits, got %d", len(hits))
	}
}

func TestStaticAnalyzerName(t *testing.T) {
	ana := NewStaticAnalyzer()
	if ana.Name() != "static" {
		t.Errorf("Expected name 'static', got %s", ana.Name())
	}
}

func TestStaticAnalyzerDisabledRules(t *testing.T) {
	ana := NewStaticAnalyzer()
	disabled := false
	rules := []Rule{
		{ID: "STA-001", Name: "Test", Type: "static", Severity: "high", Pattern: `\$\$\w+`, Description: "test", Enabled: &disabled},
	}
	ana.LoadRules(rules)

	content := []byte("$$var = 'x';\n")
	hits := ana.Detect(content, "test.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits (disabled), got %d", len(hits))
	}
}
