package engine

import (
	"testing"
)

func TestSignatureDetectorDetect(t *testing.T) {
	det := NewSignatureDetector()
	rules := []Rule{
		{ID: "SIG-001", Name: "eval", Type: "signature", Severity: "critical", Pattern: `\beval\s*\(`, Description: "test", Weight: 0.8},
		{ID: "SIG-002", Name: "assert", Type: "signature", Severity: "critical", Pattern: `\bassert\s*\(`, Description: "test", Weight: 0.8},
	}
	det.LoadRules(rules)

	content := []byte("<?php\neval($_GET['cmd']);\necho 'hello';\n")
	hits := det.Detect(content, "test.php")

	if len(hits) != 1 {
		t.Fatalf("Expected 1 hit, got %d", len(hits))
	}
	if hits[0].RuleID != "SIG-001" {
		t.Errorf("Expected SIG-001, got %s", hits[0].RuleID)
	}
	if hits[0].MatchedLine != 2 {
		t.Errorf("Expected line 2, got %d", hits[0].MatchedLine)
	}
}

func TestSignatureDetectorNoFalsePositives(t *testing.T) {
	det := NewSignatureDetector()
	rules := []Rule{
		{ID: "SIG-001", Name: "eval", Type: "signature", Severity: "critical", Pattern: `\beval\s*\(`, Description: "test"},
	}
	det.LoadRules(rules)

	content := []byte("<?php\necho 'hello world';\n$name = 'test';\n")
	hits := det.Detect(content, "clean.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits on clean code, got %d", len(hits))
	}
}

func TestSignatureDetectorMultipleMatches(t *testing.T) {
	det := NewSignatureDetector()
	rules := []Rule{
		{ID: "SIG-001", Name: "eval", Type: "signature", Severity: "critical", Pattern: `\beval\s*\(`, Description: "test"},
		{ID: "SIG-002", Name: "system", Type: "signature", Severity: "high", Pattern: `\bsystem\s*\(`, Description: "test"},
	}
	det.LoadRules(rules)

	content := []byte("eval('x');\nsystem('ls');\n")
	hits := det.Detect(content, "test.php")

	if len(hits) != 2 {
		t.Fatalf("Expected 2 hits, got %d", len(hits))
	}
}

func TestSignatureDetectorEmptyContent(t *testing.T) {
	det := NewSignatureDetector()
	det.LoadRules([]Rule{
		{ID: "SIG-001", Name: "eval", Type: "signature", Severity: "critical", Pattern: `\beval\s*\(`, Description: "test"},
	})

	hits := det.Detect([]byte{}, "test.php")
	if len(hits) != 0 {
		t.Errorf("Expected 0 hits on empty content, got %d", len(hits))
	}
}

func TestSignatureDetectorDisabledRules(t *testing.T) {
	det := NewSignatureDetector()
	disabled := false
	rules := []Rule{
		{ID: "SIG-001", Name: "eval", Type: "signature", Severity: "critical", Pattern: `\beval\s*\(`, Description: "test", Enabled: &disabled},
	}
	det.LoadRules(rules)

	content := []byte("eval('x');\n")
	hits := det.Detect(content, "test.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits (disabled rule), got %d", len(hits))
	}
}

func TestSignatureDetectorName(t *testing.T) {
	det := NewSignatureDetector()
	if det.Name() != "signature" {
		t.Errorf("Expected name 'signature', got %s", det.Name())
	}
}
