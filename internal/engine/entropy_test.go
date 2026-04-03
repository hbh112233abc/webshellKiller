package engine

import (
	"math"
	"testing"
)

func TestEntropyAnalyzerDetect(t *testing.T) {
	ana := NewEntropyAnalyzer()
	rules := []Rule{
		{ID: "ENT-001", Name: "High entropy", Type: "entropy", Severity: "medium", Threshold: 4.0, MinLength: 20, Description: "test"},
	}
	ana.LoadRules(rules)

	content := []byte("<?php\n$a = 'a3f7b2c9d1e4f8a0b5c6d7e8f9a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8';\n")
	hits := ana.Detect(content, "test.php")

	if len(hits) == 0 {
		t.Error("Expected at least 1 hit for high entropy string")
	}
}

func TestEntropyAnalyzerNoFalsePositives(t *testing.T) {
	ana := NewEntropyAnalyzer()
	rules := []Rule{
		{ID: "ENT-001", Name: "High entropy", Type: "entropy", Severity: "medium", Threshold: 4.5, MinLength: 20, Description: "test"},
	}
	ana.LoadRules(rules)

	content := []byte("<?php\n$name = 'hello world';\n")
	hits := ana.Detect(content, "clean.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits for normal text, got %d", len(hits))
	}
}

func TestEntropyAnalyzerBelowMinLength(t *testing.T) {
	ana := NewEntropyAnalyzer()
	rules := []Rule{
		{ID: "ENT-001", Name: "High entropy", Type: "entropy", Severity: "medium", Threshold: 4.5, MinLength: 50, Description: "test"},
	}
	ana.LoadRules(rules)

	content := []byte("$a = 'a3f7b2c9';\n")
	hits := ana.Detect(content, "test.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits (below min_length), got %d", len(hits))
	}
}

func TestEntropyAnalyzerName(t *testing.T) {
	ana := NewEntropyAnalyzer()
	if ana.Name() != "entropy" {
		t.Errorf("Expected name 'entropy', got %s", ana.Name())
	}
}

func TestEntropyAnalyzerDisabledRules(t *testing.T) {
	ana := NewEntropyAnalyzer()
	disabled := false
	rules := []Rule{
		{ID: "ENT-001", Name: "High entropy", Type: "entropy", Severity: "medium", Threshold: 4.5, MinLength: 10, Description: "test", Enabled: &disabled},
	}
	ana.LoadRules(rules)

	content := []byte("$a = 'a3f7b2c9d1e4f8a0b5c6d7e8f9a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8';\n")
	hits := ana.Detect(content, "test.php")

	if len(hits) != 0 {
		t.Errorf("Expected 0 hits (disabled), got %d", len(hits))
	}
}

func TestShannonEntropy(t *testing.T) {
	uniform := []byte("abcd")
	entropy := shannonEntropy(uniform)
	if math.Abs(entropy-2.0) > 0.01 {
		t.Errorf("ShannonEntropy(uniform 4 chars) = %f, want ~2.0", entropy)
	}

	same := []byte("aaaa")
	entropy = shannonEntropy(same)
	if entropy != 0 {
		t.Errorf("ShannonEntropy(same chars) = %f, want 0", entropy)
	}

	entropy = shannonEntropy([]byte{})
	if entropy != 0 {
		t.Errorf("ShannonEntropy(empty) = %f, want 0", entropy)
	}
}
