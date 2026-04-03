package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
	"github.com/hbh112233abc/webshellKiller/internal/rules"
	"github.com/hbh112233abc/webshellKiller/internal/scanner"
)

func setupIntegration(t *testing.T) *scanner.Scanner {
	t.Helper()

	sigDet := engine.NewSignatureDetector()
	statDet := engine.NewStaticAnalyzer()
	entDet := engine.NewEntropyAnalyzer()

	sigRules, _ := rules.LoadRuleFiles([]string{"rules/signatures.yaml"})
	statRules, _ := rules.LoadRuleFiles([]string{"rules/static.yaml"})
	entRules, _ := rules.LoadRuleFiles([]string{"rules/entropy.yaml"})

	sigDet.LoadRules(sigRules)
	statDet.LoadRules(statRules)
	entDet.LoadRules(entRules)

	sc := scanner.New([]engine.Detector{sigDet, statDet, entDet})
	sc.MaxSize = 10 * 1024 * 1024

	return sc
}

func TestIntegrationCleanFiles(t *testing.T) {
	sc := setupIntegration(t)

	results, err := sc.Scan("testdata/clean")
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	for _, r := range results {
		if r.Confidence > 0.6 {
			t.Errorf("High false positive on clean file %s: %s (confidence: %.2f)", r.FilePath, r.ThreatLevel, r.Confidence)
		}
	}
}

func TestIntegrationMaliciousOneLiner(t *testing.T) {
	sc := setupIntegration(t)

	results, err := sc.Scan("testdata/malicious/one-liner.php")
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(results) == 0 {
		t.Fatal("Expected detection of one-liner webshell")
	}

	if !results[0].IsThreat() {
		t.Errorf("Expected threat, got %s", results[0].ThreatLevel)
	}

	found := false
	for _, hit := range results[0].Rules {
		if hit.RuleID == "SIG-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected SIG-001 (eval) hit")
	}
}

func TestIntegrationMaliciousObfuscated(t *testing.T) {
	sc := setupIntegration(t)

	results, err := sc.Scan("testdata/malicious/obfuscated.php")
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(results) == 0 {
		t.Fatal("Expected detection of obfuscated webshell")
	}

	if !results[0].IsThreat() {
		t.Errorf("Expected threat, got %s", results[0].ThreatLevel)
	}
}

func TestIntegrationFullDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	os.WriteFile(filepath.Join(tmpDir, "clean.php"), []byte("<?php echo 'hello';"), 0644)
	os.WriteFile(filepath.Join(tmpDir, "evil.php"), []byte("<?php eval($_GET['x']);"), 0644)

	sc := setupIntegration(t)
	results, err := sc.Scan(tmpDir)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	found := false
	for _, r := range results {
		if r.FilePath == filepath.Join(tmpDir, "evil.php") && r.IsThreat() {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("Expected evil.php to be detected as threat")
	}
}

func TestIntegrationConfidenceScoring(t *testing.T) {
	sc := setupIntegration(t)

	results, err := sc.Scan("testdata/malicious/obfuscated.php")
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(results) == 0 {
		t.Fatal("Expected detection")
	}

	if results[0].Confidence < 0.3 {
		t.Errorf("Expected confidence >= 0.3, got %.2f", results[0].Confidence)
	}
}
