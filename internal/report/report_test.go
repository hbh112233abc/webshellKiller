package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
)

func TestToJSON(t *testing.T) {
	results := []engine.DetectionResult{
		{FilePath: "test.php", ThreatLevel: "high", Confidence: 0.8},
	}

	report := ToJSON("/target", results)

	if report.Target != "/target" {
		t.Errorf("Target = %s, want /target", report.Target)
	}
	if report.ThreatCount != 1 {
		t.Errorf("ThreatCount = %d, want 1", report.ThreatCount)
	}
}

func TestJSONReportSave(t *testing.T) {
	results := []engine.DetectionResult{
		{FilePath: "test.php", ThreatLevel: "high", Confidence: 0.8},
	}

	report := ToJSON("/target", results)
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "report.json")

	if err := report.Save(path); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	if !strings.Contains(string(data), "test.php") {
		t.Error("Saved JSON should contain test.php")
	}
}

func TestToTerminalWithThreats(t *testing.T) {
	results := []engine.DetectionResult{
		{
			FilePath:    "malicious.php",
			ThreatLevel: "critical",
			Confidence:  0.95,
			Rules: []engine.RuleHit{
				{RuleName: "eval", MatchedLine: 1, MatchedCode: "eval('x');"},
			},
		},
	}

	output := ToTerminal(results)

	if !strings.Contains(output, "CRITICAL") {
		t.Error("Output should contain CRITICAL level")
	}
	if !strings.Contains(output, "malicious.php") {
		t.Error("Output should contain file path")
	}
	if !strings.Contains(output, "eval") {
		t.Error("Output should contain rule name")
	}
}

func TestToTerminalNoThreats(t *testing.T) {
	output := ToTerminal(nil)

	if !strings.Contains(output, "No threats") {
		t.Errorf("Expected 'No threats' message, got: %s", output)
	}
}

func TestFormatSummary(t *testing.T) {
	results := []engine.DetectionResult{
		{ThreatLevel: "critical"},
		{ThreatLevel: "critical"},
		{ThreatLevel: "high"},
	}

	summary := FormatSummary(results)

	if !strings.Contains(summary, "2 critical") {
		t.Errorf("Summary should contain '2 critical', got: %s", summary)
	}
	if !strings.Contains(summary, "1 high") {
		t.Errorf("Summary should contain '1 high', got: %s", summary)
	}
}

func TestFormatSummaryEmpty(t *testing.T) {
	summary := FormatSummary(nil)

	if summary != "0 threats" {
		t.Errorf("Expected '0 threats', got: %s", summary)
	}
}

func TestJSONReportTimestamp(t *testing.T) {
	before := time.Now()
	report := ToJSON("/target", nil)
	after := time.Now()

	if report.ScanTime.Before(before) || report.ScanTime.After(after) {
		t.Error("ScanTime should be current")
	}
}
