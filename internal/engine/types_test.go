package engine

import (
	"testing"
	"time"
)

func TestDetectionResultIsThreat(t *testing.T) {
	tests := []struct {
		level    string
		expected bool
	}{
		{"critical", true},
		{"high", true},
		{"medium", true},
		{"low", true},
		{"safe", false},
	}
	for _, tt := range tests {
		r := DetectionResult{ThreatLevel: tt.level}
		if got := r.IsThreat(); got != tt.expected {
			t.Errorf("IsThreat(%s) = %v, want %v", tt.level, got, tt.expected)
		}
	}
}

func TestConfidenceToThreatLevel(t *testing.T) {
	tests := []struct {
		confidence float64
		expected   string
	}{
		{0.95, "critical"},
		{0.80, "high"},
		{0.60, "medium"},
		{0.40, "low"},
		{0.10, "safe"},
	}
	for _, tt := range tests {
		if got := ConfidenceToThreatLevel(tt.confidence); got != tt.expected {
			t.Errorf("ConfidenceToThreatLevel(%f) = %s, want %s", tt.confidence, got, tt.expected)
		}
	}
}

func TestRuleHitSummary(t *testing.T) {
	hit := RuleHit{
		RuleID:      "SIG-001",
		RuleName:    "一句话木马",
		RuleType:    "signature",
		Severity:    "critical",
		MatchedLine: 1,
	}
	summary := hit.Summary()
	if summary == "" {
		t.Error("Summary should not be empty")
	}
}

func TestDetectionResultTimestamp(t *testing.T) {
	r := NewDetectionResult()
	if r.DetectedAt.IsZero() {
		t.Error("DetectedAt should be set")
	}
	if time.Since(r.DetectedAt) > time.Second {
		t.Error("DetectedAt should be recent")
	}
}

func TestRuleIsEnabled(t *testing.T) {
	// Default enabled
	r1 := Rule{ID: "R1"}
	if !r1.IsEnabled() {
		t.Error("Rule should be enabled by default")
	}

	// Explicitly disabled
	disabled := false
	r2 := Rule{ID: "R2", Enabled: &disabled}
	if r2.IsEnabled() {
		t.Error("Rule should be disabled when set to false")
	}

	// Explicitly enabled
	enabled := true
	r3 := Rule{ID: "R3", Enabled: &enabled}
	if !r3.IsEnabled() {
		t.Error("Rule should be enabled when set to true")
	}
}

func TestRuleDefaultWeight(t *testing.T) {
	r1 := Rule{ID: "R1", Weight: 0.8}
	if got := r1.DefaultWeight(0.5); got != 0.8 {
		t.Errorf("DefaultWeight() = %f, want %f", got, 0.8)
	}

	r2 := Rule{ID: "R2"}
	if got := r2.DefaultWeight(0.5); got != 0.5 {
		t.Errorf("DefaultWeight() = %f, want %f", got, 0.5)
	}
}
