package engine

import (
	"testing"
)

func TestAggregateSingleCriticalHit(t *testing.T) {
	hits := map[string][]RuleHit{
		"signature": {
			{RuleID: "SIG-001", RuleName: "eval", RuleType: "signature", Severity: "critical", Weight: 0.9},
		},
	}

	result := Aggregate("test.php", hits)

	if !result.IsThreat() {
		t.Error("Expected threat result")
	}
	if result.Confidence < 0.9 {
		t.Errorf("Confidence = %f, want >= 0.9", result.Confidence)
	}
	if result.ThreatLevel != ThreatCritical {
		t.Errorf("ThreatLevel = %s, want critical", result.ThreatLevel)
	}
}

func TestAggregateMultipleMediumHits(t *testing.T) {
	hits := map[string][]RuleHit{
		"signature": {
			{RuleID: "SIG-001", RuleName: "eval", RuleType: "signature", Severity: "medium", Weight: 0.5},
		},
		"static": {
			{RuleID: "STA-001", RuleName: "var var", RuleType: "static", Severity: "medium", Weight: 0.5},
		},
	}

	result := Aggregate("test.php", hits)

	// 1 - (1-0.5)*(1-0.5) = 0.75
	if result.Confidence < 0.74 || result.Confidence > 0.76 {
		t.Errorf("Confidence = %f, want ~0.75", result.Confidence)
	}
	if result.ThreatLevel != ThreatHigh {
		t.Errorf("ThreatLevel = %s, want high", result.ThreatLevel)
	}
}

func TestAggregateNoHits(t *testing.T) {
	hits := map[string][]RuleHit{}

	result := Aggregate("clean.php", hits)

	if result.IsThreat() {
		t.Error("Expected no threat for empty hits")
	}
	if result.Confidence != 0 {
		t.Errorf("Confidence = %f, want 0", result.Confidence)
	}
	if result.ThreatLevel != ThreatSafe {
		t.Errorf("ThreatLevel = %s, want safe", result.ThreatLevel)
	}
}

func TestAggregateConfidenceFormula(t *testing.T) {
	// Single hit: 1 - (1-0.9) = 0.9
	hits1 := map[string][]RuleHit{
		"sig": {{RuleID: "R1", RuleName: "r1", RuleType: "sig", Severity: "critical", Weight: 0.9}},
	}
	r1 := Aggregate("t.php", hits1)
	if r1.Confidence < 0.89 || r1.Confidence > 0.91 {
		t.Errorf("Single 0.9 weight: Confidence = %f, want ~0.9", r1.Confidence)
	}

	// Two independent 0.5: 1 - 0.5*0.5 = 0.75
	hits2 := map[string][]RuleHit{
		"sig":  {{RuleID: "R1", RuleName: "r1", RuleType: "sig", Severity: "medium", Weight: 0.5}},
		"stat": {{RuleID: "R2", RuleName: "r2", RuleType: "stat", Severity: "medium", Weight: 0.5}},
	}
	r2 := Aggregate("t.php", hits2)
	if r2.Confidence < 0.74 || r2.Confidence > 0.76 {
		t.Errorf("Two 0.5 weights: Confidence = %f, want ~0.75", r2.Confidence)
	}

	// Three 0.3: 1 - 0.7^3 = 0.657
	hits3 := map[string][]RuleHit{
		"sig":  {{RuleID: "R1", RuleName: "r1", RuleType: "sig", Severity: "low", Weight: 0.3}},
		"stat": {{RuleID: "R2", RuleName: "r2", RuleType: "stat", Severity: "low", Weight: 0.3}},
		"ent":  {{RuleID: "R3", RuleName: "r3", RuleType: "ent", Severity: "low", Weight: 0.3}},
	}
	r3 := Aggregate("t.php", hits3)
	if r3.Confidence < 0.65 || r3.Confidence > 0.67 {
		t.Errorf("Three 0.3 weights: Confidence = %f, want ~0.657", r3.Confidence)
	}
}

func TestAggregatePopulatesRules(t *testing.T) {
	hits := map[string][]RuleHit{
		"sig":  {{RuleID: "R1", RuleName: "rule1", RuleType: "sig", Severity: "high"}},
		"stat": {{RuleID: "R2", RuleName: "rule2", RuleType: "stat", Severity: "medium"}},
	}

	result := Aggregate("t.php", hits)

	if len(result.Rules) != 2 {
		t.Errorf("Expected 2 rules, got %d", len(result.Rules))
	}
	if result.FilePath != "t.php" {
		t.Errorf("FilePath = %s, want t.php", result.FilePath)
	}
}
