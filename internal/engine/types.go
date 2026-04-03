package engine

import "time"

// Threat levels
const (
	ThreatCritical = "critical"
	ThreatHigh     = "high"
	ThreatMedium   = "medium"
	ThreatLow      = "low"
	ThreatSafe     = "safe"
)

// DetectionResult represents the result of scanning a single file
type DetectionResult struct {
	FilePath    string    `json:"file_path"`
	ThreatLevel string    `json:"threat_level"`
	Confidence  float64   `json:"confidence"`
	Rules       []RuleHit `json:"rules,omitempty"`
	Summary     string    `json:"summary"`
	DetectedAt  time.Time `json:"detected_at"`
}

// IsThreat returns true if the result indicates any threat level
func (r DetectionResult) IsThreat() bool {
	return r.ThreatLevel != ThreatSafe
}

// NewDetectionResult creates a DetectionResult with current timestamp
func NewDetectionResult() DetectionResult {
	return DetectionResult{
		DetectedAt: time.Now(),
	}
}

// RuleHit represents a single rule match
type RuleHit struct {
	RuleID      string  `json:"rule_id"`
	RuleName    string  `json:"rule_name"`
	RuleType    string  `json:"rule_type"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	MatchedLine int     `json:"matched_line"`
	MatchedCode string  `json:"matched_code"`
	Weight      float64 `json:"weight,omitempty"`
}

// Summary returns a human-readable summary of the rule hit
func (h RuleHit) Summary() string {
	if h.MatchedLine > 0 {
		return h.RuleName + " (line " + itoa(h.MatchedLine) + ")"
	}
	return h.RuleName
}

// Simple int to string conversion
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var buf [20]byte
	j := len(buf)
	for i > 0 {
		j--
		buf[j] = byte(i%10) + '0'
		i /= 10
	}
	if neg {
		j--
		buf[j] = '-'
	}
	return string(buf[j:])
}

// ConfidenceToThreatLevel converts a confidence score to a threat level
func ConfidenceToThreatLevel(confidence float64) string {
	switch {
	case confidence >= 0.9:
		return ThreatCritical
	case confidence >= 0.7:
		return ThreatHigh
	case confidence >= 0.5:
		return ThreatMedium
	case confidence >= 0.3:
		return ThreatLow
	default:
		return ThreatSafe
	}
}

// Detector interface - all detection engines implement this
type Detector interface {
	Name() string
	Detect(content []byte, filePath string) []RuleHit
	LoadRules(rules []Rule) error
}

// Rule represents a detection rule loaded from YAML
type Rule struct {
	ID          string  `yaml:"id"`
	Name        string  `yaml:"name"`
	Type        string  `yaml:"type"`
	Severity    string  `yaml:"severity"`
	Pattern     string  `yaml:"pattern,omitempty"`
	Threshold   float64 `yaml:"threshold,omitempty"`
	MinLength   int     `yaml:"min_length,omitempty"`
	Description string  `yaml:"description"`
	Weight      float64 `yaml:"weight,omitempty"`
	Enabled     *bool   `yaml:"enabled,omitempty"`
}

// IsEnabled returns whether the rule is enabled (default true)
func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// DefaultWeight returns the rule's weight or the detector's default
func (r Rule) DefaultWeight(fallback float64) float64 {
	if r.Weight > 0 {
		return r.Weight
	}
	return fallback
}
