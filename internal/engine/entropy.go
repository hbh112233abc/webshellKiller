package engine

import (
	"math"
	"strings"
	"sync"
)

type EntropyAnalyzer struct {
	mu    sync.RWMutex
	rules []Rule
}

func NewEntropyAnalyzer() *EntropyAnalyzer {
	return &EntropyAnalyzer{}
}

func (a *EntropyAnalyzer) Name() string {
	return "entropy"
}

func (a *EntropyAnalyzer) LoadRules(rules []Rule) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, r := range rules {
		if r.Type != "entropy" || !r.IsEnabled() {
			continue
		}
		a.rules = append(a.rules, r)
	}
	return nil
}

func (a *EntropyAnalyzer) Detect(content []byte, filePath string) []RuleHit {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if len(a.rules) == 0 {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var hits []RuleHit

	for lineNum, line := range lines {
		for _, rule := range a.rules {
			if len(line) < rule.MinLength {
				continue
			}
			entropy := shannonEntropy([]byte(line))
			if entropy >= rule.Threshold {
				hits = append(hits, RuleHit{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					RuleType:    rule.Type,
					Severity:    rule.Severity,
					Description: rule.Description,
					MatchedLine: lineNum + 1,
					MatchedCode: strings.TrimSpace(line),
					Weight:      rule.DefaultWeight(severityWeight(rule.Severity)),
				})
			}
		}
	}

	return hits
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}

	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}

	length := float64(len(data))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}

	return entropy
}
