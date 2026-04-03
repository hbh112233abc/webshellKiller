package engine

import (
	"regexp"
	"strings"
	"sync"
)

type StaticAnalyzer struct {
	mu       sync.RWMutex
	patterns map[string]*regexp.Regexp
	rules    []Rule
}

func NewStaticAnalyzer() *StaticAnalyzer {
	return &StaticAnalyzer{
		patterns: make(map[string]*regexp.Regexp),
	}
}

func (a *StaticAnalyzer) Name() string {
	return "static"
}

func (a *StaticAnalyzer) LoadRules(rules []Rule) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, r := range rules {
		if r.Type != "static" || !r.IsEnabled() || r.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		a.patterns[r.ID] = re
		a.rules = append(a.rules, r)
	}
	return nil
}

func (a *StaticAnalyzer) Detect(content []byte, filePath string) []RuleHit {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if len(a.patterns) == 0 {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var hits []RuleHit

	for lineNum, line := range lines {
		for _, rule := range a.rules {
			re, ok := a.patterns[rule.ID]
			if !ok {
				continue
			}
			if re.MatchString(line) {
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
