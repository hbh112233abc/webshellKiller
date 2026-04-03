package engine

import (
	"regexp"
	"strings"
	"sync"
)

type SignatureDetector struct {
	mu       sync.RWMutex
	patterns map[string]*regexp.Regexp
	rules    []Rule
}

func NewSignatureDetector() *SignatureDetector {
	return &SignatureDetector{
		patterns: make(map[string]*regexp.Regexp),
	}
}

func (d *SignatureDetector) Name() string {
	return "signature"
}

func (d *SignatureDetector) LoadRules(rules []Rule) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, r := range rules {
		if r.Type != "signature" || !r.IsEnabled() || r.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		d.patterns[r.ID] = re
		d.rules = append(d.rules, r)
	}
	return nil
}

func (d *SignatureDetector) Detect(content []byte, filePath string) []RuleHit {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if len(d.patterns) == 0 {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var hits []RuleHit

	for lineNum, line := range lines {
		for _, rule := range d.rules {
			re, ok := d.patterns[rule.ID]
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
