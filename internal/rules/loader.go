package rules

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
)

func LoadRuleFile(path string) ([]engine.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule file %s: %w", path, err)
	}

	var ruleSet RuleSet
	if err := yaml.Unmarshal(data, &ruleSet); err != nil {
		return nil, fmt.Errorf("parse rule file %s: %w", path, err)
	}

	var rules []engine.Rule
	for _, r := range ruleSet.Rules {
		if r.ID == "" {
			continue
		}
		rules = append(rules, r)
	}

	return rules, nil
}

func LoadRuleFiles(paths []string) ([]engine.Rule, error) {
	var all []engine.Rule
	for _, path := range paths {
		rules, err := LoadRuleFile(path)
		if err != nil {
			return nil, err
		}
		all = append(all, rules...)
	}
	return all, nil
}
