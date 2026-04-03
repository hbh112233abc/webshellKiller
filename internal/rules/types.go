package rules

import "github.com/hbh112233abc/webshellKiller/internal/engine"

type RuleSet struct {
	Rules []engine.Rule `yaml:"rules"`
}
