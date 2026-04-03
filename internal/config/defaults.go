package config

const (
	defaultConcurrency = 4
	defaultMaxFileSize = 10 * 1024 * 1024
	defaultWhitelist   = "whitelist.json"
	defaultCacheFile   = "cache.db"
)

var defaultExtensions = []string{".php", ".php3", ".php4", ".php5", ".phtml", ".inc"}
var defaultExcludeDirs = []string{"vendor", ".git", "node_modules", ".svn"}
var defaultRuleFiles = struct {
	Signatures []string
	Static     []string
	Entropy    []string
	AST        []string
}{
	Signatures: []string{"rules/signatures.yaml"},
	Static:     []string{"rules/static.yaml"},
	Entropy:    []string{"rules/entropy.yaml"},
	AST:        []string{"rules/ast.yaml"},
}
