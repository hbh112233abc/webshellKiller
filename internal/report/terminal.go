package report

import (
	"fmt"
	"strings"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
)

func ToTerminal(results []engine.DetectionResult) string {
	if len(results) == 0 {
		return "No threats found. All scanned files are clean.\n"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Found %d threat(s):\n\n", len(results)))

	for _, r := range results {
		level := strings.ToUpper(r.ThreatLevel)
		sb.WriteString(fmt.Sprintf("[%s] %s (confidence: %.2f)\n", level, r.FilePath, r.Confidence))
		for _, hit := range r.Rules {
			sb.WriteString(fmt.Sprintf("  - %s (line %d): %s\n", hit.RuleName, hit.MatchedLine, hit.MatchedCode))
		}
		sb.WriteString("\n")
	}

	return sb.String()
}

func FormatSummary(results []engine.DetectionResult) string {
	counts := map[string]int{}
	for _, r := range results {
		counts[r.ThreatLevel]++
	}

	var parts []string
	for _, level := range []string{"critical", "high", "medium", "low"} {
		if c, ok := counts[level]; ok && c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, level))
		}
	}

	if len(parts) == 0 {
		return "0 threats"
	}

	return strings.Join(parts, ", ")
}
