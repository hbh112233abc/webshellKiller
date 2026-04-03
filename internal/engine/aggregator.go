package engine

func severityWeight(severity string) float64 {
	switch severity {
	case ThreatCritical:
		return 0.9
	case ThreatHigh:
		return 0.7
	case ThreatMedium:
		return 0.5
	case ThreatLow:
		return 0.3
	default:
		return 0.1
	}
}

func Aggregate(filePath string, allHits map[string][]RuleHit) DetectionResult {
	result := NewDetectionResult()
	result.FilePath = filePath

	if len(allHits) == 0 {
		result.ThreatLevel = ThreatSafe
		result.Confidence = 0
		return result
	}

	var allRules []RuleHit
	confidence := 1.0

	for _, hits := range allHits {
		for _, hit := range hits {
			allRules = append(allRules, hit)
			w := hit.Weight
			if w <= 0 {
				w = severityWeight(hit.Severity)
			}
			confidence *= (1 - w)
		}
	}

	confidence = 1 - confidence
	result.Confidence = confidence
	result.ThreatLevel = ConfidenceToThreatLevel(confidence)
	result.Rules = allRules

	return result
}
