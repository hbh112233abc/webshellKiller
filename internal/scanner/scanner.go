package scanner

import (
	"sync"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
)

type WhitelistChecker interface {
	Check(path string) bool
}

type CacheChecker interface {
	IsUnchanged(path string) bool
}

type Scanner struct {
	Detectors []engine.Detector
	Whitelist WhitelistChecker
	Cache     CacheChecker
	MaxSize   int64
}

func New(detectors []engine.Detector) *Scanner {
	return &Scanner{
		Detectors: detectors,
	}
}

func (s *Scanner) Scan(target string) ([]engine.DetectionResult, error) {
	var mu sync.Mutex
	var results []engine.DetectionResult

	extensions := []string{".php", ".php3", ".php4", ".php5", ".phtml", ".inc"}
	excludeDirs := []string{"vendor", ".git", "node_modules", ".svn"}

	handler := func(filePath string, content []byte) {
		if s.Whitelist != nil && s.Whitelist.Check(filePath) {
			return
		}
		if s.Cache != nil && s.Cache.IsUnchanged(filePath) {
			return
		}

		allHits := make(map[string][]engine.RuleHit)
		for _, det := range s.Detectors {
			hits := det.Detect(content, filePath)
			if len(hits) > 0 {
				allHits[det.Name()] = hits
			}
		}

		if len(allHits) > 0 {
			result := engine.Aggregate(filePath, allHits)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}
	}

	err := Walk(target, extensions, excludeDirs, s.MaxSize, 4, handler)
	if err != nil {
		return nil, err
	}

	return results, nil
}
