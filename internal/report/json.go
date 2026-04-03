package report

import (
	"encoding/json"
	"os"
	"time"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
)

type JSONReport struct {
	ScanTime    time.Time                `json:"scan_time"`
	Target      string                   `json:"target"`
	TotalFiles  int                      `json:"total_files"`
	ThreatCount int                      `json:"threat_count"`
	Results     []engine.DetectionResult `json:"results"`
}

func ToJSON(target string, results []engine.DetectionResult) *JSONReport {
	return &JSONReport{
		ScanTime:    time.Now(),
		Target:      target,
		TotalFiles:  len(results),
		ThreatCount: len(results),
		Results:     results,
	}
}

func (r *JSONReport) Save(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func (r *JSONReport) String() string {
	data, _ := json.MarshalIndent(r, "", "  ")
	return string(data)
}
