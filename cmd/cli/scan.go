package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
	"github.com/hbh112233abc/webshellKiller/internal/report"
	"github.com/hbh112233abc/webshellKiller/internal/rules"
	"github.com/hbh112233abc/webshellKiller/internal/scanner"
	"github.com/hbh112233abc/webshellKiller/internal/whitelist"
)

var (
	scanTarget   string
	outputFormat string
	outputFile   string
)

var scanCmd = &cobra.Command{
	Use:   "scan [target]",
	Short: "Scan directory for PHP WebShells",
	Args:  cobra.ExactArgs(1),
	RunE:  runScan,
}

func init() {
	scanCmd.Flags().StringVarP(&outputFormat, "format", "f", "terminal", "output format (terminal, json)")
	scanCmd.Flags().StringVarP(&outputFile, "output", "o", "", "output file path")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	scanTarget = args[0]

	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	sigDet := engine.NewSignatureDetector()
	statDet := engine.NewStaticAnalyzer()
	entDet := engine.NewEntropyAnalyzer()

	sigRules, _ := rules.LoadRuleFiles(cfg.Rules.Signatures)
	statRules, _ := rules.LoadRuleFiles(cfg.Rules.Static)
	entRules, _ := rules.LoadRuleFiles(cfg.Rules.Entropy)

	sigDet.LoadRules(sigRules)
	statDet.LoadRules(statRules)
	entDet.LoadRules(entRules)

	sc := scanner.New([]engine.Detector{sigDet, statDet, entDet})
	sc.MaxSize = cfg.Scanner.MaxFileSize

	wl := whitelist.New()
	if err := wl.LoadFile(cfg.Whitelist.File); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to load whitelist: %v\n", err)
	}
	sc.Whitelist = wl

	cache := scanner.NewFileCache(cfg.Scanner.CacheFile)
	sc.Cache = cache

	results, err := sc.Scan(scanTarget)
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}

	cache.Save()

	if len(results) > 0 {
		switch outputFormat {
		case "json":
			rpt := report.ToJSON(scanTarget, results)
			if outputFile != "" {
				if err := rpt.Save(outputFile); err != nil {
					return fmt.Errorf("save report: %w", err)
				}
			}
			fmt.Println(rpt.String())
		default:
			fmt.Print(report.ToTerminal(results))
		}
		fmt.Printf("\nSummary: %s\n", report.FormatSummary(results))
	} else {
		fmt.Println("No threats found. All scanned files are clean.")
	}

	return nil
}
