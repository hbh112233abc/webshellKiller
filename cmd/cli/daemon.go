package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/hbh112233abc/webshellKiller/internal/engine"
	"github.com/hbh112233abc/webshellKiller/internal/report"
	"github.com/hbh112233abc/webshellKiller/internal/rules"
	"github.com/hbh112233abc/webshellKiller/internal/scanner"
	"github.com/hbh112233abc/webshellKiller/internal/watcher"
	"github.com/hbh112233abc/webshellKiller/internal/whitelist"
)

var (
	daemonTarget string
)

var daemonCmd = &cobra.Command{
	Use:   "daemon [target]",
	Short: "Start real-time monitoring mode",
	Args:  cobra.ExactArgs(1),
	RunE:  runDaemon,
}

func init() {
	rootCmd.AddCommand(daemonCmd)
}

func runDaemon(cmd *cobra.Command, args []string) error {
	daemonTarget = args[0]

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
	wl.LoadFile(cfg.Whitelist.File)
	sc.Whitelist = wl

	cache := scanner.NewFileCache(cfg.Scanner.CacheFile)
	sc.Cache = cache

	handler := func(event watcher.FileEvent) {
		fmt.Printf("[%s] %s\n", event.Type, event.FilePath)

		content, err := scanner.ReadFile(event.FilePath, sc.MaxSize)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  Error reading file: %v\n", err)
			return
		}

		allHits := make(map[string][]engine.RuleHit)
		for _, det := range sc.Detectors {
			hits := det.Detect(content, event.FilePath)
			if len(hits) > 0 {
				allHits[det.Name()] = hits
			}
		}

		if len(allHits) > 0 {
			result := engine.Aggregate(event.FilePath, allHits)
			fmt.Print(report.ToTerminal([]engine.DetectionResult{result}))
		} else {
			fmt.Println("  Clean")
		}

		if info, err := os.Stat(event.FilePath); err == nil {
			cache.Update(event.FilePath, info)
		}
		cache.Save()
	}

	fw, err := watcher.New(cfg.Scanner.Extensions, cfg.Scanner.ExcludeDirs, 500, handler)
	if err != nil {
		return fmt.Errorf("create watcher: %w", err)
	}

	if err := fw.Watch(daemonTarget); err != nil {
		return fmt.Errorf("watch: %w", err)
	}

	fw.Start()

	fmt.Printf("Monitoring: %s (Ctrl+C to stop)\n", daemonTarget)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nShutting down...")
	fw.Stop()
	cache.Save()

	return nil
}
