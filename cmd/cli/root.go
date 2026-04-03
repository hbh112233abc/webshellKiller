package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/hbh112233abc/webshellKiller/internal/config"
)

var (
	version = "dev"
	cfgFile string
)

var rootCmd = &cobra.Command{
	Use:   "webshellKiller",
	Short: "PHP WebShell detection and monitoring tool",
	Long:  "WebShellKiller is a PHP WebShell scanner and real-time monitor using signature, static analysis, entropy, and AST detection engines.",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file (default: auto-detect)")
	rootCmd.Version = version
}

func loadConfig() (*config.Config, error) {
	if cfgFile != "" {
		return config.LoadConfig(cfgFile)
	}
	return config.DefaultConfig(), nil
}
