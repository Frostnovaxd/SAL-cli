package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
)

// Version is set at build time via -ldflags.
var Version = "0.1.0-dev"

// GlobalOptions holds persistent CLI options shared across subcommands.
type GlobalOptions struct {
	LogURL     string
	ConfigPath string
}

// FileConfig represents optional defaults stored in ~/.sal/config.json.
type FileConfig struct {
	LogURL  string `json:"log_url,omitempty"`
	KeyPath string `json:"key_path,omitempty"`
	Token   string `json:"token,omitempty"`
}

// NewRootCmd constructs the root `sal` Cobra command and wires all subcommands.
func NewRootCmd() *cobra.Command {
	opts := &GlobalOptions{}

	defaultLogURL := strings.TrimSpace(os.Getenv("SAL_LOG_URL"))
	if defaultLogURL == "" {
		defaultLogURL = client.DefaultLogURL
	}

	defaultConfig := ""
	if home, err := os.UserHomeDir(); err == nil {
		defaultConfig = filepath.Join(home, crypto.DefaultDirName, "config.json")
	}

	cmd := &cobra.Command{
		Use:   "sal",
		Short: "Command-line tool for the Software Authenticity Ledger (SAL)",
		Long: `sal is the official CLI for the Software Authenticity Ledger (SAL).

Use sal to manage local Ed25519 signing keys, author and validate
manifest-v0.1 declarations, sign and submit manifests to any SAL-log
instance, and inspect log checkpoints.`,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.PersistentFlags().StringVar(&opts.LogURL, "log-url", defaultLogURL, "SAL-log base URL (env: SAL_LOG_URL)")
	cmd.PersistentFlags().StringVar(&opts.ConfigPath, "config", defaultConfig, "Path to optional SAL config file")

	cmd.AddCommand(
		newKeygenCmd(),
		newInitCmd(),
		newValidateCmd(),
		newSubmitCmd(opts),
		newUpdateCmd(opts),
		newStatusCmd(opts),
	)

	return cmd
}

// Execute runs the root command.
func Execute() error {
	return NewRootCmd().Execute()
}

func loadFileConfig(path string) FileConfig {
	if strings.TrimSpace(path) == "" {
		return FileConfig{}
	}
	expanded, err := crypto.ExpandPath(path)
	if err != nil {
		return FileConfig{}
	}
	data, err := os.ReadFile(expanded)
	if err != nil {
		return FileConfig{}
	}
	var cfg FileConfig
	_ = json.Unmarshal(data, &cfg)
	return cfg
}

func resolveLogURL(cmd *cobra.Command, opts *GlobalOptions) string {
	if cmd.Flags().Changed("log-url") || cmd.InheritedFlags().Changed("log-url") || cmd.PersistentFlags().Changed("log-url") {
		return opts.LogURL
	}
	if envURL := strings.TrimSpace(os.Getenv("SAL_LOG_URL")); envURL != "" {
		return envURL
	}
	if cfg := loadFileConfig(opts.ConfigPath); strings.TrimSpace(cfg.LogURL) != "" {
		return strings.TrimSpace(cfg.LogURL)
	}
	return client.DefaultLogURL
}

func resolveSiteURL() string {
	if envURL := strings.TrimSpace(os.Getenv("SAL_SITE_URL")); envURL != "" {
		return strings.TrimRight(envURL, "/")
	}
	return client.DefaultSiteURL
}

func resolveAPIURL() string {
	if envURL := strings.TrimSpace(os.Getenv("SAL_API_URL")); envURL != "" {
		return strings.TrimRight(envURL, "/")
	}
	return client.DefaultAPIURL
}
