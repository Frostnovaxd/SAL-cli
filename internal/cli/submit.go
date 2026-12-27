package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func newSubmitCmd(globalOpts *GlobalOptions) *cobra.Command {
	var (
		token   string
		keyPath string
	)

	defaultKey, _, _ := crypto.DefaultKeyPaths()

	cmd := &cobra.Command{
		Use:   "submit [file]",
		Short: "Canonicalize, sign, and submit a manifest to a SAL-log instance",
		Long: `Validate a SAL manifest, canonicalize it with RFC 8785 (JCS), sign the
canonical bytes with your local Ed25519 private key, and submit it to
POST <log-url>/v1/submit.

Defaults to sal-manifest.json in the current directory.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := manifest.DefaultManifestFile
			if len(args) == 1 {
				path = args[0]
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}

			// 1. Validate manifest against embedded schema.
			if err := manifest.Validate(raw); err != nil {
				var ve *manifest.ValidationErrors
				if errors.As(err, &ve) {
					errOut := cmd.ErrOrStderr()
					fmt.Fprintf(errOut, "Validation failed for %s:\n", path)
					for _, fe := range ve.Errors {
						fmt.Fprintf(errOut, "  - %s\n", fe.String())
					}
					return errors.New("manifest schema validation failed")
				}
				return err
			}

			// 2. Canonicalize using RFC 8785 (JCS).
			canonical, err := manifest.Canonicalize(raw)
			if err != nil {
				return err
			}

			// 3. Load private key and sign canonical bytes.
			resolvedKey := keyPath
			if !cmd.Flags().Changed("key") {
				if cfg := loadFileConfig(globalOpts.ConfigPath); strings.TrimSpace(cfg.KeyPath) != "" {
					resolvedKey = strings.TrimSpace(cfg.KeyPath)
				}
			}
			priv, err := crypto.LoadPrivateKey(resolvedKey)
			if err != nil {
				return fmt.Errorf("load signing key: %w", err)
			}
			signature := crypto.Sign(priv, canonical)

			// 4. POST <log-url>/v1/submit.
			resolvedToken := token
			if !cmd.Flags().Changed("token") {
				if envTok := strings.TrimSpace(os.Getenv("SAL_AUTH_TOKEN")); envTok != "" {
					resolvedToken = envTok
				} else if cfg := loadFileConfig(globalOpts.ConfigPath); strings.TrimSpace(cfg.Token) != "" {
					resolvedToken = strings.TrimSpace(cfg.Token)
				}
			}
			logURL := resolveLogURL(cmd, globalOpts)
			logClient := client.New(logURL, resolvedToken)

			resp, err := logClient.Submit(cmd.Context(), canonical, signature)
			if err != nil {
				return err
			}

			// 5. Print log receipt details.
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Manifest submitted successfully:\n")
			fmt.Fprintf(out, "  leaf_index:      %d\n", resp.LeafIndex)
			fmt.Fprintf(out, "  received_at_utc: %s\n", resp.ReceivedAtUTC)
			fmt.Fprintf(out, "  checkpoint_url:  %s\n", resp.CheckpointURL)
			return nil
		},
	}

	cmd.Flags().StringVar(&token, "token", strings.TrimSpace(os.Getenv("SAL_AUTH_TOKEN")), "Bearer auth token (env: SAL_AUTH_TOKEN)")
	cmd.Flags().StringVar(&keyPath, "key", defaultKey, "Path to Ed25519 private key")

	return cmd
}
