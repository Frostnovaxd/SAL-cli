package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func newUpdateCmd(globalOpts *GlobalOptions) *cobra.Command {
	var (
		canonicalURLs []string
		homepageURL   string
		repositoryURL string
		version       string
		license       string
		keyPath       string
		token         string
		dryRun        bool
	)

	defaultKey, _, _ := crypto.DefaultKeyPaths()

	cmd := &cobra.Command{
		Use:   "update <leaf_index>",
		Short: "Submit an append-only METADATA_UPDATE event for an existing SUBMISSION leaf",
		Long: `Build, validate, canonicalize (RFC 8785), sign, and submit a METADATA_UPDATE
event (v0.1.2) targeting an existing SUBMISSION leaf in a SAL-log instance.

Only mutable public project fields (canonical_urls, homepage_url,
repository_url, version, license) can be updated. The signing key MUST match
the Ed25519 public key of the target SUBMISSION.

Use --dry-run to print the validated, canonicalized JSON payload without
submitting to the log.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			leafIndex, err := strconv.ParseInt(strings.TrimSpace(args[0]), 10, 64)
			if err != nil || leafIndex < 0 {
				return fmt.Errorf("invalid leaf_index %q: must be a non-negative integer", args[0])
			}

			updatedProject := &manifest.UpdatedProject{
				Version:       strings.TrimSpace(version),
				HomepageURL:   strings.TrimSpace(homepageURL),
				RepositoryURL: strings.TrimSpace(repositoryURL),
				License:       strings.TrimSpace(license),
			}
			for _, u := range canonicalURLs {
				if trimmed := strings.TrimSpace(u); trimmed != "" {
					updatedProject.CanonicalURLs = append(updatedProject.CanonicalURLs, trimmed)
				}
			}

			if updatedProject.Version == "" &&
				updatedProject.HomepageURL == "" &&
				updatedProject.RepositoryURL == "" &&
				updatedProject.License == "" &&
				len(updatedProject.CanonicalURLs) == 0 {
				return errors.New("at least one update flag (--canonical-url, --homepage-url, --repository-url, --version, or --license) is required")
			}

			// Load Ed25519 private key and derive public key.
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
			pub, ok := priv.Public().(ed25519.PublicKey)
			if !ok {
				return errors.New("failed to derive Ed25519 public key from signing key")
			}

			payload := manifest.MetadataUpdateEvent{
				SpecVersion:     manifest.MetadataUpdateSpecVersion,
				EventType:       manifest.EventTypeMetadataUpdate,
				TargetLeafIndex: leafIndex,
				UpdatedProject:  updatedProject,
				Signer: manifest.Signer{
					KeyAlgorithm: "ed25519",
					PublicKey:    crypto.PublicKeyBase64(pub),
				},
			}

			raw, err := json.Marshal(payload)
			if err != nil {
				return fmt.Errorf("marshal METADATA_UPDATE payload: %w", err)
			}

			// Validate locally against embedded events-v0.1.schema.json.
			if err := manifest.ValidateEvent(raw); err != nil {
				var ve *manifest.ValidationErrors
				if errors.As(err, &ve) {
					errOut := cmd.ErrOrStderr()
					fmt.Fprintf(errOut, "Validation failed for METADATA_UPDATE payload (%d error(s)):\n", len(ve.Errors))
					for _, fe := range ve.Errors {
						fmt.Fprintf(errOut, "  - %s\n", fe.String())
					}
					return errors.New("event schema validation failed")
				}
				return err
			}

			// Canonicalize via RFC 8785 (JCS).
			canonical, err := manifest.Canonicalize(raw)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if dryRun {
				fmt.Fprintln(out, string(canonical))
				return nil
			}

			// Sign canonical bytes with Ed25519.
			signature := crypto.Sign(priv, canonical)

			// POST <log-url>/v1/submit.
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

			fmt.Fprintf(out, "Metadata update submitted successfully:\n")
			fmt.Fprintf(out, "  target_leaf_index: %d\n", leafIndex)
			fmt.Fprintf(out, "  leaf_index:        %d\n", resp.LeafIndex)
			fmt.Fprintf(out, "  received_at_utc:   %s\n", resp.ReceivedAtUTC)
			fmt.Fprintf(out, "  checkpoint_url:    %s\n", resp.CheckpointURL)
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&canonicalURLs, "canonical-url", nil, "Updated official public URL (repeatable)")
	cmd.Flags().StringVar(&homepageURL, "homepage-url", "", "Updated primary public homepage URL")
	cmd.Flags().StringVar(&repositoryURL, "repository-url", "", "Updated public source repository URL")
	cmd.Flags().StringVar(&version, "version", "", "Updated release or version string")
	cmd.Flags().StringVar(&license, "license", "", "Updated SPDX license expression")
	cmd.Flags().StringVar(&keyPath, "key", defaultKey, "Path to Ed25519 private key")
	cmd.Flags().StringVar(&token, "token", strings.TrimSpace(os.Getenv("SAL_AUTH_TOKEN")), "Bearer auth token (env: SAL_AUTH_TOKEN)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the validated, canonicalized JSON payload without submitting")

	return cmd
}
