package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func newValidateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate [file]",
		Short: "Validate a manifest file against manifest-v0.1.schema.json",
		Long: `Validate a local SAL manifest JSON file against the embedded
manifest-v0.1.schema.json specification.

Defaults to sal-manifest.json in the current directory. On success,
prints the RFC 8785 (JCS) canonicalized SHA-256 digest.`,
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

			if err := manifest.Validate(raw); err != nil {
				var ve *manifest.ValidationErrors
				if errors.As(err, &ve) {
					errOut := cmd.ErrOrStderr()
					fmt.Fprintf(errOut, "Validation failed for %s (%d error(s)):\n", path, len(ve.Errors))
					for _, fe := range ve.Errors {
						fmt.Fprintf(errOut, "  - %s\n", fe.String())
					}
					return errors.New("manifest schema validation failed")
				}
				return err
			}

			canonical, err := manifest.Canonicalize(raw)
			if err != nil {
				return err
			}
			digest := manifest.DigestSHA256(canonical)

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Valid manifest (%s): %s\n", manifest.SchemaVersion, path)
			fmt.Fprintf(out, "Canonical SHA-256: %s\n", digest)
			return nil
		},
	}

	return cmd
}
