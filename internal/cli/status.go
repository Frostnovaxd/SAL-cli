package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
)

func newStatusCmd(globalOpts *GlobalOptions) *cobra.Command {
	var expectedOrigin string

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Fetch health and latest checkpoint from a SAL-log instance",
		Long: `Query <log-url>/healthz and <log-url>/checkpoint to verify log
availability and inspect the current origin, tree size, and root hash.

Checkpoint origin is decoupled from the serving hostname (for example,
the public log at https://sal-log.arflabs.dev uses origin "arflabs.dev/sal/v1").
Pass --origin (or set SAL_LOG_ORIGIN) to verify the returned checkpoint origin.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			logURL := resolveLogURL(cmd, globalOpts)
			logClient := client.New(logURL, "")

			health, err := logClient.Healthz(cmd.Context())
			if err != nil {
				return err
			}

			cp, err := logClient.Checkpoint(cmd.Context())
			if err != nil {
				return err
			}

			originToCheck := strings.TrimSpace(expectedOrigin)
			if !cmd.Flags().Changed("origin") && originToCheck == "" {
				originToCheck = strings.TrimSpace(os.Getenv("SAL_LOG_ORIGIN"))
			}
			if originToCheck != "" && cp.Origin != originToCheck {
				return fmt.Errorf("checkpoint origin mismatch: got %q, want %q", cp.Origin, originToCheck)
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "SAL-log Status (%s)\n", logURL)
			fmt.Fprintf(out, "  Health:    %s (HTTP %d)\n", health.Status, health.HTTPStatus)
			fmt.Fprintf(out, "  Origin:    %s\n", cp.Origin)
			fmt.Fprintf(out, "  Tree Size: %d\n", cp.TreeSize)
			fmt.Fprintf(out, "  Root Hash: %s\n", cp.RootHash)
			if cp.Signature != "" {
				fmt.Fprintf(out, "  Signature: %s\n", cp.Signature)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&expectedOrigin, "origin", strings.TrimSpace(os.Getenv("SAL_LOG_ORIGIN")), "Expected checkpoint origin to verify (env: SAL_LOG_ORIGIN, e.g. arflabs.dev/sal/v1)")

	return cmd
}
