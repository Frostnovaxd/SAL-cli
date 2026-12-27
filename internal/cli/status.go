package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
)

func newStatusCmd(globalOpts *GlobalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Fetch health and latest checkpoint from a SAL-log instance",
		Long: `Query <log-url>/healthz and <log-url>/checkpoint to verify log
availability and inspect the current origin, tree size, and root hash.`,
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

	return cmd
}
