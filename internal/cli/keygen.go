package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
)

func newKeygenCmd() *cobra.Command {
	var (
		outPath string
		force   bool
		domain  string
	)

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a local Ed25519 signing keypair",
		Long: `Generate a new Ed25519 identity keypair for signing SAL manifests.

By default, the private key is written to ~/.sal/identity.key with 0600
permissions and the public key is written to ~/.sal/identity.pub.
Existing keys are never overwritten unless --force is specified.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			privPath, pubPath, err := crypto.ResolveKeyPaths(outPath)
			if err != nil {
				return err
			}

			kp, err := crypto.GenerateAndSave(privPath, pubPath, force)
			if err != nil {
				return err
			}

			pubB64 := crypto.PublicKeyBase64(kp.PublicKey)
			snippet := crypto.WellKnownSnippet(pubB64)
			displayDomain := domain
			if displayDomain == "" {
				displayDomain = "<your-domain>"
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Generated Ed25519 keypair:\n")
			fmt.Fprintf(out, "  Private key: %s (0600)\n", kp.PrivateKeyPath)
			fmt.Fprintf(out, "  Public key:  %s\n\n", kp.PublicKeyPath)
			fmt.Fprintf(out, "Base64 public key:\n  %s\n\n", pubB64)
			fmt.Fprintf(out, "Publish the following record at https://%s/.well-known/sal.txt:\n", displayDomain)
			fmt.Fprintf(out, "  %s\n", snippet)
			return nil
		},
	}

	cmd.Flags().StringVar(&outPath, "out", "", "Output path or directory for key files (default: ~/.sal/)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing key files if present")
	cmd.Flags().StringVar(&domain, "domain", "", "Domain name to display in the /.well-known/sal.txt instructions")

	return cmd
}
