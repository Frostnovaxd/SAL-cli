package cli

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Frostnovaxd/SAL-cli/internal/ai"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func newInitCmd() *cobra.Command {
	var (
		useAI   bool
		outFile string
		force   bool
		keyPath string
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create a manifest-v0.1 file for the current repository",
		Long: `Scan the current directory and generate a sal-manifest.json file.

Automatically detects git HEAD commit SHA, SPDX license identifier, and
primary programming languages from local project metadata.

In manual mode (default), sal prompts interactively for domain selection,
domain profile, publisher info, and verifiable claims.

In AI-assisted mode (--ai), sal reads only local README and top-level
metadata files (never uploading source trees) and uses your own LLM API
key via SAL_AI_API_KEY (plus optional SAL_AI_BASE_URL and SAL_AI_MODEL).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !force {
				if _, err := os.Stat(outFile); err == nil {
					return fmt.Errorf("%s already exists (pass --force to overwrite)", outFile)
				}
			}

			out := cmd.OutOrStdout()
			repo, err := manifest.ScanRepo(".")
			if err != nil {
				return fmt.Errorf("scan repository: %w", err)
			}

			taxonomy, err := manifest.LoadTaxonomy()
			if err != nil {
				return err
			}

			pubKey := detectLocalPublicKey(keyPath)

			var m *manifest.Manifest
			if useAI {
				fmt.Fprintln(out, "Scanning local README and top-level metadata files...")
				cfg := ai.ConfigFromEnv()
				m, err = ai.Autofill(cmd.Context(), cfg, repo, taxonomy)
				if err != nil {
					return fmt.Errorf("AI autofill failed: %w", err)
				}
				mergeDetectedFields(m, repo, pubKey)
			} else {
				m, err = runInteractiveInit(cmd.InOrStdin(), out, repo, taxonomy, pubKey)
				if err != nil {
					return err
				}
			}

			encoded, err := json.MarshalIndent(m, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal manifest: %w", err)
			}
			encoded = append(encoded, '\n')

			if err := os.WriteFile(outFile, encoded, 0o644); err != nil {
				return fmt.Errorf("write %s: %w", outFile, err)
			}

			fmt.Fprintf(out, "\nWrote %s\n", outFile)
			if err := manifest.Validate(encoded); err != nil {
				fmt.Fprintf(out, "Note: %s needs edits before submission:\n%s\n", outFile, err)
			} else {
				fmt.Fprintf(out, "Schema check passed.\n")
			}

			if useAI {
				fmt.Fprintf(out, "\nReminder: Review and edit %s carefully before running `sal submit`.\n", outFile)
				fmt.Fprintln(out, "Verify publisher.domain, publisher.public_key, and every claim against your codebase.")
			}

			return nil
		},
	}

	cmd.Flags().BoolVar(&useAI, "ai", false, "Use a BYOK LLM (SAL_AI_API_KEY) to draft sal-manifest.json from README and metadata")
	cmd.Flags().StringVar(&outFile, "out", manifest.DefaultManifestFile, "Output manifest file path")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing manifest file if present")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to Ed25519 private key to auto-fill publisher.public_key (default: ~/.sal/identity.key)")

	return cmd
}

func detectLocalPublicKey(keyPath string) string {
	path := keyPath
	if path == "" {
		var err error
		path, _, err = crypto.DefaultKeyPaths()
		if err != nil {
			return ""
		}
	}
	priv, err := crypto.LoadPrivateKey(path)
	if err != nil {
		return ""
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return ""
	}
	return crypto.PublicKeyBase64(pub)
}

func mergeDetectedFields(m *manifest.Manifest, repo *manifest.RepoInfo, pubKey string) {
	m.SchemaVersion = manifest.SchemaVersion
	if m.Project.Name == "" {
		m.Project.Name = repo.ProjectName
	}
	if m.Project.License == "" {
		m.Project.License = repo.License
	}
	if len(m.Project.PrimaryLanguages) == 0 {
		m.Project.PrimaryLanguages = repo.PrimaryLanguages
	}
	if m.Project.RepositoryURL == "" && repo.RepositoryURL != "" {
		m.Project.RepositoryURL = repo.RepositoryURL
	}
	if m.Project.DomainProfile != "general_software" && m.Project.DomainProfile != "game" {
		m.Project.DomainProfile = "general_software"
	}

	if pubKey != "" {
		m.Publisher.PublicKey = pubKey
	} else if m.Publisher.PublicKey == "" {
		m.Publisher.PublicKey = "REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY_FROM_SAL_KEYGEN"
	}
	if m.Publisher.Domain == "" {
		m.Publisher.Domain = "example.com"
	}

	if repo.GitCommitSHA != "" {
		m.ArtifactProof.Type = "git_commit"
		m.ArtifactProof.Value = repo.GitCommitSHA
	} else if m.ArtifactProof.Type == "" {
		m.ArtifactProof.Type = "git_commit"
		m.ArtifactProof.Value = "0000000000000000000000000000000000000000"
	}
	if m.ArtifactProof.RepositoryURL == "" && repo.RepositoryURL != "" {
		m.ArtifactProof.RepositoryURL = repo.RepositoryURL
	}

	m.CreatedAtUTC = time.Now().UTC().Format(time.RFC3339)
}

func runInteractiveInit(in io.Reader, out io.Writer, repo *manifest.RepoInfo, taxonomy *manifest.Taxonomy, pubKey string) (*manifest.Manifest, error) {
	scanner := bufio.NewScanner(in)

	fmt.Fprintln(out, "SAL Manifest Initialization (manifest-v0.1)")
	fmt.Fprintln(out, "-------------------------------------------")
	fmt.Fprintf(out, "Detected project:   %s\n", repo.ProjectName)
	fmt.Fprintf(out, "Detected license:   %s\n", repo.License)
	fmt.Fprintf(out, "Detected languages: %s\n", strings.Join(repo.PrimaryLanguages, ", "))
	if repo.GitCommitSHA != "" {
		fmt.Fprintf(out, "Detected git HEAD:  %s\n", repo.GitCommitSHA)
	} else {
		fmt.Fprintln(out, "Detected git HEAD:  (none — no git commits found)")
	}
	fmt.Fprintln(out)

	projectName := promptDefault(scanner, out, "Project name", repo.ProjectName)
	description := promptDefault(scanner, out, "Short project description (optional)", repo.Description)
	license := promptDefault(scanner, out, "SPDX license identifier", repo.License)
	pubDomain := promptRequired(scanner, out, "Publisher domain (hosts /.well-known/sal.txt, e.g. example.com)")

	if pubKey == "" {
		pubKey = promptDefault(scanner, out, "Publisher Ed25519 public key (base64)", "REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY_FROM_SAL_KEYGEN")
	} else {
		fmt.Fprintf(out, "Using local public key: %s\n", pubKey)
	}

	// Domain selection from embedded taxonomy.
	fmt.Fprintln(out, "\nSelect a top-level domain:")
	for i, d := range taxonomy.Domains {
		fmt.Fprintf(out, "  %2d) %-24s %s\n", i+1, d.ID, d.Name)
	}
	domainChoice := promptDomain(scanner, out, taxonomy)

	// Domain profile selection.
	fmt.Fprintln(out, "\nSelect a domain_profile:")
	fmt.Fprintln(out, "  1) general_software (default)")
	fmt.Fprintln(out, "  2) game")
	profileInput := promptDefault(scanner, out, "Domain profile [1-2]", "1")
	domainProfile := "general_software"
	if strings.TrimSpace(profileInput) == "2" || strings.EqualFold(strings.TrimSpace(profileInput), "game") {
		domainProfile = "game"
	}

	// Claims.
	fmt.Fprintln(out, "\nSoftware authenticity claims:")
	targetUser := promptRequired(scanner, out, "Target user (who is this software built for?)")
	problemStatement := promptMinLen(scanner, out, "Problem statement (min 10 chars)", 10)

	fmt.Fprintln(out, "\nEnter 3 to 7 concrete functional claims (leave blank after 3 to finish):")
	claims := make([]string, 0, 7)
	for i := 1; i <= 7; i++ {
		label := fmt.Sprintf("Functional claim %d", i)
		if i > 3 {
			label += " (optional, press Enter to finish)"
		}
		fmt.Fprintf(out, "%s: ", label)
		if !scanner.Scan() {
			break
		}
		val := strings.TrimSpace(scanner.Text())
		if val == "" {
			if len(claims) >= 3 {
				break
			}
			fmt.Fprintln(out, "  Please enter at least 3 functional claims.")
			i--
			continue
		}
		if len(val) < 5 {
			fmt.Fprintln(out, "  Claim must be at least 5 characters.")
			i--
			continue
		}
		claims = append(claims, val)
	}

	artifactValue := repo.GitCommitSHA
	if artifactValue == "" {
		artifactValue = promptDefault(scanner, out, "Git commit SHA (artifact_proof.value)", "0000000000000000000000000000000000000000")
	}

	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Project: manifest.Project{
			Name:             projectName,
			Description:      description,
			RepositoryURL:    repo.RepositoryURL,
			License:          license,
			PrimaryLanguages: repo.PrimaryLanguages,
			Domain:           domainChoice,
			DomainProfile:    domainProfile,
		},
		Publisher: manifest.Publisher{
			Domain:    pubDomain,
			PublicKey: pubKey,
		},
		ArtifactProof: manifest.ArtifactProof{
			Type:          "git_commit",
			Value:         artifactValue,
			RepositoryURL: repo.RepositoryURL,
		},
		Claims: manifest.Claims{
			TargetUser:       targetUser,
			ProblemStatement: problemStatement,
			FunctionalClaims: claims,
		},
		CreatedAtUTC: time.Now().UTC().Format(time.RFC3339),
	}

	return m, nil
}

func promptDefault(scanner *bufio.Scanner, out io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	if !scanner.Scan() {
		return def
	}
	val := strings.TrimSpace(scanner.Text())
	if val == "" {
		return def
	}
	return val
}

func promptRequired(scanner *bufio.Scanner, out io.Writer, label string) string {
	for {
		fmt.Fprintf(out, "%s: ", label)
		if !scanner.Scan() {
			return ""
		}
		val := strings.TrimSpace(scanner.Text())
		if val != "" {
			return val
		}
		fmt.Fprintln(out, "  This field is required.")
	}
}

func promptMinLen(scanner *bufio.Scanner, out io.Writer, label string, minLen int) string {
	for {
		val := promptRequired(scanner, out, label)
		if len(val) >= minLen {
			return val
		}
		fmt.Fprintf(out, "  Please enter at least %d characters.\n", minLen)
	}
}

func promptDomain(scanner *bufio.Scanner, out io.Writer, taxonomy *manifest.Taxonomy) string {
	for {
		fmt.Fprintf(out, "Domain [1-%d]: ", len(taxonomy.Domains))
		if !scanner.Scan() {
			return taxonomy.Domains[0].ID
		}
		raw := strings.TrimSpace(scanner.Text())
		if idx, err := strconv.Atoi(raw); err == nil && idx >= 1 && idx <= len(taxonomy.Domains) {
			return taxonomy.Domains[idx-1].ID
		}
		for _, d := range taxonomy.Domains {
			if d.ID == raw {
				return d.ID
			}
		}
		fmt.Fprintf(out, "  Enter a number between 1 and %d (or a valid domain ID).\n", len(taxonomy.Domains))
	}
}
