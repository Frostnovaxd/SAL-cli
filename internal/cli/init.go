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
		Short: "Create a SAL manifest (v0.1.1) file for the current repository",
		Long: `Scan the current directory and generate a sal-manifest.json file conforming
to the SAL Functional Manifest (v0.1.1) specification.

Automatically detects git HEAD commit SHA, SPDX license identifier, and
primary programming languages from local project metadata.

In manual mode (default), sal prompts interactively for domain selection,
tags, claims, technical metadata, and domain_profile (general_software or game).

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
				fmt.Fprintln(out, "Verify signer.public_key, canonical_urls, and every claim against your codebase.")
			}

			return nil
		},
	}

	cmd.Flags().BoolVar(&useAI, "ai", false, "Use a BYOK LLM (SAL_AI_API_KEY) to draft sal-manifest.json from README and metadata")
	cmd.Flags().StringVar(&outFile, "out", manifest.DefaultManifestFile, "Output manifest file path")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing manifest file if present")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to Ed25519 private key to auto-fill signer.public_key (default: ~/.sal/identity.key)")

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
	if m.SpecVersion == "" {
		m.SpecVersion = manifest.SpecVersion
	}
	m.EventType = manifest.EventTypeSubmission

	if m.Project.Name == "" {
		m.Project.Name = repo.ProjectName
	}
	if m.Project.License == "" {
		m.Project.License = repo.License
	}
	if m.Project.RepositoryURL == "" && repo.RepositoryURL != "" {
		m.Project.RepositoryURL = repo.RepositoryURL
	}
	if len(m.Project.CanonicalURLs) == 0 && repo.RepositoryURL != "" {
		m.Project.CanonicalURLs = []string{repo.RepositoryURL}
	}

	m.Signer.KeyAlgorithm = "ed25519"
	if pubKey != "" {
		m.Signer.PublicKey = pubKey
	} else if m.Signer.PublicKey == "" {
		m.Signer.PublicKey = "REPLACE_WITH_ED25519_PUBLIC_KEY"
	}

	if len(m.Technical.Languages) == 0 {
		m.Technical.Languages = repo.PrimaryLanguages
	}
	if len(m.Technical.Platforms) == 0 {
		m.Technical.Platforms = []string{"linux", "macos", "windows"}
	}
	if len(m.Technical.Interfaces) == 0 {
		m.Technical.Interfaces = []string{"cli"}
	}
	if repo.GitCommitSHA != "" {
		m.Technical.ArtifactProof.Type = "git_commit"
		m.Technical.ArtifactProof.Hash = repo.GitCommitSHA
	} else if m.Technical.ArtifactProof.Type == "" {
		m.Technical.ArtifactProof.Type = "git_commit"
		m.Technical.ArtifactProof.Hash = "0000000000000000000000000000000000000000"
	}

	if len(m.DomainProfile) == 0 {
		defaultProfile, _ := json.Marshal(manifest.GeneralSoftwareProfile{
			ProfileType:      "general_software",
			DeploymentModel:  "local_binary",
			PrimaryWorkflows: []string{"Run the tool locally to process project inputs"},
		})
		m.DomainProfile = defaultProfile
	}
}

func runInteractiveInit(in io.Reader, out io.Writer, repo *manifest.RepoInfo, taxonomy *manifest.Taxonomy, pubKey string) (*manifest.Manifest, error) {
	scanner := bufio.NewScanner(in)

	fmt.Fprintln(out, "SAL Functional Manifest Initialization (v0.1.1)")
	fmt.Fprintln(out, "-----------------------------------------------")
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
	license := promptDefault(scanner, out, "SPDX license expression", repo.License)
	repoURL := promptDefault(scanner, out, "Repository URL (optional)", repo.RepositoryURL)

	var canonicalURLs []string
	if repoURL != "" {
		canonicalURLs = []string{repoURL}
	}

	if pubKey == "" {
		pubKey = promptDefault(scanner, out, "Signer Ed25519 public key (base64/hex)", "REPLACE_WITH_ED25519_PUBLIC_KEY")
	} else {
		fmt.Fprintf(out, "Using local public key: %s\n", pubKey)
	}

	var identityProofs []manifest.IdentityProof
	dnsDomain := promptDefault(scanner, out, "Publisher domain for /.well-known/sal.txt proof (optional, e.g. example.com)", "")
	if dnsDomain != "" {
		proofURL := dnsDomain
		if !strings.HasPrefix(proofURL, "http://") && !strings.HasPrefix(proofURL, "https://") {
			proofURL = "https://" + strings.TrimSuffix(proofURL, "/") + "/.well-known/sal.txt"
		}
		identityProofs = append(identityProofs, manifest.IdentityProof{
			Type:  "well_known_dns",
			Value: proofURL,
		})
	}

	// Layer 1: Domain & Tags from embedded taxonomy.
	fmt.Fprintln(out, "\nLayer 1 — Select a top-level domain:")
	for i, d := range taxonomy.Domains {
		fmt.Fprintf(out, "  %2d) %-22s %s\n", i+1, d.ID, d.Name)
	}
	selectedDomain := promptDomain(scanner, out, taxonomy)

	defaultTag := "cli"
	if len(selectedDomain.StarterTags) > 0 {
		defaultTag = selectedDomain.StarterTags[0]
		fmt.Fprintf(out, "Starter tags for %s: %s\n", selectedDomain.ID, strings.Join(selectedDomain.StarterTags, ", "))
	}
	tagsRaw := promptDefault(scanner, out, "Tags (comma-separated, lowercase kebab-case)", defaultTag)
	tags := splitCSV(tagsRaw)
	if len(tags) == 0 {
		tags = []string{defaultTag}
	}

	// Layer 2: Strictly descriptive functional claims.
	fmt.Fprintln(out, "\nLayer 2 — Functional claims (strictly descriptive, marketing-free):")
	targetUser := promptMinLen(scanner, out, "Target user (5–240 chars)", 5)
	problemStatement := promptMinLen(scanner, out, "Problem statement (20–1000 chars)", 20)

	fmt.Fprintln(out, "\nEnter 3 to 7 concrete functional claims (min 15 chars each; leave blank after 3 to finish):")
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
		if len(val) < 15 {
			fmt.Fprintln(out, "  Claim must be at least 15 characters.")
			i--
			continue
		}
		claims = append(claims, val)
	}

	// Layer 3: Technical stack & artifact proof.
	fmt.Fprintln(out, "\nLayer 3 — Technical stack & artifact proof:")
	platformsRaw := promptDefault(scanner, out, "Target platforms (comma-separated)", "linux,macos,windows")
	interfacesRaw := promptDefault(scanner, out, "Interfaces (comma-separated, e.g. cli,rest-api,gui,sdk)", "cli")

	artifactHash := repo.GitCommitSHA
	if artifactHash == "" {
		artifactHash = promptDefault(scanner, out, "Git commit SHA (artifact_proof.hash)", "0000000000000000000000000000000000000000")
	}

	// Layer 4: Domain profile (general_software or game).
	fmt.Fprintln(out, "\nLayer 4 — Select a domain_profile:")
	fmt.Fprintln(out, "  1) general_software")
	fmt.Fprintln(out, "  2) game")
	defaultProfileChoice := "1"
	if selectedDomain.DefaultProfile == "game" {
		defaultProfileChoice = "2"
	}
	profileChoice := promptDefault(scanner, out, "Domain profile [1-2]", defaultProfileChoice)

	var domainProfileBytes []byte
	if strings.TrimSpace(profileChoice) == "2" || strings.EqualFold(strings.TrimSpace(profileChoice), "game") {
		genresRaw := promptDefault(scanner, out, "Genres (comma-separated, e.g. roguelike,deckbuilder)", "roguelike")
		perspective := promptDefault(scanner, out, "Dimension/perspective (2d_top_down, 2d_side_scroller, 2d_isometric, 2.5d_isometric, 3d_first_person, 3d_third_person, 3d_top_down, text_ui_only, vr_xr)", "2d_top_down")
		artStyle := promptMinLen(scanner, out, "Art style (min 3 chars, e.g. 16-bit pixel art)", 3)
		coreLoop := promptMinLen(scanner, out, "Core gameplay loop (min 20 chars)", 20)
		monetization := promptDefault(scanner, out, "Monetization (free_open_source, free_no_iap, premium_paid, freemium_cosmetic, freemium_gameplay, subscription, ad_supported)", "free_open_source")

		gp := manifest.GameProfile{
			ProfileType:          "game",
			Genre:                splitCSV(genresRaw),
			DimensionPerspective: perspective,
			ArtStyle:             artStyle,
			CoreLoop:             coreLoop,
			Monetization:         monetization,
		}
		domainProfileBytes, _ = json.Marshal(gp)
	} else {
		deployModel := promptDefault(scanner, out, "Deployment model (local_binary, library_sdk, self_hosted_service, cloud_saas, browser_client, specification_protocol, hybrid)", "local_binary")
		workflow := promptMinLen(scanner, out, "Primary workflow (min 10 chars)", 10)

		gsp := manifest.GeneralSoftwareProfile{
			ProfileType:      "general_software",
			DeploymentModel:  deployModel,
			PrimaryWorkflows: []string{workflow},
		}
		domainProfileBytes, _ = json.Marshal(gsp)
	}

	m := &manifest.Manifest{
		SpecVersion: manifest.SpecVersion,
		EventType:   manifest.EventTypeSubmission,
		Project: manifest.Project{
			Name:          projectName,
			RepositoryURL: repoURL,
			CanonicalURLs: canonicalURLs,
			License:       license,
		},
		Signer: manifest.Signer{
			KeyAlgorithm:   "ed25519",
			PublicKey:      pubKey,
			IdentityProofs: identityProofs,
		},
		Taxonomy: manifest.ManifestTaxonomy{
			Domain: selectedDomain.ID,
			Tags:   tags,
		},
		Claims: manifest.Claims{
			TargetUser:       targetUser,
			ProblemStatement: problemStatement,
			FunctionalClaims: claims,
		},
		Technical: manifest.Technical{
			Languages:  repo.PrimaryLanguages,
			Platforms:  splitCSV(platformsRaw),
			Interfaces: splitCSV(interfacesRaw),
			ArtifactProof: manifest.ArtifactProof{
				Type: "git_commit",
				Hash: artifactHash,
			},
		},
		DomainProfile: domainProfileBytes,
	}

	return m, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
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

func promptDomain(scanner *bufio.Scanner, out io.Writer, taxonomy *manifest.Taxonomy) manifest.TaxonomyDomain {
	for {
		fmt.Fprintf(out, "Domain [1-%d]: ", len(taxonomy.Domains))
		if !scanner.Scan() {
			return taxonomy.Domains[0]
		}
		raw := strings.TrimSpace(scanner.Text())
		if idx, err := strconv.Atoi(raw); err == nil && idx >= 1 && idx <= len(taxonomy.Domains) {
			return taxonomy.Domains[idx-1]
		}
		for _, d := range taxonomy.Domains {
			if d.ID == raw {
				return d
			}
		}
		fmt.Fprintf(out, "  Enter a number between 1 and %d (or a valid domain ID).\n", len(taxonomy.Domains))
	}
}
