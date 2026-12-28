package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

const (
	// DefaultOpenAIBaseURL is the default OpenAI-compatible API base URL.
	DefaultOpenAIBaseURL = "https://api.openai.com/v1"
	// DefaultOpenAIModel is used when SAL_AI_MODEL is not set for OpenAI-compatible endpoints.
	DefaultOpenAIModel = "gpt-4o-mini"
	// DefaultAnthropicModel is used when targeting Anthropic without SAL_AI_MODEL.
	DefaultAnthropicModel = "claude-3-5-haiku-latest"
	// DefaultGeminiModel is used when targeting Gemini without SAL_AI_MODEL.
	DefaultGeminiModel = "gemini-2.0-flash"
)

// Config configures the BYOK LLM autofill client.
type Config struct {
	APIKey     string
	BaseURL    string
	Model      string
	Provider   string // optional: "openai", "anthropic", "gemini" (auto-detected from BaseURL if empty)
	HTTPClient *http.Client
}

// ConfigFromEnv loads BYOK LLM settings from environment variables.
func ConfigFromEnv() Config {
	return Config{
		APIKey:   strings.TrimSpace(os.Getenv("SAL_AI_API_KEY")),
		BaseURL:  strings.TrimSpace(os.Getenv("SAL_AI_BASE_URL")),
		Model:    strings.TrimSpace(os.Getenv("SAL_AI_MODEL")),
		Provider: strings.ToLower(strings.TrimSpace(os.Getenv("SAL_AI_PROVIDER"))),
	}
}

// Autofill uses the user's configured LLM provider to generate a draft SAL Functional Manifest (v0.1.1)
// strictly from the local README and top-level metadata files.
func Autofill(ctx context.Context, cfg Config, repo *manifest.RepoInfo, taxonomy *manifest.Taxonomy) (*manifest.Manifest, error) {
	if cfg.APIKey == "" {
		return nil, errors.New("SAL_AI_API_KEY environment variable is required for --ai mode")
	}

	provider := detectProvider(cfg)
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	systemPrompt := buildSystemPrompt(taxonomy)
	userPrompt := buildUserPrompt(repo)

	var rawOutput string
	var err error
	switch provider {
	case "anthropic":
		rawOutput, err = callAnthropic(ctx, httpClient, cfg, systemPrompt, userPrompt)
	case "gemini":
		rawOutput, err = callGemini(ctx, httpClient, cfg, systemPrompt, userPrompt)
	default:
		rawOutput, err = callOpenAICompat(ctx, httpClient, cfg, systemPrompt, userPrompt)
	}
	if err != nil {
		return nil, err
	}

	cleaned := extractJSONObject(rawOutput)
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(cleaned), &m); err != nil {
		return nil, fmt.Errorf("parse LLM JSON output: %w", err)
	}

	return &m, nil
}

func detectProvider(cfg Config) string {
	if cfg.Provider != "" {
		return cfg.Provider
	}
	lower := strings.ToLower(cfg.BaseURL)
	switch {
	case strings.Contains(lower, "anthropic.com"):
		return "anthropic"
	case strings.Contains(lower, "generativelanguage.googleapis.com"):
		return "gemini"
	default:
		return "openai"
	}
}

func buildSystemPrompt(taxonomy *manifest.Taxonomy) string {
	var domains []string
	if taxonomy != nil {
		for _, d := range taxonomy.Domains {
			domains = append(domains, fmt.Sprintf("- %s (%s): %s | starter_tags: %s",
				d.ID, d.Name, d.Description, strings.Join(d.StarterTags, ", ")))
		}
	}

	return fmt.Sprintf(`You are generating a Software Authenticity Ledger (SAL) Functional Manifest (v0.1.1) JSON document from a project's README and top-level metadata files.

Output ONLY a single valid JSON object. Do not include markdown fences, commentary, or extra keys.

Required JSON structure:
{
  "spec_version": "0.1.1",
  "event_type": "SUBMISSION",
  "project": {
    "name": "string",
    "repository_url": "optional https URL",
    "canonical_urls": ["optional array of official https URLs"],
    "license": "SPDX identifier"
  },
  "signer": {
    "key_algorithm": "ed25519",
    "public_key": "REPLACE_WITH_ED25519_PUBLIC_KEY"
  },
  "taxonomy": {
    "domain": "one of the allowed domain IDs below",
    "tags": ["1 to 10 lowercase kebab-case tags (3-50 chars, ^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$)"]
  },
  "claims": {
    "target_user": "concise description of intended users (5-240 chars)",
    "problem_statement": "objective, marketing-free problem statement (20-1000 chars)",
    "functional_claims": [
      "3 to 7 concrete, observable functional capabilities (each 15-400 chars)"
    ]
  },
  "technical": {
    "languages": ["Go"],
    "platforms": ["linux", "macos", "windows"],
    "interfaces": ["cli"],
    "artifact_proof": {
      "type": "git_commit",
      "hash": "40-char commit sha"
    }
  },
  "domain_profile": {
    "profile_type": "general_software",
    "deployment_model": "local_binary | library_sdk | self_hosted_service | cloud_saas | browser_client | specification_protocol | hybrid",
    "data_persistence": "stateless | local_files | embedded_db | client_server_db | append_only_log | distributed_ledger | object_storage",
    "primary_workflows": ["1 to 6 core workflows (each 10-300 chars)"]
  }
}

If the project is a game (taxonomy.domain == "game"), use this domain_profile instead:
{
  "profile_type": "game",
  "genre": ["1 to 5 genres"],
  "dimension_perspective": "2d_top_down | 2d_side_scroller | 2d_isometric | 2.5d_isometric | 3d_first_person | 3d_third_person | 3d_top_down | text_ui_only | vr_xr",
  "art_style": "3-120 chars",
  "core_loop": "20-600 chars",
  "monetization": "free_open_source | free_no_iap | premium_paid | freemium_cosmetic | freemium_gameplay | subscription | ad_supported"
}

Allowed taxonomy.domain values and starter tags:
%s

Rules:
- Keep claims strictly descriptive, factual, and grounded in the supplied README and metadata. Do not make novelty or marketing claims.
- functional_claims MUST contain 3 to 7 unique items, each at least 15 characters long.
- problem_statement MUST be at least 20 characters long.
- tags MUST contain 1 to 10 unique lowercase kebab-case tags matching ^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$.`, strings.Join(domains, "\n"))
}

func buildUserPrompt(repo *manifest.RepoInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Detected project name: %s\n", repo.ProjectName)
	fmt.Fprintf(&b, "Detected license: %s\n", repo.License)
	fmt.Fprintf(&b, "Detected languages: %s\n", strings.Join(repo.PrimaryLanguages, ", "))
	if repo.RepositoryURL != "" {
		fmt.Fprintf(&b, "Detected repository URL: %s\n", repo.RepositoryURL)
	}
	if repo.GitCommitSHA != "" {
		fmt.Fprintf(&b, "Detected git HEAD: %s\n", repo.GitCommitSHA)
	}

	if repo.ReadmeContent != "" {
		b.WriteString("\n--- README ---\n")
		b.WriteString(repo.ReadmeContent)
		b.WriteString("\n")
	}

	if len(repo.MetadataFiles) > 0 {
		keys := make([]string, 0, len(repo.MetadataFiles))
		for k := range repo.MetadataFiles {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, name := range keys {
			fmt.Fprintf(&b, "\n--- %s ---\n%s\n", name, repo.MetadataFiles[name])
		}
	}

	return b.String()
}

func callOpenAICompat(ctx context.Context, client *http.Client, cfg Config, systemPrompt, userPrompt string) (string, error) {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = DefaultOpenAIBaseURL
	}
	model := cfg.Model
	if model == "" {
		model = DefaultOpenAIModel
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/chat/completions"
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"temperature":     0.2,
		"response_format": map[string]string{"type": "json_object"},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request OpenAI-compatible endpoint: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("LLM API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode LLM response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("LLM response contained no choices")
	}
	return parsed.Choices[0].Message.Content, nil
}

func callAnthropic(ctx context.Context, client *http.Client, cfg Config, systemPrompt, userPrompt string) (string, error) {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://api.anthropic.com/v1"
	}
	model := cfg.Model
	if model == "" {
		model = DefaultAnthropicModel
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/messages"
	payload := map[string]any{
		"model":      model,
		"max_tokens": 2048,
		"system":     systemPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": userPrompt},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", cfg.APIKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request Anthropic API: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Anthropic API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode Anthropic response: %w", err)
	}
	for _, block := range parsed.Content {
		if block.Type == "text" {
			return block.Text, nil
		}
	}
	return "", errors.New("Anthropic response contained no text block")
}

func callGemini(ctx context.Context, client *http.Client, cfg Config, systemPrompt, userPrompt string) (string, error) {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://generativelanguage.googleapis.com/v1beta"
	}
	model := cfg.Model
	if model == "" {
		model = DefaultGeminiModel
	}

	endpoint := fmt.Sprintf("%s/models/%s:generateContent?key=%s", strings.TrimRight(baseURL, "/"), model, cfg.APIKey)
	payload := map[string]any{
		"system_instruction": map[string]any{
			"parts": []map[string]string{{"text": systemPrompt}},
		},
		"contents": []map[string]any{
			{
				"role":  "user",
				"parts": []map[string]string{{"text": userPrompt}},
			},
		},
		"generationConfig": map[string]any{
			"temperature":      0.2,
			"responseMimeType": "application/json",
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request Gemini API: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Gemini API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode Gemini response: %w", err)
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", errors.New("Gemini response contained no candidates")
	}
	return parsed.Candidates[0].Content.Parts[0].Text, nil
}

func extractJSONObject(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx != -1 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end != -1 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start != -1 && end > start {
		return s[start : end+1]
	}
	return s
}
