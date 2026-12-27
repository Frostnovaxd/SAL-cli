package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func TestAutofillOpenAICompat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("path = %s, want /chat/completions", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			t.Errorf("unexpected Authorization header: %q", r.Header.Get("Authorization"))
		}

		draft := "```json\n" + `{
			"schema_version": "manifest-v0.1",
			"project": {
				"name": "demo-cli",
				"license": "Apache-2.0",
				"primary_languages": ["Go"],
				"domain": "developer-tools",
				"domain_profile": "general_software"
			},
			"publisher": {
				"domain": "example.com",
				"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			},
			"artifact_proof": {
				"type": "git_commit",
				"value": "0123456789abcdef0123456789abcdef01234567"
			},
			"claims": {
				"target_user": "CLI developers",
				"problem_statement": "Developers need fast local manifest generation.",
				"functional_claims": [
					"Scans local project metadata",
					"Validates against embedded schema",
					"Outputs clean JSON manifests"
				]
			},
			"created_at_utc": "2026-12-27T22:00:00Z"
		}` + "\n```"

		resp := map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": draft}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	tax, err := manifest.LoadTaxonomy()
	if err != nil {
		t.Fatal(err)
	}

	m, err := Autofill(context.Background(), Config{
		APIKey:  "sk-test",
		BaseURL: srv.URL,
		Model:   "test-model",
	}, &manifest.RepoInfo{
		ProjectName:      "demo-cli",
		License:          "Apache-2.0",
		PrimaryLanguages: []string{"Go"},
		ReadmeContent:    "# demo-cli\nFast CLI.",
	}, tax)
	if err != nil {
		t.Fatalf("Autofill failed: %v", err)
	}
	if m.Project.Name != "demo-cli" || len(m.Claims.FunctionalClaims) != 3 {
		t.Fatalf("unexpected autofill result: %+v", m)
	}
}

func TestAutofillRequiresAPIKey(t *testing.T) {
	_, err := Autofill(context.Background(), Config{}, &manifest.RepoInfo{}, nil)
	if err == nil {
		t.Fatal("expected error when SAL_AI_API_KEY is missing")
	}
}
