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
			"spec_version": "0.1.1",
			"event_type": "SUBMISSION",
			"project": {
				"name": "demo-cli",
				"license": "Apache-2.0"
			},
			"signer": {
				"key_algorithm": "ed25519",
				"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			},
			"taxonomy": {
				"domain": "devtools",
				"tags": ["cli", "git-tool"]
			},
			"claims": {
				"target_user": "CLI developers",
				"problem_statement": "Developers need fast local manifest generation and validation.",
				"functional_claims": [
					"Scans local project metadata without uploading source trees",
					"Validates manifests against the embedded v0.1.1 JSON schema",
					"Outputs clean RFC 8785 canonicalizable JSON manifests"
				]
			},
			"technical": {
				"languages": ["Go"],
				"platforms": ["linux", "macos", "windows"],
				"interfaces": ["cli"],
				"artifact_proof": {
					"type": "git_commit",
					"hash": "0123456789abcdef0123456789abcdef01234567"
				}
			},
			"domain_profile": {
				"profile_type": "general_software",
				"deployment_model": "local_binary",
				"primary_workflows": [
					"Generate and validate a local SAL manifest from project metadata"
				]
			}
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
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Validate(raw); err != nil {
		t.Fatalf("expected autofilled manifest to pass schema validation, got: %v", err)
	}
}

func TestAutofillRequiresAPIKey(t *testing.T) {
	_, err := Autofill(context.Background(), Config{}, &manifest.RepoInfo{}, nil)
	if err == nil {
		t.Fatal("expected error when SAL_AI_API_KEY is missing")
	}
}
