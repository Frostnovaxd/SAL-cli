package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func TestUpdateDryRunPayloadAndValidation(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "identity.key")
	pubPath := filepath.Join(dir, "identity.pub")
	kp, err := crypto.GenerateAndSave(privPath, pubPath, false)
	if err != nil {
		t.Fatalf("GenerateAndSave: %v", err)
	}

	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{
		"update", "12",
		"--canonical-url", "https://example.com",
		"--canonical-url", "https://github.com/example/project",
		"--homepage-url", "https://example.com",
		"--repository-url", "https://github.com/example/project",
		"--version", "1.2.3",
		"--license", "Apache-2.0",
		"--key", privPath,
		"--dry-run",
	})

	if err := root.Execute(); err != nil {
		t.Fatalf("sal update --dry-run failed: %v (stderr: %s)", err, stderr.String())
	}

	raw := strings.TrimSpace(stdout.String())
	if err := manifest.ValidateEvent([]byte(raw)); err != nil {
		t.Fatalf("dry-run output failed events-v0.1 validation: %v\noutput: %s", err, raw)
	}

	// Verify output is already RFC 8785 canonicalized.
	canonical, err := manifest.Canonicalize([]byte(raw))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if raw != string(canonical) {
		t.Fatalf("dry-run output is not RFC 8785 canonical:\ngot:  %s\nwant: %s", raw, canonical)
	}

	var evt manifest.MetadataUpdateEvent
	if err := json.Unmarshal([]byte(raw), &evt); err != nil {
		t.Fatalf("unmarshal dry-run output: %v", err)
	}
	if evt.SpecVersion != "0.1.2" {
		t.Errorf("spec_version = %q, want 0.1.2", evt.SpecVersion)
	}
	if evt.EventType != "METADATA_UPDATE" {
		t.Errorf("event_type = %q, want METADATA_UPDATE", evt.EventType)
	}
	if evt.TargetLeafIndex != 12 {
		t.Errorf("target_leaf_index = %d, want 12", evt.TargetLeafIndex)
	}
	if evt.Signer.PublicKey != crypto.PublicKeyBase64(kp.PublicKey) {
		t.Errorf("signer.public_key = %q, want %q", evt.Signer.PublicKey, crypto.PublicKeyBase64(kp.PublicKey))
	}
	if evt.UpdatedProject == nil || len(evt.UpdatedProject.CanonicalURLs) != 2 || evt.UpdatedProject.Version != "1.2.3" {
		t.Errorf("unexpected updated_project: %+v", evt.UpdatedProject)
	}
}

func TestUpdateSubmitMockHTTPAndSignatureVerification(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "identity.key")
	pubPath := filepath.Join(dir, "identity.pub")
	kp, err := crypto.GenerateAndSave(privPath, pubPath, false)
	if err != nil {
		t.Fatalf("GenerateAndSave: %v", err)
	}

	var receivedBody client.SubmitRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/submit" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer update-token" {
			t.Errorf("Authorization = %q, want Bearer update-token", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&receivedBody); err != nil {
			t.Fatalf("decode submit envelope: %v", err)
		}

		// Verify payload against events-v0.1 schema and verify Ed25519 signature over canonical bytes.
		if err := manifest.ValidateEvent(receivedBody.Manifest); err != nil {
			t.Errorf("server schema validation failed: %v", err)
		}
		if err := crypto.Verify(kp.PublicKey, receivedBody.Manifest, receivedBody.Signature); err != nil {
			t.Errorf("server signature verification failed: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.SubmitResponse{
			LeafIndex:     99,
			ReceivedAtUTC: "2026-12-28T14:50:00Z",
			CheckpointURL: "http://localhost:8080/checkpoint",
		})
	}))
	defer srv.Close()

	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{
		"update", "7",
		"--canonical-url", "https://sal.dev",
		"--license", "MIT",
		"--key", privPath,
		"--log-url", srv.URL,
		"--token", "update-token",
	})

	if err := root.Execute(); err != nil {
		t.Fatalf("sal update failed: %v (stderr: %s)", err, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "target_leaf_index: 7") || !strings.Contains(out, "leaf_index:        99") {
		t.Errorf("unexpected stdout:\n%s", out)
	}
}

func TestUpdateValidationFailures(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "identity.key")
	pubPath := filepath.Join(dir, "identity.pub")
	if _, err := crypto.GenerateAndSave(privPath, pubPath, false); err != nil {
		t.Fatalf("GenerateAndSave: %v", err)
	}

	t.Run("missing update flags", func(t *testing.T) {
		root := NewRootCmd()
		root.SetArgs([]string{"update", "0", "--key", privPath, "--dry-run"})
		if err := root.Execute(); err == nil {
			t.Fatal("expected error when no update flags are provided")
		}
	})

	t.Run("negative leaf index", func(t *testing.T) {
		root := NewRootCmd()
		root.SetArgs([]string{"update", "-1", "--version", "1.0.0", "--key", privPath, "--dry-run"})
		if err := root.Execute(); err == nil {
			t.Fatal("expected error for negative leaf_index")
		}
	})

	t.Run("invalid URI fails schema validation", func(t *testing.T) {
		root := NewRootCmd()
		var stderr bytes.Buffer
		root.SetErr(&stderr)
		root.SetArgs([]string{"update", "3", "--homepage-url", "not-a-valid-uri", "--key", privPath, "--dry-run"})
		if err := root.Execute(); err == nil {
			t.Fatal("expected schema validation error for invalid homepage_url")
		}
	})
}
