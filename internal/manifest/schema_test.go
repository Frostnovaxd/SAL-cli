package manifest

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const sampleValidManifest = `{
  "schema_version": "manifest-v0.1",
  "project": {
    "name": "sal-cli",
    "description": "Command-line client for Software Authenticity Ledger",
    "repository_url": "https://github.com/Frostnovaxd/SAL-cli",
    "license": "Apache-2.0",
    "primary_languages": ["Go"],
    "domain": "security-cryptography",
    "tags": ["cli", "transparency-log", "ed25519"],
    "domain_profile": "general_software"
  },
  "publisher": {
    "domain": "example.com",
    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  },
  "artifact_proof": {
    "type": "git_commit",
    "value": "0123456789abcdef0123456789abcdef01234567",
    "repository_url": "https://github.com/Frostnovaxd/SAL-cli"
  },
  "claims": {
    "target_user": "Open-source maintainers and software publishers",
    "problem_statement": "Publishers need a verifiable way to sign and submit software claims to a transparency log.",
    "functional_claims": [
      "Generates local Ed25519 signing keys with 0600 permissions",
      "Validates manifests against embedded manifest-v0.1 schema",
      "Canonicalizes JSON via RFC 8785 and submits signed envelopes to SAL-log"
    ]
  },
  "created_at_utc": "2026-12-27T22:00:00Z"
}`

func TestValidateValidManifest(t *testing.T) {
	if err := Validate([]byte(sampleValidManifest)); err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
}

func TestValidateInvalidManifestReturnsFieldErrors(t *testing.T) {
	invalid := `{
  "schema_version": "manifest-v0.2",
  "project": {
    "name": "broken",
    "license": "MIT",
    "primary_languages": ["Go"],
    "domain": "not-a-valid-domain",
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
    "target_user": "Devs",
    "problem_statement": "Short",
    "functional_claims": ["Only one claim"]
  },
  "created_at_utc": "2026-12-27T22:00:00Z"
}`

	err := Validate([]byte(invalid))
	if err == nil {
		t.Fatal("expected validation error for invalid manifest")
	}
	var ve *ValidationErrors
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationErrors, got %T: %v", err, err)
	}
	if len(ve.Errors) < 3 {
		t.Fatalf("expected at least 3 field-level errors, got %d: %v", len(ve.Errors), ve.Errors)
	}
}

func TestCanonicalizeDeterminism(t *testing.T) {
	docA := []byte(`{
		"b": 1,
		"a": {"y": true, "x": "hello"},
		"c": [3, 2, 1]
	}`)
	docB := []byte(`{"c":[3,2,1],"a":{"x":"hello","y":true},"b":1}`)

	canonA, err := Canonicalize(docA)
	if err != nil {
		t.Fatalf("Canonicalize(docA): %v", err)
	}
	canonB, err := Canonicalize(docB)
	if err != nil {
		t.Fatalf("Canonicalize(docB): %v", err)
	}

	if string(canonA) != string(canonB) {
		t.Fatalf("canonical outputs differ:\nA: %s\nB: %s", canonA, canonB)
	}
	if DigestSHA256(canonA) != DigestSHA256(canonB) {
		t.Fatal("SHA-256 digests differ for semantically identical JSON")
	}
	expected := `{"a":{"x":"hello","y":true},"b":1,"c":[3,2,1]}`
	if string(canonA) != expected {
		t.Fatalf("got %s, want %s", canonA, expected)
	}
}

func TestLoadTaxonomy(t *testing.T) {
	tax, err := LoadTaxonomy()
	if err != nil {
		t.Fatalf("LoadTaxonomy failed: %v", err)
	}
	if tax.Version != "taxonomy-v0.1" {
		t.Fatalf("taxonomy version = %q, want taxonomy-v0.1", tax.Version)
	}
	if len(tax.Domains) == 0 {
		t.Fatal("expected non-empty taxonomy domains")
	}
}

func TestScanRepo(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/example/demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Apache License\nVersion 2.0, January 2004\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Demo\nA sample tool.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	info, err := ScanRepo(dir)
	if err != nil {
		t.Fatalf("ScanRepo failed: %v", err)
	}
	if info.ProjectName != "demo" {
		t.Errorf("ProjectName = %q, want demo", info.ProjectName)
	}
	if info.License != "Apache-2.0" {
		t.Errorf("License = %q, want Apache-2.0", info.License)
	}
	if len(info.PrimaryLanguages) != 1 || info.PrimaryLanguages[0] != "Go" {
		t.Errorf("PrimaryLanguages = %v, want [Go]", info.PrimaryLanguages)
	}
	if info.RepositoryURL != "https://github.com/example/demo" {
		t.Errorf("RepositoryURL = %q, want https://github.com/example/demo", info.RepositoryURL)
	}
}
