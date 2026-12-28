package manifest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleValidManifest = `{
  "spec_version": "0.1.1",
  "event_type": "SUBMISSION",
  "project": {
    "name": "SAL-cli",
    "repository_url": "https://github.com/Frostnovaxd/SAL-cli",
    "canonical_urls": [
      "https://github.com/Frostnovaxd/SAL-cli"
    ],
    "license": "Apache-2.0"
  },
  "signer": {
    "key_algorithm": "ed25519",
    "public_key": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "identity_proofs": [
      {
        "type": "well_known_dns",
        "value": "https://example.com/.well-known/sal.txt"
      }
    ]
  },
  "taxonomy": {
    "domain": "security_crypto",
    "tags": ["transparency-log", "digital-signatures", "provenance"]
  },
  "claims": {
    "target_user": "Open-source maintainers and software publishers",
    "problem_statement": "Publishers need a verifiable way to sign and submit descriptive software claims to a transparency log.",
    "functional_claims": [
      "Generates local Ed25519 signing keys with strict 0600 file permissions",
      "Validates manifests locally against the embedded manifest-v0.1 JSON schema",
      "Canonicalizes manifests via RFC 8785 and submits signed envelopes to SAL-log"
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
    "data_persistence": "local_files",
    "primary_workflows": [
      "Generate an Ed25519 keypair, author a manifest, validate it locally, and submit it to SAL-log"
    ]
  }
}`

func TestValidateValidManifest(t *testing.T) {
	if err := Validate([]byte(sampleValidManifest)); err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
	if err := ValidateEvent([]byte(sampleValidManifest)); err != nil {
		t.Fatalf("expected valid SUBMISSION event against events-v0.1 schema, got error: %v", err)
	}
}

func TestValidateMetadataUpdateEvent(t *testing.T) {
	validUpdate := `{
  "spec_version": "0.1.2",
  "event_type": "METADATA_UPDATE",
  "target_leaf_index": 5,
  "updated_project": {
    "version": "1.0.1",
    "canonical_urls": ["https://github.com/Frostnovaxd/SAL-cli"]
  },
  "signer": {
    "key_algorithm": "ed25519",
    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  }
}`
	if err := ValidateEvent([]byte(validUpdate)); err != nil {
		t.Fatalf("expected valid METADATA_UPDATE event, got error: %v", err)
	}

	invalidUpdate := `{
  "spec_version": "0.1.2",
  "event_type": "METADATA_UPDATE",
  "target_leaf_index": -1,
  "updated_project": {},
  "signer": {
    "key_algorithm": "ed25519",
    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  }
}`
	if err := ValidateEvent([]byte(invalidUpdate)); err == nil {
		t.Fatal("expected validation error for invalid METADATA_UPDATE event")
	}
}

func TestValidateInvalidManifestReturnsReadableFieldErrors(t *testing.T) {
	invalid := `{
  "spec_version": "9.9",
  "event_type": "SUBMISSION",
  "project": {
    "name": "broken",
    "license": "MIT"
  },
  "signer": {
    "key_algorithm": "ed25519",
    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  },
  "taxonomy": {
    "domain": "not-a-valid-domain",
    "tags": ["cli"]
  },
  "claims": {
    "target_user": "Devs",
    "problem_statement": "Too short",
    "functional_claims": ["Only one claim here"]
  },
  "technical": {
    "languages": ["Go"],
    "platforms": ["linux"],
    "interfaces": ["cli"],
    "artifact_proof": {
      "type": "git_commit",
      "hash": "0123456789abcdef0123456789abcdef01234567"
    }
  },
  "domain_profile": {
    "profile_type": "general_software",
    "deployment_model": "local_binary",
    "primary_workflows": ["Run the CLI locally"]
  }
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
	for _, fe := range ve.Errors {
		if strings.Contains(fe.Message, "&{") {
			t.Fatalf("expected human-readable error message, got raw struct formatting: %s", fe.String())
		}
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
	if tax.TaxonomyVersion != "0.1" {
		t.Fatalf("taxonomy_version = %q, want 0.1", tax.TaxonomyVersion)
	}
	if len(tax.Domains) != 10 {
		t.Fatalf("expected 10 taxonomy domains, got %d", len(tax.Domains))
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
