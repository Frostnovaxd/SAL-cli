package crypto

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateSaveLoadAndSign(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "identity.key")
	pubPath := filepath.Join(dir, "identity.pub")

	kp, err := GenerateAndSave(privPath, pubPath, false)
	if err != nil {
		t.Fatalf("GenerateAndSave failed: %v", err)
	}

	// Verify strict 0600 permissions on private key.
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key permissions = %o, want 0600", perm)
	}

	// Verify overwrite refusal when force=false.
	if _, err := GenerateAndSave(privPath, pubPath, false); err == nil {
		t.Fatal("expected error when overwriting existing key without force")
	}

	// Load private key back and verify round-trip signing.
	loadedPriv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey failed: %v", err)
	}

	payload := []byte(`{"schema_version":"manifest-v0.1"}`)
	sig := Sign(loadedPriv, payload)
	if err := Verify(kp.PublicKey, payload, sig); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if err := Verify(kp.PublicKey, []byte(`{"tampered":true}`), sig); err == nil {
		t.Fatal("expected verification failure on tampered payload")
	}

	// Verify force=true overwrites with a new key.
	kp2, err := GenerateAndSave(privPath, pubPath, true)
	if err != nil {
		t.Fatalf("GenerateAndSave(force=true) failed: %v", err)
	}
	if ed25519.PublicKey.Equal(kp.PublicKey, kp2.PublicKey) {
		t.Fatal("expected new keypair after force overwrite")
	}

	snippet := WellKnownSnippet(PublicKeyBase64(kp2.PublicKey))
	if !strings.HasPrefix(snippet, "v=sal1; alg=ed25519; pub=") {
		t.Fatalf("unexpected well-known snippet: %q", snippet)
	}
}
