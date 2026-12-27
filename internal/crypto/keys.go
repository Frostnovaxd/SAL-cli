package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultDirName is the default directory under $HOME for SAL identity keys.
	DefaultDirName = ".sal"
	// DefaultPrivateKeyFile is the default filename for the Ed25519 private key.
	DefaultPrivateKeyFile = "identity.key"
	// DefaultPublicKeyFile is the default filename for the Ed25519 public key.
	DefaultPublicKeyFile = "identity.pub"
)

// KeyPair holds a generated or loaded Ed25519 identity keypair and its storage paths.
type KeyPair struct {
	PrivateKey     ed25519.PrivateKey
	PublicKey      ed25519.PublicKey
	PrivateKeyPath string
	PublicKeyPath  string
}

// DefaultKeyPaths returns the default private and public key file paths under ~/.sal/.
func DefaultKeyPaths() (privPath, pubPath string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("resolve home directory: %w", err)
	}
	dir := filepath.Join(home, DefaultDirName)
	return filepath.Join(dir, DefaultPrivateKeyFile), filepath.Join(dir, DefaultPublicKeyFile), nil
}

// ResolveKeyPaths resolves private and public key paths from an optional --out target.
// If out is empty, ~/.sal/identity.key and ~/.sal/identity.pub are used.
// If out is an existing directory or ends with a path separator, identity.key and identity.pub are placed inside it.
// Otherwise out is treated as the private key path, and <out>.pub (or replacing .key with .pub) is used for the public key.
func ResolveKeyPaths(out string) (privPath, pubPath string, err error) {
	if strings.TrimSpace(out) == "" {
		return DefaultKeyPaths()
	}

	expanded, err := ExpandPath(out)
	if err != nil {
		return "", "", err
	}

	if strings.HasSuffix(out, string(os.PathSeparator)) || strings.HasSuffix(out, "/") {
		return filepath.Join(expanded, DefaultPrivateKeyFile), filepath.Join(expanded, DefaultPublicKeyFile), nil
	}
	if info, statErr := os.Stat(expanded); statErr == nil && info.IsDir() {
		return filepath.Join(expanded, DefaultPrivateKeyFile), filepath.Join(expanded, DefaultPublicKeyFile), nil
	}

	if strings.HasSuffix(expanded, ".key") {
		return expanded, strings.TrimSuffix(expanded, ".key") + ".pub", nil
	}
	return expanded, expanded + ".pub", nil
}

// ExpandPath expands a leading "~" to the current user's home directory.
func ExpandPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

// GenerateAndSave creates a new Ed25519 keypair and writes the private key (0600)
// and public key (0644) to privPath and pubPath. Refuses to overwrite existing files
// unless force is true.
func GenerateAndSave(privPath, pubPath string, force bool) (*KeyPair, error) {
	if !force {
		if _, err := os.Stat(privPath); err == nil {
			return nil, fmt.Errorf("private key already exists at %s (pass --force to overwrite)", privPath)
		}
		if _, err := os.Stat(pubPath); err == nil {
			return nil, fmt.Errorf("public key already exists at %s (pass --force to overwrite)", pubPath)
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8,
	})

	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o700); err != nil {
		return nil, fmt.Errorf("create public key directory: %w", err)
	}

	// Write private key with strict 0600 permissions.
	if err := writeFileStrict(privPath, privPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}

	pubEncoded := base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(pubPath, []byte(pubEncoded), 0o644); err != nil {
		return nil, fmt.Errorf("write public key: %w", err)
	}

	return &KeyPair{
		PrivateKey:     priv,
		PublicKey:      pub,
		PrivateKeyPath: privPath,
		PublicKeyPath:  pubPath,
	}, nil
}

func writeFileStrict(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// LoadPrivateKey loads an Ed25519 private key from a PKCS#8 PEM file or raw base64 file.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	expanded, err := ExpandPath(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(expanded)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", expanded, err)
	}

	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("key file does not contain an Ed25519 private key")
		}
		return priv, nil
	}

	// Fallback: raw base64-encoded 64-byte Ed25519 private key or 32-byte seed.
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode private key %s: expected PEM or base64", expanded)
	}
	switch len(decoded) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	default:
		return nil, fmt.Errorf("invalid Ed25519 private key length: %d bytes", len(decoded))
	}
}

// PublicKeyBase64 returns the standard base64 encoding of an Ed25519 public key.
func PublicKeyBase64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// Sign signs data with the given Ed25519 private key and returns a base64-encoded signature.
func Sign(priv ed25519.PrivateKey, data []byte) string {
	sig := ed25519.Sign(priv, data)
	return base64.StdEncoding.EncodeToString(sig)
}

// Verify checks a base64-encoded Ed25519 signature over data.
func Verify(pub ed25519.PublicKey, data []byte, sigBase64 string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigBase64))
	if err != nil {
		return fmt.Errorf("decode signature base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: got %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// WellKnownSnippet returns a ready-to-paste /.well-known/sal.txt record for the public key.
func WellKnownSnippet(pubKeyBase64 string) string {
	return fmt.Sprintf("v=sal1; alg=ed25519; pub=%s", strings.TrimSpace(pubKeyBase64))
}
