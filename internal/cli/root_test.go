package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Frostnovaxd/SAL-cli/internal/client"
	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
)

func TestEndpointDefaultsAndPrecedence(t *testing.T) {
	if client.DefaultLogURL != "https://sal-log.arflabs.dev" {
		t.Fatalf("DefaultLogURL = %q, want https://sal-log.arflabs.dev", client.DefaultLogURL)
	}
	if client.DefaultAPIURL != "https://sal-api.arflabs.dev" {
		t.Fatalf("DefaultAPIURL = %q, want https://sal-api.arflabs.dev", client.DefaultAPIURL)
	}
	if client.DefaultSiteURL != "https://sal.arflabs.dev" {
		t.Fatalf("DefaultSiteURL = %q, want https://sal.arflabs.dev", client.DefaultSiteURL)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"log_url":"https://cfg-log.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("default when no flag env or config", func(t *testing.T) {
		t.Setenv("SAL_LOG_URL", "")
		root := NewRootCmd()
		opts := &GlobalOptions{LogURL: client.DefaultLogURL, ConfigPath: filepath.Join(dir, "missing.json")}
		if got := resolveLogURL(root, opts); got != "https://sal-log.arflabs.dev" {
			t.Fatalf("resolveLogURL = %q, want https://sal-log.arflabs.dev", got)
		}
	})

	t.Run("config file overrides default", func(t *testing.T) {
		t.Setenv("SAL_LOG_URL", "")
		root := NewRootCmd()
		opts := &GlobalOptions{LogURL: client.DefaultLogURL, ConfigPath: cfgPath}
		if got := resolveLogURL(root, opts); got != "https://cfg-log.example.com" {
			t.Fatalf("resolveLogURL = %q, want https://cfg-log.example.com", got)
		}
	})

	t.Run("SAL_LOG_URL env overrides config file and default", func(t *testing.T) {
		t.Setenv("SAL_LOG_URL", "https://env-log.example.com")
		root := NewRootCmd()
		opts := &GlobalOptions{LogURL: client.DefaultLogURL, ConfigPath: cfgPath}
		if got := resolveLogURL(root, opts); got != "https://env-log.example.com" {
			t.Fatalf("resolveLogURL = %q, want https://env-log.example.com", got)
		}
	})

	t.Run("--log-url flag takes highest precedence over env and config", func(t *testing.T) {
		t.Setenv("SAL_LOG_URL", "https://env-log.example.com")
		root := NewRootCmd()
		if err := root.PersistentFlags().Set("log-url", "https://flag-log.example.com"); err != nil {
			t.Fatal(err)
		}
		opts := &GlobalOptions{LogURL: "https://flag-log.example.com", ConfigPath: cfgPath}
		if got := resolveLogURL(root, opts); got != "https://flag-log.example.com" {
			t.Fatalf("resolveLogURL = %q, want https://flag-log.example.com", got)
		}
	})

	t.Run("site and api URL helpers", func(t *testing.T) {
		t.Setenv("SAL_SITE_URL", "")
		t.Setenv("SAL_API_URL", "")
		if got := resolveSiteURL(); got != "https://sal.arflabs.dev" {
			t.Fatalf("resolveSiteURL = %q, want https://sal.arflabs.dev", got)
		}
		if got := resolveAPIURL(); got != "https://sal-api.arflabs.dev" {
			t.Fatalf("resolveAPIURL = %q, want https://sal-api.arflabs.dev", got)
		}

		t.Setenv("SAL_SITE_URL", "https://portal.example.com/")
		t.Setenv("SAL_API_URL", "https://api.example.com/")
		if got := resolveSiteURL(); got != "https://portal.example.com" {
			t.Fatalf("resolveSiteURL = %q, want https://portal.example.com", got)
		}
		if got := resolveAPIURL(); got != "https://api.example.com" {
			t.Fatalf("resolveAPIURL = %q, want https://api.example.com", got)
		}
	})
}

func TestStatusHostAgnosticOriginVerification(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		// Origin ("arflabs.dev/sal/v1") intentionally differs from serving hostname (127.0.0.1).
		_, _ = w.Write([]byte("arflabs.dev/sal/v1\n12\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— arflabs.dev/sal/v1 AAAA1234\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Run("explicit --origin matches decoupled origin", func(t *testing.T) {
		t.Setenv("SAL_LOG_ORIGIN", "")
		root := NewRootCmd()
		var stdout bytes.Buffer
		root.SetOut(&stdout)
		root.SetArgs([]string{"status", "--log-url", srv.URL, "--origin", "arflabs.dev/sal/v1"})
		if err := root.Execute(); err != nil {
			t.Fatalf("sal status failed: %v", err)
		}
		if !strings.Contains(stdout.String(), "Origin:    arflabs.dev/sal/v1") {
			t.Fatalf("unexpected stdout:\n%s", stdout.String())
		}
	})

	t.Run("SAL_LOG_ORIGIN mismatch fails", func(t *testing.T) {
		t.Setenv("SAL_LOG_ORIGIN", "wrong.example.com/sal/v1")
		root := NewRootCmd()
		root.SetArgs([]string{"status", "--log-url", srv.URL})
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "checkpoint origin mismatch") {
			t.Fatalf("expected checkpoint origin mismatch error, got: %v", err)
		}
	})
}

func TestSignedPayloadDoesNotContainLogURL(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "identity.key")
	pubPath := filepath.Join(dir, "identity.pub")
	if _, err := crypto.GenerateAndSave(privPath, pubPath, false); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SAL_LOG_URL", "https://sal-log.arflabs.dev")
	root := NewRootCmd()
	var stdout bytes.Buffer
	root.SetOut(&stdout)
	root.SetArgs([]string{"update", "1", "--version", "2.0.0", "--key", privPath, "--dry-run"})
	if err := root.Execute(); err != nil {
		t.Fatalf("sal update --dry-run failed: %v", err)
	}
	if strings.Contains(stdout.String(), "sal-log.arflabs.dev") {
		t.Fatalf("signed payload must not contain SAL_LOG_URL, got: %s", stdout.String())
	}
}
