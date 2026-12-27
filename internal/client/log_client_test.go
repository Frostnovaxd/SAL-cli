package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Frostnovaxd/SAL-cli/internal/crypto"
	"github.com/Frostnovaxd/SAL-cli/internal/manifest"
)

func TestLogClientSubmitAndStatus(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rawManifest := []byte(`{"schema_version":"manifest-v0.1","z":1,"a":2}`)
	canonical, err := manifest.Canonicalize(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	sig := crypto.Sign(priv, canonical)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/submit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret-token" {
			t.Errorf("Authorization header = %q, want Bearer test-secret-token", got)
		}

		var env SubmitRequest
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if err := crypto.Verify(pub, env.Manifest, env.Signature); err != nil {
			t.Errorf("server signature verification failed: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SubmitResponse{
			LeafIndex:     42,
			ReceivedAtUTC: "2026-12-27T22:15:00Z",
			CheckpointURL: "http://localhost:8080/checkpoint",
		})
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("sal.example.com/log/v1\n43\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— sal.example.com/log/v1 AAAA1234\n"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL, "test-secret-token")
	ctx := context.Background()

	resp, err := c.Submit(ctx, canonical, sig)
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	if resp.LeafIndex != 42 {
		t.Errorf("LeafIndex = %d, want 42", resp.LeafIndex)
	}
	if resp.ReceivedAtUTC != "2026-12-27T22:15:00Z" {
		t.Errorf("ReceivedAtUTC = %q, want 2026-12-27T22:15:00Z", resp.ReceivedAtUTC)
	}

	health, err := c.Healthz(ctx)
	if err != nil {
		t.Fatalf("Healthz failed: %v", err)
	}
	if health.Status != "ok" {
		t.Errorf("health status = %q, want ok", health.Status)
	}

	cp, err := c.Checkpoint(ctx)
	if err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
	if cp.Origin != "sal.example.com/log/v1" || cp.TreeSize != 43 || cp.RootHash != "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" {
		t.Errorf("unexpected parsed checkpoint: %+v", cp)
	}
}

func TestLogClientCheckpointJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"origin":"sal.local/v1","tree_size":7,"root_hash":"abc123"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "")
	cp, err := c.Checkpoint(context.Background())
	if err != nil {
		t.Fatalf("Checkpoint(JSON) failed: %v", err)
	}
	if cp.Origin != "sal.local/v1" || cp.TreeSize != 7 || cp.RootHash != "abc123" {
		t.Errorf("unexpected JSON checkpoint: %+v", cp)
	}
}
