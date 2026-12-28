package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLogURL is the default SAL-log endpoint used when none is specified.
	DefaultLogURL = "https://sal-log.arflabs.dev"
	// DefaultAPIURL is the default SAL API endpoint.
	DefaultAPIURL = "https://sal-api.arflabs.dev"
	// DefaultSiteURL is the default SAL explorer portal URL.
	DefaultSiteURL = "https://sal.arflabs.dev"
	// DefaultLogOrigin is the canonical checkpoint origin for the public SAL log.
	DefaultLogOrigin = "arflabs.dev/sal/v1"
)

// LogClient communicates with a SAL-log HTTP service.
type LogClient struct {
	BaseURL    string
	AuthToken  string
	HTTPClient *http.Client
}

// New creates a LogClient for the given SAL-log base URL and optional bearer token.
func New(baseURL, authToken string) *LogClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultLogURL
	}
	return &LogClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		AuthToken:  strings.TrimSpace(authToken),
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// SubmitRequest is the JSON envelope sent to POST /v1/submit.
type SubmitRequest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

// SubmitResponse is the JSON response returned by POST /v1/submit.
type SubmitResponse struct {
	LeafIndex     int64  `json:"leaf_index"`
	ReceivedAtUTC string `json:"received_at_utc"`
	CheckpointURL string `json:"checkpoint_url"`
}

// HealthResponse represents the result of GET /healthz.
type HealthResponse struct {
	Status     string `json:"status"`
	HTTPStatus int    `json:"-"`
}

// CheckpointResponse represents the parsed log checkpoint from GET /checkpoint.
type CheckpointResponse struct {
	Origin    string `json:"origin"`
	TreeSize  uint64 `json:"tree_size"`
	RootHash  string `json:"root_hash"`
	Signature string `json:"signature,omitempty"`
	Raw       string `json:"-"`
}

// Submit sends a canonicalized manifest and its Ed25519 signature to POST /v1/submit.
func (c *LogClient) Submit(ctx context.Context, canonicalManifest []byte, signatureBase64 string) (*SubmitResponse, error) {
	envelope := SubmitRequest{
		Manifest:  json.RawMessage(canonicalManifest),
		Signature: signatureBase64,
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("marshal submit envelope: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/submit", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create submit request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s/v1/submit: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read submit response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("log rejected submission (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var out SubmitResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode submit response: %w", err)
	}
	return &out, nil
}

// Healthz checks GET /healthz on the SAL-log server.
func (c *LogClient) Healthz(ctx context.Context) (*HealthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/healthz", nil)
	if err != nil {
		return nil, fmt.Errorf("create healthz request: %w", err)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s/healthz: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read healthz response: %w", err)
	}

	out := &HealthResponse{HTTPStatus: resp.StatusCode}
	if err := json.Unmarshal(body, out); err != nil || out.Status == "" {
		text := strings.TrimSpace(string(body))
		if text == "" {
			text = http.StatusText(resp.StatusCode)
		}
		out.Status = text
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return out, fmt.Errorf("healthz returned HTTP %d: %s", resp.StatusCode, out.Status)
	}
	return out, nil
}

// Checkpoint fetches and parses GET /checkpoint (supporting both JSON and C2SP signed note text formats).
func (c *LogClient) Checkpoint(ctx context.Context) (*CheckpointResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/checkpoint", nil)
	if err != nil {
		return nil, fmt.Errorf("create checkpoint request: %w", err)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s/checkpoint: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read checkpoint response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("checkpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	raw := string(body)
	trimmed := strings.TrimSpace(raw)

	// Try JSON format first.
	if strings.HasPrefix(trimmed, "{") {
		var cp CheckpointResponse
		if err := json.Unmarshal(body, &cp); err != nil {
			return nil, fmt.Errorf("decode JSON checkpoint: %w", err)
		}
		cp.Raw = raw
		return &cp, nil
	}

	// Parse C2SP signed checkpoint note format:
	//   <origin>\n
	//   <tree_size>\n
	//   <root_hash>\n
	//   \n
	//   — <signature>
	cp, err := parseCheckpointNote(raw)
	if err != nil {
		return nil, err
	}
	return cp, nil
}

func parseCheckpointNote(raw string) (*CheckpointResponse, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 3 {
		return nil, fmt.Errorf("invalid checkpoint format: expected at least 3 lines, got %d", len(lines))
	}
	treeSize, err := strconv.ParseUint(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse checkpoint tree size %q: %w", lines[1], err)
	}
	cp := &CheckpointResponse{
		Origin:   strings.TrimSpace(lines[0]),
		TreeSize: treeSize,
		RootHash: strings.TrimSpace(lines[2]),
		Raw:      raw,
	}
	for _, line := range lines[3:] {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "— ") || strings.HasPrefix(t, "-- ") {
			cp.Signature = t
			break
		}
	}
	return cp, nil
}

func (c *LogClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}
