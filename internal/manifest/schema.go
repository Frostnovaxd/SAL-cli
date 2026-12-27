package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/gowebpki/jcs"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Frostnovaxd/SAL-cli/schemas"
)

const (
	// SchemaVersion is the supported SAL manifest schema version.
	SchemaVersion = "manifest-v0.1"
	// DefaultManifestFile is the default manifest filename in a project root.
	DefaultManifestFile = "sal-manifest.json"
)

// Manifest represents a SAL manifest-v0.1 document.
type Manifest struct {
	SchemaVersion string        `json:"schema_version"`
	Project       Project       `json:"project"`
	Publisher     Publisher     `json:"publisher"`
	ArtifactProof ArtifactProof `json:"artifact_proof"`
	Claims        Claims        `json:"claims"`
	CreatedAtUTC  string        `json:"created_at_utc"`
}

// Project describes the software project being attested.
type Project struct {
	Name             string   `json:"name"`
	Description      string   `json:"description,omitempty"`
	RepositoryURL    string   `json:"repository_url,omitempty"`
	HomepageURL      string   `json:"homepage_url,omitempty"`
	License          string   `json:"license"`
	PrimaryLanguages []string `json:"primary_languages"`
	Domain           string   `json:"domain"`
	Tags             []string `json:"tags,omitempty"`
	DomainProfile    string   `json:"domain_profile"`
}

// Publisher identifies the entity signing the manifest.
type Publisher struct {
	Domain    string `json:"domain"`
	PublicKey string `json:"public_key"`
	Contact   string `json:"contact,omitempty"`
}

// ArtifactProof cryptographically binds the manifest to a concrete artifact or commit.
type ArtifactProof struct {
	Type          string `json:"type"`
	Value         string `json:"value"`
	RepositoryURL string `json:"repository_url,omitempty"`
}

// Claims holds the publisher's verifiable declarations about the software.
type Claims struct {
	TargetUser       string       `json:"target_user"`
	ProblemStatement string       `json:"problem_statement"`
	FunctionalClaims []string     `json:"functional_claims"`
	NonGoals         []string     `json:"non_goals,omitempty"`
	GameProfile      *GameProfile `json:"game_profile,omitempty"`
}

// GameProfile holds optional metadata when domain_profile is "game".
type GameProfile struct {
	Genre        string   `json:"genre,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	Engine       string   `json:"engine,omitempty"`
	Monetization string   `json:"monetization,omitempty"`
}

// Taxonomy represents the embedded taxonomy-v0.1.json catalog.
type Taxonomy struct {
	Version string           `json:"version"`
	Domains []TaxonomyDomain `json:"domains"`
}

// TaxonomyDomain defines a single top-level domain and its suggested tags.
type TaxonomyDomain struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	SuggestedTags []string `json:"suggested_tags"`
}

// FieldError describes a single schema validation error at a JSON field path.
type FieldError struct {
	Path    string
	Message string
}

func (e FieldError) String() string {
	if e.Path == "" || e.Path == "/" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Path, e.Message)
}

// ValidationErrors aggregates field-level schema validation errors.
type ValidationErrors struct {
	Errors []FieldError
}

func (v *ValidationErrors) Error() string {
	lines := make([]string, 0, len(v.Errors))
	for _, e := range v.Errors {
		lines = append(lines, e.String())
	}
	return strings.Join(lines, "\n")
}

// LoadTaxonomy parses and returns the embedded taxonomy-v0.1 catalog.
func LoadTaxonomy() (*Taxonomy, error) {
	var t Taxonomy
	if err := json.Unmarshal(schemas.TaxonomyV01, &t); err != nil {
		return nil, fmt.Errorf("parse embedded taxonomy: %w", err)
	}
	return &t, nil
}

var (
	compiledSchemaOnce sync.Once
	compiledSchema     *jsonschema.Schema
	compiledSchemaErr  error
)

func getCompiledSchema() (*jsonschema.Schema, error) {
	compiledSchemaOnce.Do(func() {
		schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ManifestV01))
		if err != nil {
			compiledSchemaErr = fmt.Errorf("unmarshal embedded schema: %w", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.AssertFormat()
		const schemaURL = "https://sal.dev/schemas/manifest-v0.1.schema.json"
		if err := compiler.AddResource(schemaURL, schemaDoc); err != nil {
			compiledSchemaErr = fmt.Errorf("register embedded schema: %w", err)
			return
		}
		compiledSchema, compiledSchemaErr = compiler.Compile(schemaURL)
	})
	return compiledSchema, compiledSchemaErr
}

// Validate validates raw JSON bytes against the embedded manifest-v0.1.schema.json.
func Validate(rawJSON []byte) error {
	sch, err := getCompiledSchema()
	if err != nil {
		return err
	}

	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawJSON))
	if err != nil {
		return fmt.Errorf("invalid JSON syntax: %w", err)
	}

	if err := sch.Validate(instance); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			fieldErrs := collectFieldErrors(ve)
			if len(fieldErrs) > 0 {
				return &ValidationErrors{Errors: fieldErrs}
			}
		}
		return err
	}
	return nil
}

func collectFieldErrors(ve *jsonschema.ValidationError) []FieldError {
	if len(ve.Causes) == 0 {
		path := "/" + strings.Join(ve.InstanceLocation, "/")
		msg := ""
		if ve.ErrorKind != nil {
			msg = fmt.Sprint(ve.ErrorKind)
		} else {
			msg = ve.Error()
		}
		return []FieldError{{Path: path, Message: msg}}
	}

	var out []FieldError
	for _, cause := range ve.Causes {
		out = append(out, collectFieldErrors(cause)...)
	}
	return out
}

// Canonicalize transforms JSON bytes into RFC 8785 (JCS) canonical JSON.
func Canonicalize(rawJSON []byte) ([]byte, error) {
	canonical, err := jcs.Transform(rawJSON)
	if err != nil {
		return nil, fmt.Errorf("canonicalize JSON (RFC 8785): %w", err)
	}
	return canonical, nil
}

// DigestSHA256 returns the hex-encoded SHA-256 digest of canonical manifest bytes.
func DigestSHA256(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}
