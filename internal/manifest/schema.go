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
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/Frostnovaxd/SAL-cli/schemas"
)

const (
	// SpecVersion is the default SAL manifest specification version.
	SpecVersion = "0.1.1"
	// MetadataUpdateSpecVersion is the SAL specification version for METADATA_UPDATE events.
	MetadataUpdateSpecVersion = "0.1.2"
	// EventTypeSubmission is the SAL log event discriminator for functional manifests.
	EventTypeSubmission = "SUBMISSION"
	// EventTypeMetadataUpdate is the SAL log event discriminator for append-only metadata updates.
	EventTypeMetadataUpdate = "METADATA_UPDATE"
	// DefaultManifestFile is the default manifest filename in a project root.
	DefaultManifestFile = "sal-manifest.json"
)

// Manifest represents a SAL Functional Manifest (v0.1 / v0.1.1).
type Manifest struct {
	SpecVersion   string           `json:"spec_version"`
	EventType     string           `json:"event_type"`
	Project       Project          `json:"project"`
	Signer        Signer           `json:"signer"`
	Taxonomy      ManifestTaxonomy `json:"taxonomy"`
	Claims        Claims           `json:"claims"`
	Technical     Technical        `json:"technical"`
	DomainProfile json.RawMessage  `json:"domain_profile"`
}

// Project describes public metadata identifying the software project.
type Project struct {
	Name          string   `json:"name"`
	Version       string   `json:"version,omitempty"`
	URL           string   `json:"url,omitempty"`
	HomepageURL   string   `json:"homepage_url,omitempty"`
	RepositoryURL string   `json:"repository_url,omitempty"`
	CanonicalURLs []string `json:"canonical_urls,omitempty"`
	License       string   `json:"license"`
}

// Signer identifies the cryptographic identity signing the manifest.
type Signer struct {
	KeyAlgorithm   string          `json:"key_algorithm"`
	PublicKey      string          `json:"public_key"`
	IdentityProofs []IdentityProof `json:"identity_proofs,omitempty"`
	Signature      string          `json:"signature,omitempty"`
}

// IdentityProof binds the signer's public key to a domain or Git identity.
type IdentityProof struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ManifestTaxonomy is Layer 1: fixed domain + folksonomy tags.
type ManifestTaxonomy struct {
	Domain        string   `json:"domain"`
	CPCCode       string   `json:"cpc_code,omitempty"`
	Tags          []string `json:"tags"`
	CandidateTags []string `json:"candidate_tags,omitempty"`
}

// Claims is Layer 2: strictly descriptive functional claims.
type Claims struct {
	TargetUser       string   `json:"target_user"`
	ProblemStatement string   `json:"problem_statement"`
	FunctionalClaims []string `json:"functional_claims"`
}

// Technical is Layer 3: implementation stack and cryptographic artifact proof.
type Technical struct {
	Languages     []string      `json:"languages"`
	Platforms     []string      `json:"platforms"`
	Interfaces    []string      `json:"interfaces"`
	ArtifactProof ArtifactProof `json:"artifact_proof"`
}

// ArtifactProof cryptographically commits to a concrete artifact or git commit.
type ArtifactProof struct {
	Type string `json:"type"`
	Hash string `json:"hash"`
}

// MetadataUpdateEvent represents a SAL METADATA_UPDATE event (v0.1.2).
type MetadataUpdateEvent struct {
	SpecVersion           string          `json:"spec_version"`
	EventType             string          `json:"event_type"`
	TargetLeafIndex       int64           `json:"target_leaf_index"`
	UpdatedProject        *UpdatedProject `json:"updated_project,omitempty"`
	UpdatedIdentityProofs []IdentityProof `json:"updated_identity_proofs,omitempty"`
	Signer                Signer          `json:"signer"`
}

// UpdatedProject contains mutable public project metadata fields overlaid onto a target SUBMISSION.
type UpdatedProject struct {
	Version       string   `json:"version,omitempty"`
	HomepageURL   string   `json:"homepage_url,omitempty"`
	RepositoryURL string   `json:"repository_url,omitempty"`
	CanonicalURLs []string `json:"canonical_urls,omitempty"`
	License       string   `json:"license,omitempty"`
}

// GeneralSoftwareProfile is Layer 4 for general software projects.
type GeneralSoftwareProfile struct {
	ProfileType      string   `json:"profile_type"`
	DeploymentModel  string   `json:"deployment_model"`
	DataPersistence  string   `json:"data_persistence,omitempty"`
	Extensibility    []string `json:"extensibility,omitempty"`
	PrimaryWorkflows []string `json:"primary_workflows"`
}

// GameProfile is Layer 4 for game projects.
type GameProfile struct {
	ProfileType          string   `json:"profile_type"`
	Genre                []string `json:"genre"`
	DimensionPerspective string   `json:"dimension_perspective"`
	ArtStyle             string   `json:"art_style"`
	CoreLoop             string   `json:"core_loop"`
	Monetization         string   `json:"monetization"`
	MultiplayerMode      string   `json:"multiplayer_mode,omitempty"`
	Engine               string   `json:"engine,omitempty"`
}

// Taxonomy represents the embedded taxonomy-v0.1.json catalog.
type Taxonomy struct {
	TaxonomyVersion string           `json:"taxonomy_version"`
	Description     string           `json:"description"`
	Domains         []TaxonomyDomain `json:"domains"`
}

// TaxonomyDomain defines a single top-level domain and its curated starter tags.
type TaxonomyDomain struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	DefaultProfile string   `json:"default_profile"`
	CPCReferences  []string `json:"cpc_references"`
	StarterTags    []string `json:"starter_tags"`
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

const (
	manifestSchemaURL = "https://raw.githubusercontent.com/Frostnovaxd/SAL-spec/main/schemas/manifest-v0.1.schema.json"
	eventsSchemaURL   = "https://raw.githubusercontent.com/Frostnovaxd/SAL-spec/main/schemas/events-v0.1.schema.json"
)

var (
	compiledSchemaOnce sync.Once
	compiledSchema     *jsonschema.Schema
	compiledSchemaErr  error

	compiledEventsOnce sync.Once
	compiledEvents     *jsonschema.Schema
	compiledEventsErr  error

	errMsgPrinter = message.NewPrinter(language.English)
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
		if err := compiler.AddResource(manifestSchemaURL, schemaDoc); err != nil {
			compiledSchemaErr = fmt.Errorf("register embedded schema: %w", err)
			return
		}
		compiledSchema, compiledSchemaErr = compiler.Compile(manifestSchemaURL)
	})
	return compiledSchema, compiledSchemaErr
}

func getCompiledEventsSchema() (*jsonschema.Schema, error) {
	compiledEventsOnce.Do(func() {
		manifestDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ManifestV01))
		if err != nil {
			compiledEventsErr = fmt.Errorf("unmarshal embedded manifest schema: %w", err)
			return
		}
		eventsDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EventsV01))
		if err != nil {
			compiledEventsErr = fmt.Errorf("unmarshal embedded events schema: %w", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.AssertFormat()
		if err := compiler.AddResource(manifestSchemaURL, manifestDoc); err != nil {
			compiledEventsErr = fmt.Errorf("register embedded manifest schema: %w", err)
			return
		}
		if err := compiler.AddResource(eventsSchemaURL, eventsDoc); err != nil {
			compiledEventsErr = fmt.Errorf("register embedded events schema: %w", err)
			return
		}
		compiledEvents, compiledEventsErr = compiler.Compile(eventsSchemaURL)
	})
	return compiledEvents, compiledEventsErr
}

// Validate validates raw JSON bytes against the embedded manifest-v0.1.schema.json.
func Validate(rawJSON []byte) error {
	sch, err := getCompiledSchema()
	if err != nil {
		return err
	}
	return validateAgainst(sch, rawJSON)
}

// ValidateEvent validates raw JSON bytes against the embedded events-v0.1.schema.json.
func ValidateEvent(rawJSON []byte) error {
	sch, err := getCompiledEventsSchema()
	if err != nil {
		return err
	}
	return validateAgainst(sch, rawJSON)
}

func validateAgainst(sch *jsonschema.Schema, rawJSON []byte) error {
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
			msg = ve.ErrorKind.LocalizedString(errMsgPrinter)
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
