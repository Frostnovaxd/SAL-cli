package schemas

import _ "embed"

// ManifestV01 contains the embedded manifest-v0.1.schema.json specification.
//
//go:embed manifest-v0.1.schema.json
var ManifestV01 []byte

// EventsV01 contains the embedded events-v0.1.schema.json specification.
//
//go:embed events-v0.1.schema.json
var EventsV01 []byte

// TaxonomyV01 contains the embedded taxonomy-v0.1.json domain definitions.
//
//go:embed taxonomy-v0.1.json
var TaxonomyV01 []byte
