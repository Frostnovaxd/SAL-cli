# SAL-cli (`sal`)

`sal` is the official open-source command-line interface for the **Software Authenticity Ledger (SAL)**. Distributed as a single static Go binary, it lets developers generate local Ed25519 signing keys, author and validate `manifest-v0.1` declarations, canonicalize and sign manifests using RFC 8785 (JCS), submit them to any `SAL-log` instance, and inspect log checkpoints.

## Installation

### From Source (Go 1.24+)

```bash
go install github.com/Frostnovaxd/SAL-cli/cmd/sal@latest
```

Or clone and build locally:

```bash
git clone https://github.com/Frostnovaxd/SAL-cli.git
cd SAL-cli
make build
./sal --help
```

### Cross-Compiling Release Binaries

```bash
make cross-compile
```

This builds static binaries in `dist/` for Linux (`amd64`, `arm64`), macOS (`amd64`, `arm64`), and Windows (`amd64`, `arm64`).

---

## Quickstart

```bash
# 1. Generate a local Ed25519 signing keypair (~/.sal/identity.key & identity.pub)
sal keygen --domain example.com

# 2. Publish the printed record at https://example.com/.well-known/sal.txt

# 3. Create sal-manifest.json in your project repository (interactive or --ai)
sal init

# 4. Validate the manifest against the embedded manifest-v0.1 schema
sal validate

# 5. Canonicalize (RFC 8785), sign, and submit to a SAL-log instance
sal submit --log-url https://sal-log.arflabs.dev --token "$SAL_AUTH_TOKEN"

# 6. Check log health and latest checkpoint
sal status --log-url https://sal-log.arflabs.dev --origin arflabs.dev/sal/v1
```

Browse submitted entries and checkpoints in the public explorer portal at [https://sal.arflabs.dev](https://sal.arflabs.dev).

---

## Command Reference

### Global Flags

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log-url` | `SAL_LOG_URL` | `https://sal-log.arflabs.dev` | Base URL of the target `SAL-log` instance |
| `--config` | — | `~/.sal/config.json` | Optional JSON config file for default `log_url`, `key_path`, and `token` |

Flag precedence: `--log-url` > `SAL_LOG_URL` > `~/.sal/config.json` > default (`https://sal-log.arflabs.dev`).

---

### `sal keygen`

Generates an Ed25519 signing keypair locally.

- Writes the private key (PKCS#8 PEM) to `~/.sal/identity.key` with strict `0600` permissions.
- Writes the base64 public key to `~/.sal/identity.pub`.
- Refuses to overwrite existing keys unless `--force` is passed.
- Prints the base64 public key and a ready-to-paste `/.well-known/sal.txt` snippet.

```bash
sal keygen
sal keygen --domain example.com --out ./keys/
sal keygen --force
```

---

### `sal init`

Scans the current directory locally to auto-detect:
- `git rev-parse HEAD` (`artifact_proof` with `type: "git_commit"`)
- SPDX license identifier from `LICENSE` / package metadata
- Primary programming languages from project files (`go.mod`, `package.json`, `Cargo.toml`, `pyproject.toml`, etc.)

#### Manual Mode (default)

Guides you interactively through picking a top-level domain from the embedded `taxonomy-v0.1.json`, selecting `domain_profile` (`general_software` or `game`), and entering your `target_user`, `problem_statement`, and 3–7 `functional_claims`.

```bash
sal init
```

#### AI-Assisted Mode (`--ai`)

Reads only your local `README.md` and top-level metadata files—raw source trees are never uploaded—and calls your own LLM API key (BYOK) to draft `sal-manifest.json`.

Supported providers:
- **OpenAI-compatible** (default, including OpenAI, OpenRouter, Ollama, vLLM, etc.)
- **Anthropic** (auto-detected when `SAL_AI_BASE_URL` contains `anthropic.com` or `SAL_AI_PROVIDER=anthropic`)
- **Gemini** (auto-detected when `SAL_AI_BASE_URL` contains `generativelanguage.googleapis.com` or `SAL_AI_PROVIDER=gemini`)

```bash
export SAL_AI_API_KEY="sk-..."
export SAL_AI_BASE_URL="https://api.openai.com/v1" # optional
export SAL_AI_MODEL="gpt-4o-mini"                  # optional

sal init --ai
```

Always review and edit `sal-manifest.json` before submitting.

---

### `sal validate [file]`

Validates a manifest JSON file (defaults to `sal-manifest.json`) against the embedded `manifest-v0.1.schema.json`. Prints field-level errors if invalid, or the RFC 8785 (JCS) canonicalized SHA-256 digest if valid.

```bash
sal validate
sal validate path/to/sal-manifest.json
```

---

### `sal submit [file]`

Validates the manifest (defaults to `sal-manifest.json`), canonicalizes it using RFC 8785 (JCS), signs the canonical bytes with your local Ed25519 private key, and submits `{ "manifest": ..., "signature": ... }` to `POST <log-url>/v1/submit`.

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log-url` | `SAL_LOG_URL` | `https://sal-log.arflabs.dev` | Target `SAL-log` URL |
| `--token` | `SAL_AUTH_TOKEN` | — | Bearer authentication token |
| `--key` | — | `~/.sal/identity.key` | Path to Ed25519 private key |

```bash
sal submit --log-url https://sal-log.arflabs.dev --token "$SAL_AUTH_TOKEN"
```

---

### `sal update <leaf_index>`

Submits an append-only `METADATA_UPDATE` event (`spec_version: "0.1.2"`) targeting an existing `SUBMISSION` leaf. Only mutable public project metadata fields can be updated; the signing key must match the Ed25519 public key of the original submission.

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--canonical-url` | — | — | Updated official public URL (repeatable) |
| `--homepage-url` | — | — | Updated primary public homepage URL |
| `--repository-url` | — | — | Updated public source repository URL |
| `--version` | — | — | Updated release or version string |
| `--license` | — | — | Updated SPDX license expression |
| `--key` | — | `~/.sal/identity.key` | Path to Ed25519 private key |
| `--log-url` | `SAL_LOG_URL` | `https://sal-log.arflabs.dev` | Target `SAL-log` URL |
| `--token` | `SAL_AUTH_TOKEN` | — | Bearer authentication token |
| `--dry-run` | — | `false` | Print validated, RFC 8785 canonicalized JSON without submitting |

```bash
# Preview the validated, canonicalized METADATA_UPDATE payload
sal update 42 \
  --canonical-url https://example.com \
  --canonical-url https://github.com/example/project \
  --version 1.1.0 \
  --dry-run

# Sign and submit the METADATA_UPDATE event to SAL-log
sal update 42 \
  --homepage-url https://example.com \
  --version 1.1.0 \
  --log-url https://sal-log.arflabs.dev \
  --token "$SAL_AUTH_TOKEN"
```

---

### `sal status`

Queries `<log-url>/healthz` and `<log-url>/checkpoint` and prints the log health status, origin, current tree size, and root hash. Pass `--origin` (or set `SAL_LOG_ORIGIN`) to verify the checkpoint origin independently of the serving hostname.

```bash
sal status --log-url https://sal-log.arflabs.dev --origin arflabs.dev/sal/v1
```

---

## Development

```bash
# Run unit tests
make test

# Run static analysis
make vet

# Build local binary
make build
```

## License

All public SAL repositories (`SAL-spec`, `SAL-log`, `SAL-indexer`, `SAL-cli`, `SAL-mcp`, `SAL-web`) are licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.
