# anybike-config

Signed remote configuration for the AnyBike Connect app: recognition rules, driver switches, feature flags and texts. The design is "Remote configuration" in `docs/architecture.md` of the app repository.

This repository is public. Nothing in it may be secret or personal: no keys, no serial numbers, no Bluetooth addresses, no names.

## Layout

| Path | Contents |
| --- | --- |
| `config/` | Sources: `fingerprints.json` (a plain array of rules), `unknown-bike-hints.json`, `features.json`, `drivers/<id>.json`, `texts/<lang>.json`, and `meta.json` (minimum app version and key id; used for signing, never published) |
| `schema/` | JSON Schemas, draft 2020-12, one per file type, plus the manifest |
| `tools/` | The signing tool (`config.mjs`) and its library |
| `test/` | Tool tests |
| `dist/` | Signed output (git-ignored); this is what GitHub Pages serves |

Published at `https://predasorinionut.github.io/anybike-config/`: every file in `dist/` plus `manifest.json`.

## Changing the configuration through a PR

1. Branch from `main`, edit files under `config/`.
2. Run `npm ci`, then `npm run validate` and `npm test`.
3. Open a PR. CI validates every file against its schema. Review it like code.
4. When the PR is merged, the Publish workflow validates, signs with the secret `CONFIG_SIGNING_KEY` and publishes to GitHub Pages. The config version is the workflow run number, which restarts if the workflow file is renamed, and re-running an old run republishes old content.

Rules for schema and content changes:

- **Additive only.** Add optional properties and new entries; never rename, remove or change the meaning of an existing one. Schemas allow unknown properties, so an older app ignores what it does not know (CFG-05).
- Put `minAppVersion` on an entry that an older app cannot read, so it skips that entry. The manifest also carries a `minAppVersion` for the whole config, set in `config/meta.json`.
- `drivers/<id>.json` must have `"id": "<id>"`, and `texts/<lang>.json` must have `"lang": "<lang>"`.
- `enabled: false` in a driver file is the kill switch (CFG-04); give it a `disabledTextKey` so the app can tell the rider why.
- Changes to `allowedFrames` are writes to a device. They need the owner's approval and a matching driver spec in the app repository.

## The manifest and the signature

`manifest.json` has `schemaVersion`, `configVersion`, `minAppVersion`, `generatedAt`, `keyId`, `files` (path to `sha256` and `size`) and `signature`.

The signature is Ed25519 over the canonical JSON of the manifest without the `signature` field: keys sorted by code point at every level, no whitespace, UTF-8, integers only. The app rebuilds these bytes from the parsed manifest, verifies the signature with its embedded public key, then checks the hash of every file. Any mismatch rejects the whole config and the app keeps the last valid one.

Every manifest value, including any field added later, must be an ASCII string or an integer: no floats, no non-ASCII text, so the canonical bytes are the same in every language. The app must reject a manifest that contains duplicate object keys, since parsers disagree on which one wins.

A fixed test vector for `core/config` is in `test/vectors/canonical-v1.json`: an unsigned manifest, its canonical JSON and UTF-8 bytes (hex), a signature and the matching test public key. The test key pair was generated once and its private key discarded; it is test-only and is not the production key.

Keys are base64: the public key is the raw 32 bytes, the private key is PKCS#8 DER on one line.

## The tool

Node.js 20 or newer (`node tools/config.mjs ...`).

| Command | What it does |
| --- | --- |
| `validate` | Checks every file in `config/` against its schema |
| `keygen --private-stdout` | Creates a key pair. The private key goes to stdout (refused when stdout is a terminal, so it can only be piped) and the public key to stderr. Nothing is written to disk |
| `sign --config-version N` | Validates, copies the files to `dist/`, writes `dist/manifest.json`. The private key is read from the environment variable `CONFIG_SIGNING_KEY` |
| `public-key` | Prints the public key for `CONFIG_SIGNING_KEY` |
| `verify --public-key KEY` | Checks `dist/` the way the app does |

### Why Node.js

The tool has to run on macOS and on `ubuntu-latest` with no paid service and few dependencies. Node.js is preinstalled on GitHub's Ubuntu runners and is a one-line install on a Mac. Its standard library has Ed25519 and SHA-256, so signing and verifying need no package. The only dependencies are `ajv` and `ajv-formats` for JSON Schema 2020-12, both widely used and pinned by `package-lock.json`. A Python tool would need `cryptography` and `jsonschema`, and a Kotlin tool would need a JVM and Gradle in a repository that is otherwise just JSON.

## First-time setup (owner only)

Done once, by the repository owner, on the Mac. Nothing here is automated, and no key is ever stored in the repository.

1. Generate the key pair and send the private key straight into the secret. The terminal shows only the public key:

   ```
   cd anybike-config && npm ci
   node tools/config.mjs keygen --private-stdout | gh secret set CONFIG_SIGNING_KEY --env config-signing --repo predasorinionut/anybike-config
   ```

   The secret lives in the `config-signing` environment, which allows deployments from `main` only, so a workflow run from another branch cannot read it. The environment already exists; if it does not, create it with a deployment branch policy limited to `main` (Settings, Environments) before setting the secret.

2. Copy the public key printed on the terminal (`public key: ...`) and give it to the app repository, which embeds it.
3. In the repository settings, Pages, set Source to "GitHub Actions".
4. Start the first publish with "Run workflow" (`workflow_dispatch`) or a push to `main`; do not re-run an old run.

Until the secret exists, the Publish workflow ends with a warning and publishes nothing. It never publishes unsigned output.

### Key rotation

The app embeds the current public key and a next key. To rotate: generate a new pair the same way into the secret, set `keyId` in `config/meta.json` to the new key's id, and ship an app release that already embeds the new public key before switching.
