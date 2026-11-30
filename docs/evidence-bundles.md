# Evidence bundles: portable, integrity-checked review artifacts

An evidence bundle is one JSON file that carries a saved CodeProof report and,
optionally, files you explicitly choose to embed alongside it. It makes a scan
result easy to hand to a reviewer without rerunning checks, and it records a
SHA-256 checksum so changes after creation are detectable.

It is **not a signature**. The checksum proves integrity of the bytes; it does
not prove who created the bundle, that the checks were honest, or that the code
is correct. Anyone with the file can rewrite both the content and the checksum.
Use the original saved report as the authoritative evidence.

## Use it

```bash
# Save a report first
codeproof scan . --format json

# Bundle it, optionally embedding review artifacts
codeproof bundle create .codeproof/reports/codeproof-report.json \
  --output review.json --name release \
  --artifact policy:.codeproof.yml \
  --artifact coverage:coverage.xml

# Inspect and verify before relying on it
codeproof bundle inspect review.json
codeproof bundle inspect review.json --json
codeproof bundle verify review.json
```

`--artifact` takes `ROLE:PATH`, where the path is relative to `--root` (default
`.`). If the role is omitted, `evidence` is used. Roles are short lowercase
labels such as `policy`, `coverage`, `log` or `evidence`. Files are embedded as
base64 text and are never executed.

`bundle create` and `bundle inspect` fail with exit **2** on invalid input.
`bundle verify` exits **0** when the bundle is internally consistent and **2**
when it is invalid or changed. Verification never runs checks, extracts files,
executes repository code or accesses the network.

## In the workspace (Web and Desktop)

The **Scan history** page has an **Evidence bundles** panel in both launch modes.
Choose a completed run, enter a name, optionally add a description and
`ROLE:PATH` artifact lines (one per line), then select **Create bundle**. The
bundle is stored as `.codeproof/bundles/<name>.json`. The same panel lists saved
bundles (up to 50), shows checksum/artifact/report metadata, and offers
**Inspect**, **Verify** and **Download JSON**. Use **Replace** only when you
intentionally want a new snapshot under an existing name.

Web and Desktop use the same loopback API and the same bundle engine as the CLI:

- `GET /api/bundles` lists bounded metadata; `GET /api/bundles/<name>` inspects
  one bundle and `GET /api/bundles/<name>/download` returns the bounded JSON as
  an attachment.
- `POST /api/bundles` creates a bundle and `POST /api/bundles/verify` rechecks
  checksums. Both mutations require the per-session token, permitted Host and
  matching Origin when present.
- Names, descriptions, artifact lines, list length, bundle size and artifact
  paths are bounded. Paths remain relative to the repository and symlinks are
  rejected. A changed bundle is listed as unverified instead of crashing the UI.
- A verified status still means only "these bytes match the recorded checksums".
  It is not a signature, identity proof or guarantee about the scanned code.

## JSON contract (schema 1.0)

```json
{
  "schema_version": "1.0",
  "kind": "codeproof-evidence-bundle",
  "name": "release",
  "description": "Release evidence",
  "created_at": "2026-01-01T00:00:00+00:00",
  "codeproof_version": "1.6.0",
  "report_sha256": "2cf2...9d41",
  "bundle_sha256": "7a11...b0e5",
  "report": { "...": "full schema 1.1 ScanReport" },
  "artifacts": [
    {
      "path": "coverage.xml",
      "role": "coverage",
      "media_type": "application/octet-stream",
      "size": 21,
      "sha256": "b94d...5b0f",
      "content_base64": "PGNvdmVyYWdlPjwvY292ZXJhZ2U+Cg=="
    }
  ]
}
```

`report_sha256` covers the report object serialized with sorted keys, compact
separators and UTF-8. `bundle_sha256` covers every other field with the same
canonical serialization. Each artifact also records its own SHA-256 and byte
size, checked against the decoded bytes. Verification uses constant-time
comparisons, rejects non-canonical base64, duplicate paths and unknown fields,
and bounds the bundle to 5 MB, each artifact to 1 MB and the set to 20 files.

## What a review can conclude

- `bundle verify` PASS means the bundle's report and artifacts still match the
  checksums recorded inside it.
- The embedded `report` is a schema 1.1 `ScanReport`, including check results,
  findings, raw evidence, limitations, next actions and any policy-pack
  provenance recorded at scan time.
- The report is a snapshot. Source changes, dependency changes and different
  tool versions can change a later scan.

## Limits

- A checksum detects edits after creation but does not authenticate the creator
  or establish a chain of trust.
- The bundle is a portable view, not a secure envelope. Anyone with the file can
  read it and can rewrite both content and checksums.
- Embedded artifacts are opaque bytes to CodeProof; it does not parse, validate
  or execute them. Review them yourself.
- Artifact paths must stay inside the repository, may not be symlinks and are
  stored as relative labels so absolute local paths are not exposed.
- A passing report means the configured checks passed under the recorded
  policy. It is not a correctness, security or compliance certification.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
