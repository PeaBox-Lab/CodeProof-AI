# Policy packs: shareable policy with provenance

A policy pack is a plain JSON file that captures an **effective** CodeProof
policy plus metadata about where it came from. It lets a team review one policy
artifact, copy it between repositories, and verify that no one changed the
policy bytes in transit.

It is **not a signature**. The checksum proves file integrity; it does not
prove who created the pack, that the policy is good, or that a scan result is
correct.

## Use it

```bash
# Package the effective policy of a repository
codeproof pack create . --output team.codeproof-pack.json \
  --name team --version 1.0.0 --description "Reviewed CI policy"

# Inspect metadata and verify integrity
codeproof pack inspect team.codeproof-pack.json
codeproof pack inspect team.codeproof-pack.json --json
codeproof pack verify team.codeproof-pack.json

# Show or run the exact verified policy
codeproof policy . --pack team.codeproof-pack.json --json
codeproof scan . --pack team.codeproof-pack.json --format all
```

`pack create` and `policy --pack` fail with exit **2** on invalid input.
`pack verify` exits **0** when the checksum and policy schema are valid and **2**
when they are not. `scan --pack` follows the normal scan contract: **0** policy
passed, **1** policy failed, **2** invalid input.

To preserve provenance, `--pack` cannot be combined with `--config`, `--preset`,
`--checks`, `--fail-under` or `--plugin`. Runtime options that do not change the
policy, such as `--jobs`, `--format` and `--cache`, remain available.

## JSON contract (schema 1.0)

```json
{
  "schema_version": "1.0",
  "kind": "codeproof-policy-pack",
  "name": "team",
  "version": "1.0.0",
  "description": "Reviewed CI policy",
  "generated_at": "2026-01-01T00:00:00+00:00",
  "codeproof_version": "1.2.0",
  "policy_sha256": "b94d...5b0f",
  "policy": {
    "version": 1,
    "fail_under": 80,
    "required_tools": ["ruff", "pytest"],
    "checks": {}
  }
}
```

`policy_sha256` is SHA-256 over the policy object serialized with sorted keys,
compact separators and UTF-8. Changing any policy field invalidates the pack.
The pack reader is bounded to 1 MB, rejects unknown fields and schema versions,
requires the policy to validate against the current policy model, and uses a
constant-time checksum comparison.

## Reports and CI

When a scan uses a verified pack, the report gains an additive `policy_pack`
object with the pack name, version, checksum, source filename and the explicit
note `"signature": "none; checksum integrity only"`. Report limitations state
that the checksum is not a signature.

The GitHub Action accepts `policy-pack` as an optional input. It is mutually
exclusive with `preset`; when set, the pack threshold replaces `fail-under`.

## Limits

- A checksum detects accidental or deliberate edits after creation. It does not
  authenticate the creator or establish a chain of trust.
- The policy is a snapshot. Changes to source, dependencies or installed tools
  can still change scan results.
- Pack verification does not run checks, execute repository code or access the
  network.
- Plugin names in a pack are still explicit opt-ins. Installing a plugin grants
  it the privileges of the CodeProof process; review the adapter before use.
- A passing scan still means only that the configured checks passed under that
  policy. It is not a correctness, security or compliance certification.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
