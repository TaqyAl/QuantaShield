# CBOM integration contract

This is the initial QuantaShield integration profile for the existing VECTOR
0.5.0 pipeline. It documents current behavior and proposed handoff requirements;
it does not add a runtime validator or change scanner/scoring policy.
PQC-MAT / VECTOR attribution and the repository's AGPL-3.0 license are unchanged.

## Existing producer and consumer paths

| Stage | Existing code | Behavior |
| --- | --- | --- |
| Code inventory | `tor/vector_code/main.py:run` | Detects languages, builds CodeQL databases, runs inventory queries, and generates a CBOM |
| SARIF generation | `tor/vector_code/src/codeql_queries.py:run_query_sarif` | Runs CodeQL with snippets and SARIF category metadata |
| Code CBOM conversion | `tor/vector_code/src/cbom_generator.py:generate_cbom` | Calls the installed `cryptobom generate` CLI, then `normalise_file` |
| Draft compatibility | `tor/vector_code/src/cbom_normaliser.py:normalise` | Deep-copies the document, fixes legacy tokens, and moves detection context into occurrences |
| TLS inventory | `tor/vector_network/testssl_to_cbom.py:parse_testssl_json`, `generate_cbom` | Converts testssl.sh findings and local cipher/curve mappings into algorithms, certificates, and protocols |
| SSH inventory | `tor/vector_network/zgrab2_to_cbom.py:parse_zgrab2_ssh`, `generate_cbom` | Converts ZGrab2 output and CSV mappings into algorithms, key material, and a negotiated protocol suite |
| Risk annotation | `tor/vector_score/cbom_scorer.py:score_cbom` | Returns a deep copy with `pqcmat:` properties; reads classification from `algorithm_classifier.py` and its YAML catalog |
| Markdown report | `tor/vector_score/report_generator.py:generate_report` | Reads scored properties and source evidence, supporting canonical and legacy locations |
| Dashboard integration | `tor/gui/app.py:_score_cboms`, `_build_cbom_html` | Loads producer files, scores them, combines components, and renders/downloads CBOM and report views |

The CLI entry point remains `vector/cli.py:main`. No independent Migration
Planner module exists in this baseline. Current migration guidance is the
`pqcmat:recommended-migration` property emitted by the risk scorer.

## Supported format and validation levels

The supported interchange version is CycloneDX JSON **1.6**. The normative source
is the [official CycloneDX 1.6 JSON Schema](https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json).
Its external schema references include `spdx.schema.json` and
`jsf-0.82.schema.json` from the same specification release.

Keep three checks distinct:

1. JSON parsing: the file is syntactically valid JSON.
2. JSON Schema validation: field types, tokens, and permitted properties conform
   to the official 1.6 schema.
3. Integration semantics: identifiers are unique, references resolve, provenance
   survives scoring, and consumers receive the metadata they need.

The existing normalizer sets/fixes fields; it does **not** validate the complete
schema. No explicit complete-schema validation gate was found in the repository's
conversion/scoring handoff. Successful scoring does not prove schema validity.
The new integration tests check selected invariants at level 3 and basic envelope
fields. They do not replace level 2 or implement a second CycloneDX schema.

## Envelope and component handoff

| Field | CycloneDX / current integration expectation |
| --- | --- |
| `bomFormat` | Required by schema; must be `CycloneDX` |
| `specVersion` | Required by schema; this integration supports `1.6` |
| `$schema` | Optional declaration; the code normalizer sets the 1.6 schema URI; network producers currently omit it |
| `serialNumber` | Schema-optional; if present, must have the standard UUID URN shape; existing production converters emit it |
| `version` | Schema-optional, integer >= 1 if present; converters emit 1 |
| `metadata.component` | Application/service identity used by this integration; retain its name, type, description, and optional `bom-ref` |
| `metadata.timestamp` | Preserve the observed producer timestamp; scoring adds a separate timestamp property |
| `components` | List of discovered assets; an empty inventory is distinct from a scan failure |
| `components[].type` | Canonical crypto assets use `cryptographic-asset` |
| `components[].bom-ref` | Stable within the document and unique across its definitions; consumers must preserve it |
| `cryptoProperties.assetType` | `algorithm`, `certificate`, `protocol`, or `related-crypto-material` |
| `dependencies` | Optional dependency graph; preserve the application/component identities and referenced edges |

The populated producer examples in the tests must contain assets. This is a test
expectation for those inputs, not a claim that CycloneDX forbids empty inventories.
Use `tests/data/` for deliberately sanitized fixtures; never include private key
bytes, secrets, or real target inventories in new fixtures.

## Module responsibilities and fields

| Consumer / owner | Required handoff |
| --- | --- |
| Network Scanner / Al-Hassan | Canonical asset types, component name/ref, algorithm metadata when known, protocol/certificate/key links, target/service provenance |
| CBOM integration / Taqy | Preserve producer fields and source evidence; coordinate schema validation, fixture quality, reference integrity, and cross-module regression tests |
| Risk Scoring / Mohammed | Reads `name` (legacy `variant` fallback), `assetType`, `algorithmProperties.primitive`, and `parameterSetIdentifier`; adds risk/migration properties without replacing inventory |
| Migration Planner / Mohammed | Consume risk classification, score, rationale, migration guidance, and references by `bom-ref`; record unknown/missing evidence explicitly; do not infer that unsupported algorithms are safe |
| Dashboard / Baqir | Display canonical algorithm names, risk properties, and available provenance; keep algorithm details and downloadable CBOM intact |

Algorithm metadata belongs in `cryptoProperties.algorithmProperties`. Preserve
fields such as `primitive`, `parameterSetIdentifier`, `mode`, and `cryptoFunctions`
when present. Missing metadata remains unknown; do not synthesize a key size or
source location. The current classifier parses a supplied size as an integer
string; producers that include units need a coordinated compatibility decision.

Relationships must resolve to definitions in the same document, including:

- Dependency `ref`, `dependsOn`, and `provides` identifiers.
- Protocol `cipherSuites[].algorithms` references.
- Certificate `signatureAlgorithmRef` and `subjectPublicKeyRef`.
- Related material `algorithmRef`.
- VECTOR's existing `algorithmProperties.primitiveRefs` extension. Preserving an
  extension is a compatibility requirement, not a statement of schema validity.

Combining files requires a separate merge policy for document identities,
duplicate assets, reference collisions, dependencies, and provenance. Appending
component arrays alone does not establish a validated aggregate CBOM.

## Source locations and scored properties

Canonical code evidence is `component.evidence.occurrences`, with `location`,
optional `line`, and optional `additionalContext`. The normalizer converts legacy
`cryptoProperties.detectionContext` entries from `filePath` / `lineNumbers` to
that shape. It currently keeps only the first line number of each legacy entry.
Separate context entries are preserved separately. Scoring preserves existing
evidence; network inventories normally have no source-code locations.

For named algorithm assets, scoring adds these component properties:

- `pqcmat:risk-classification`
- `pqcmat:risk-score`
- `pqcmat:rationale`
- `pqcmat:recommended-migration`
- Zero or more `pqcmat:reference` entries

Metadata receives `pqcmat:scored-at` and `pqcmat:scorer-version`. Properties are
name/value objects; repeated reference properties must remain a list. Preserve
existing properties. Non-algorithm assets are retained without risk annotation.
The scorer also skips empty/`none` names. It appends annotations on every call;
idempotent rescoring is not currently guaranteed.

Use the existing catalog's classification and risk-score sets rather than a
second policy table. A migration planner needs to distinguish classification from
the coarse risk score, and must not silently reclassify assets.

## Audit findings requiring follow-up

These findings are documented without changing the other students' modules or
the existing fixtures:

- `tests/data/sample-short-frmt-cbom.json` is a legacy compatibility fixture.
  Its `crypto-asset` / related-material tokens need normalization. Its
  `serialNumber` is not a valid UUID URN and remains invalid after normalization.
- `tests/data/sample4risk-scorer-cbom.json` passes the official 1.6 schema, but
  its TLS suite references `algo-aes256-001` and `algo-sha256-001`, which are not
  defined components. Schema validation alone does not catch this linkage issue.
- The synthetic SSH example in `tests/test_cbom_contract.py` produces five schema
  errors before and after scoring: two occurrences of unsupported `keyagree`
  crypto-function values, an unsupported `ecc` primitive, and two objects with
  unsupported properties (`primitiveRefs`, and `macType` / `primitiveRefs`). Its
  references resolve and scoring works, but it is not a schema-valid 1.6 CBOM.
  Fixes belong to Al-Hassan's module and require separate approval. Do not drop
  linkage metadata merely to make validation pass; agree on a compatible mapping.
- Several scoring-fixture algorithms lack `parameterSetIdentifier`; scoring
  accepts them, but the inventory is insufficient for key-size-specific advice.
- TLS certificate key metadata currently uses values such as `2048 bits`, while
  the classifier's numeric range logic expects an integer string.
- Dashboard cards read source locations from legacy `detectionContext`; the
  report generator also supports canonical occurrences. Canonical locations can
  therefore survive scoring and reporting without appearing in the cards.
- `_score_cboms` appends components from additional CBOMs but does not implement
  complete dependency/provenance/reference reconciliation.

Taqy should coordinate fixture/schema and merge-policy work. Changes to network
metadata need Al-Hassan's review, scoring/size or rescoring semantics need
Mohammed's review, and dashboard evidence rendering needs Baqir's review and
explicit authorization before editing those modules.

## Running the initial tests

From the root, in the existing provisioned Dev Container:

```bash
poetry run python -m pytest -q tests/test_cbom_contract.py
poetry run python -m pytest -q tests/test_algorithm_classifier.py tests/test_cbom_scorer.py tests/test_cbom_generator.py tests/test_risk_report.py
```

The new suite reuses the real `generate_cbom`, `normalise`, network parsers and
constructors, `score_cbom`, and `generate_report`. It exercises local checked-in
SARIF and synthetic `example.invalid` / documentation-address network records.
It launches no scanners and requires no network. The installed `cryptobom` CLI
is required for code conversion; no mock replaces it.

The initial audit additionally used the already-installed `jsonschema` library
and official schema documents held in memory. No schemas or dependencies were
added to the repository. Repeat complete schema validation separately when the
inventory shape changes; an offline pinned-schema gate is future work.

Initial validation results against `origin/main` at `1ae1f2f`:

| Check | Result |
| --- | --- |
| New contract tests plus existing classifier/scorer/conversion/report suites | 72 passed |
| Legacy short fixture, official schema | 7 errors before normalization; 1 invalid serial number afterward |
| Existing scoring fixture, official schema | Pass before and after normalization; two dangling references found separately |
| Real local SARIF conversion after normalization, official schema | Pass |
| Synthetic TLS example, official schema | Pass before and after scoring |
| Synthetic SSH example, official schema | 5 errors before and after scoring; see follow-up above |

Passing the integration tests establishes the tested compatibility invariants.
It does not establish complete schema compliance for every producer or authorize
changes to scanner, scorer, planner, or dashboard modules.
