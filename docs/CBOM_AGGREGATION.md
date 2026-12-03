# CBOM aggregation engine

`vector/cbom_aggregation.py` provides an independent library API inside the
already-packaged `vector` namespace. It does not change the CLI, normalizer,
network scanner, scoring engine, dashboard, dependency files, or existing PRs.
PR #2's contract is a provisional reference rather than a merged dependency.

## API and validation boundary

```python
from vector.cbom_aggregation import CBOMSource, aggregate_cboms

combined = aggregate_cboms(
    [
        CBOMSource(source_id="code", session_id="scan-42", document=code_cbom),
        CBOMSource(source_id="tls", session_id="scan-42", document=tls_cbom),
    ],
    session_id="scan-42",
    validate=cyclonedx_16_validator.validate,
)
```

`aggregate_cboms(sources, *, session_id, validate) -> dict` requires:

- A non-empty sequence of `CBOMSource` records with unique, non-empty source IDs.
- One non-empty session ID matching every source record.
- Plain JSON objects containing canonical CycloneDX 1.6 documents.
- A trusted, complete CycloneDX 1.6 validator that returns `None` or raises,
  such as a configured `jsonschema.Draft7Validator.validate`. A boolean predicate
  such as `is_valid` is rejected.

The injected validator is mandatory. The engine has no optional imports,
dependency installation, schema downloads, file discovery, or fallback validation.
Callers own the validator and its offline schema registry. A misconfigured or
no-op callback cannot establish schema compliance. The schema is applied to each
input and the output; semantic identifier/reference checks are additional.

Errors raise `CBOMAggregationError`, identifying the source and the reason.
Schema errors include the validator's field path/message. No partial aggregate
is returned, invalid SSH fields are not removed, and no legacy normalization or
key-size/classification repair is attempted. Inputs are JSON-snapshotted first;
working documents and values passed to the validator are independent copies.

## Collision and evidence behavior

Every supplied definition receives an input-specific namespace, even when there
is no collision. Input index `0` maps `asset` to `qs:0:asset`; input index `1`
maps it to `qs:1:asset`. Duplicate definitions within one input are rejected.
Definitions nested in supported evidence or license data are also namespaced.

Only known reference fields are rewritten. A name, description, property value,
source path, source snippet, or other ordinary string equal to `asset` remains
unchanged. Cryptographic fields, occurrences, and existing properties survive.
Nothing is deduplicated by algorithm name, source path, hash, or shared serial
number. Two equivalent inputs with different source IDs remain two inventories.

The engine assigns identifiers to components lacking optional `bom-ref` values.
Each input's metadata application is copied as a top-level source application;
if absent, a clearly labelled source container is created from `source_id`.
This is aggregation bookkeeping, not an inferred discovered asset. All original
assets remain top-level so the existing scorer can process them without changes.

Existing dependency entries are copied and remapped, including `ref`, `dependsOn`,
and `provides`. Duplicate dependency records for one `ref` are rejected rather
than merged. No synthetic dependency edges are invented. Supported crypto links:

- Certificate `signatureAlgorithmRef` and `subjectPublicKeyRef`.
- Material `algorithmRef` and `securedBy.algorithmRef`.
- Protocol cipher-suite algorithm lists, `cryptoRefArray`, and the five
  `ikev2TransformTypes` reference arrays.

Every supported link must resolve within its own source document. A reference
missing from one input never binds to a coincidentally matching ID in another.
The engine checks identifier existence, not every domain-specific interpretation
of the referenced object or the cryptographic accuracy of producer findings.

## Provenance and scan-session isolation

Output metadata has a new UUID URN, version 1, aggregation timestamp, and a
`QuantaShield aggregate` application. Original document identities and timestamps
remain in provenance records instead of being overwritten or conflated.

`metadata.properties` contains:

- `quantashield:aggregation:session-id`: the selected scan-session ID.
- One `quantashield:aggregation:source` JSON-valued property per input, containing
  its source/session IDs, semantic document SHA-256, original envelope (including
  metadata and top-level properties), source application reference, and ref map.

Each copied top-level component has source/session properties, plus its original
reference when supplied. These use the reserved `quantashield:aggregation:`
namespace. Existing properties are retained. Already-aggregated inputs using this
namespace are rejected to prevent ambiguous nested provenance.

The SHA-256 is over sorted-key JSON serialization of the document, not its
original file bytes. Reference namespacing is deterministic for a fixed ordered
input list; the aggregate UUID and timestamp are newly generated on every call.

The engine accepts documents only, never directories or glob patterns. The caller
must select exact files from one scan record and provide truthful session labels.
It cannot infer the true scan session from mislabeled data. In particular, this
module does not make the GUI's existing global result-file discovery safe; that
separate integration needs Baqir's authorization and review.

## Explicit supported profile and limitations

This initial profile supports flat `components`, application metadata, properties,
and optional dependencies. Top-level accepted fields are `$schema`, `bomFormat`,
`specVersion`, `serialNumber`, `version`, `metadata`, `components`, `dependencies`,
and `properties`. An explicit component list is required; an empty inventory is
permitted, while an empty sequence of inputs is an error.

The following schema-valid features are deliberately rejected until their merge
and reference semantics are implemented:

- Other envelope sections, including services, vulnerabilities, compositions,
  annotations, formulations, and document signatures.
- Nested component trees, pedigrees, model cards, component data, release notes,
  and component signatures.
- Evidence sections other than occurrences.
- Additional identifier definitions outside inventory components and the
  metadata application (for example tool components with their own `bom-ref`).
- External/unresolved links in supported internal-reference fields and nested
  aggregates with reserved aggregation provenance.

No unsupported field is silently discarded. Original metadata not promoted to
the aggregate envelope is retained as JSON provenance, with its original values.
Output remains CycloneDX 1.6-compatible for supported, valid inputs when a correct
complete validator is supplied. This is not a general merger for every CycloneDX
feature, a schema repair tool, or a deduplication engine.

Current SSH output contains unsupported tokens/properties (`ecc`, `keyagree`,
`primitiveRefs`, `macType`) and is rejected by the full validator. Fixes belong
to Al-Hassan. A legacy invalid UUID or a dangling relationship is also rejected;
normalization and fixture repairs must be explicit upstream tasks.

## Integration handoff

Mohammed can call `score_cbom(combined)` after successful aggregation. Source
application components are not algorithms and remain unannotated; crypto assets
stay flat, with their original algorithm metadata. Scoring must retain the
provenance properties and namespaced refs. Existing risk-policy limitations,
such as interpreting key sizes with units, remain separate concerns.

Baqir should pass the exact CBOM list associated with one scan/session instead of
using broad filesystem globs. Display source labels, show validation failures,
and preserve the aggregate's provenance in downloads. This work does not wire
the engine into `_score_cboms` or modify existing dashboard behavior.

No shared-file change is needed for this standalone API. CLI, automatic GUI
integration, schema policy, and broader merge semantics require a separate scope.

## Offline validation tests

`tests/test_cbom_aggregation.py` uses the existing real code/TLS/SSH conversion
functions, local SARIF fixtures, and synthetic documentation-domain data. It
also tests full input/output schema validity, collisions, all supported crypto
reference paths, dependencies, evidence, provenance, mixed-session rejection,
malformed inputs, invalid SSH, and input immutability.

Official schema test resources and their upstream Apache license are vendored in
`tests/data/cyclonedx-1.6/` at a pinned revision. They are validation data rather
than installed dependencies. The test registry forbids remote retrieval.
The engine itself uses only the Python standard library.

Run in an environment with the existing `pytest`, `jsonschema`, and `referencing`
packages visible, plus the installed `cryptobom` CLI:

```bash
python -m pytest -q tests/test_cbom_aggregation.py
```

The supplied image has pytest in Poetry's environment and jsonschema in the
system environment. For the audit, both installed locations were made visible to
one disposable container process. No dependency files or environments were
changed. The repository was mounted read-only, network disabled, and temporary
conversion files kept under the container's disposable `/tmp`.
