# cdx-convert - CycloneDX converter

`cdx-convert` converts an existing CycloneDX BOM into SPDX 3.0.1 JSON-LD, or
into a different CycloneDX specification version.

It is distributed with `@cdxgen/cdxgen` alongside `cdxgen`, `cdx-sign`,
`cdx-verify`, and `cdx-validate`. It is also published as a standalone binary
via the `binary-builds` workflow.

## Scope and supported versions

`cdx-convert` supports two conversion paths, selected with `--to`:

| `--to`                    | Input spec versions   | Output                             |
| ------------------------- | --------------------- | ---------------------------------- |
| `spdx` (default)          | `1.6`, `1.7`, `2.0`   | SPDX `3.0.1` JSON-LD               |
| `2.0`                     | `1.6`, `1.7`, `2.0`   | CycloneDX `2.0`                    |
| another CycloneDX version | any cdxgen supports   | CycloneDX at the requested version |

Input is CycloneDX JSON or protobuf (`.cdx`, `.cdx.bin`, `.proto`) with
`bomFormat: "CycloneDX"`, or a CycloneDX 2.0 JSON document (`specFormat`). If
the input is not CycloneDX, the command fails with a clear error. For the SPDX
path and for `--to 2.0`, a `specVersion` other than `1.6`, `1.7` or `2.0` also
fails; convert an older BOM with `--to 1.7` first.

## Quick start

```shell
# Convert bom.json (CycloneDX 1.6 or 1.7) to SPDX 3.0.1 JSON-LD
cdx-convert -i bom.json -o bom.spdx.json

# Convert a protobuf BOM exported by cdxgen
cdx-convert -i bom.cdx -o bom.spdx.json

# Pretty-print output JSON
cdx-convert -i bom.json -o bom.spdx.json --json-pretty

# Skip SPDX validation (enabled by default)
cdx-convert -i bom.json -o bom.spdx.json --no-validate

# Downgrade a 1.7 BOM to 1.6, reporting the fields 1.6 does not define
cdx-convert -i bom.json --to 1.6

# Downgrade and write protobuf, chosen by the output extension
cdx-convert -i bom.json --to 1.6 -o bom-1_6.cdx
```

## CLI reference

| Flag                           | Default    | Description                                |
| ------------------------------ | ---------- | ------------------------------------------ |
| `-i, --input`                  | `bom.json` | Input CycloneDX BOM JSON or protobuf file. |
| `-o, --output`                 | see below  | Output file path.                          |
| `--to`                         | `spdx`     | `spdx`, or a CycloneDX spec version.       |
| `--validate` / `--no-validate` | on         | Validate the converted output.             |
| `--fail-on-loss`               | off        | Exit 2 without writing when data is lost.  |
| `--json-pretty`                | off        | Pretty-print JSON output.                  |

`-o` defaults to `<input>.spdx.json` for the SPDX path, and to
`<input>-<version>.<ext>` for a CycloneDX version conversion, so
`bom.json --to 1.6` writes `bom-1_6.json` and never overwrites its input. An
explicit `-o` naming a protobuf extension writes protobuf instead of JSON.

## CycloneDX version conversion

The reshaping is done by `applySpecVersionCompatibility()` in
`lib/stages/postgen/specVersionCompat.js`: the same normalizer the postgen
stage applies to freshly generated BOMs. `cdx-convert -i bom.json --to 1.6` and
`cdxgen --spec-version 1.6` therefore agree on the result.

Conversion is not purely subtractive. Beyond removing elements the target
version does not define, it reshapes fields the versions model differently:

- `evidence.identity` is a single object up to 1.5 and an array from 1.6, so a
  downgrade past that boundary keeps the first identity and drops
  `concludedValue`
- `metadata.tools` flips from a `tools` object to component and service arrays
  at 2.0
- component types the target version does not define are filtered out, and
  dependencies pointing at pruned components are removed so the graph never
  references a missing `bom-ref`
- license and license-expression attributes are trimmed per version, since
  CycloneDX forbids additional properties

Every field path that did not survive is listed on stderr before the file is
written, so a lossy downgrade is never silent:

```text
Converting to CycloneDX 1.6 dropped 5 field path(s) that version does not define:
  - citations
  - citations.attributedTo
  ...
```

### CycloneDX 2.0

A 2.0 input is read into cdxgen's 1.x-shaped internal model first. The losses
of that read are printed on stderr, each with a JSON pointer into the input,
whatever the target. A pointer repeats every member name above the value it
names, so only the losses whose pointers and reasons fit into 1 MiB of text
together are listed, in order, and a last line gives the number left out; the
count in the first line and `--fail-on-loss` cover every loss.

A document with a `specFormat`, or a `specVersion` of 2.0 or later, is read
as 2.0, so a stray 1.x member such as `components` next to `inventories` is a
loss rather than a reason to treat the input as 1.x. Objects nested deeper
than 256 levels are cut, each with a loss. A component reference is read as a
copy of the component it names, and a party, license, release notes or weakness
reference as a copy of its declaration; once those copies add up to four times
the size of the document (or to about 1 MB, for a smaller document), further
references are left out, each with a loss. cdxgen keeps 2.0-only sections on its internal model
under a `cdx20Sections` member; that member of a 1.x input is ignored, so it
never reaches a `--to 2.0` output.

```text
Reading the CycloneDX 2.0 input into cdxgen's 1.x model reported 2 loss(es); the CycloneDX 1.7 output lacks what they name:
  - /risks: 2.0-only section with no 1.x field: dropped from 1.x and SPDX output (a 2.0 render of the read model keeps it)
  - /inventories/0/components/0/quantity: component.quantity has no 1.x field
```

`--to 2.0` renders the document with the renderer `cdxgen --spec-version 2.0`
uses. A 1.6 or 1.7 input is sorted first, so both commands write the same
order; values the 2.0 format has no place for are printed with their counts.
A 2.0 input keeps its own order, and its 2.0-only sections and unchanged
objects come back as they were; any value of the input the output still lacks
(member order ignored) is reported as its field path with the number of
missing occurrences, so a dropped duplicate counts. The values themselves are
not printed.

A 2.0 formula has no member for its components, so the renderer declares
them in `definitions.components`. In a document with an inventory subject the
reader tells them apart from the SBOM by where they are referenced. A
subject-less document keeps its SBOM components in `definitions.components`
too, so each formula there names its own components in the
`cdx:formulation:componentRefs` property, a JSON array of refIds, and the
reader puts each listed component back into every formula that lists it. A
formula component without a refId, or whose refId is also an SBOM component,
cannot be told apart and stays only in the SBOM; both are counted.

At 2.0, cdxgen claims only analysis it did. When the BOM's `metadata.tools`
lists cdxgen with a `bom-ref`, each identity evidence entry it renders
(`evidence.identity[]`) is attributed to the `party-cdxgen` party with the
`asserter` role, `tools` names the helper recorded on the entry or else the
cdxgen tool, and a method that names its matched value gets
`result: "detected"`. For another tool's BOM, such as a syft 1.x BOM, the
entry gets none of these; its own `tools` are kept. Either way `timestamp` is
the BOM's own, and no confidence is added.

Every 2.0 identifier group (`identifiers[]`) needs an asserting party. It is
`party-cdxgen` when cdxgen is the listed tool. When `metadata.tools` lists
other tools but not cdxgen, it is a party for the first tool component with a
`bom-ref`: refId `party-tool-<tool bom-ref>`, the `asserter` role, and a system
identity of kind `automation` labelled with the tool name and pointing at the
tool. When the BOM lists no tool, cdxgen, as the converting tool, asserts the
identifiers it wrote. Each such party is declared once, and only when the
document references it.

A refId the renderer derives and then repeats is at most 256 characters long,
because a `bom-ref` has no length limit and the refId is written once for each
element that names it. Past that length, `party-tool-<tool bom-ref>` and the
inventory's `inventory-<subject bom-ref>` end in the SHA-256 of the `bom-ref`
instead, and a cdxgen tool with a longer `bom-ref` is named by the
`party-cdxgen` party only, not in the `tools` of each identity entry. An
inventory read from 2.0 keeps its own refId whatever its length; when it is
longer, an annotation subject that names the document's serial number is
dropped and counted rather than retargeted to the inventory.

1.x has none of these members, so reading a 2.0 document strips them. When
they are what the 2.0 render derives again from the read model, the read
reports no loss and the derived party is not kept in the model. An identity
entry or identifier another party asserts is reported as a loss for 1.x
output. A `--to 2.0` conversion restores it unchanged as long as its 1.x
fields are unchanged. If those fields change, the entry is rendered again from
the 1.x model.

#### Sections cdxgen derives at 2.0

Three 2.0 sections are derived from the 1.x model by
`cdxgen --spec-version 2.0`, `cdx-convert --to 2.0` and `tracebom`:
post-quantum migration risks, the parties and blueprint of declared coding
agents, and the 2.0 members of hardware components. The risks and the agent
sections are cdxgen's own assessment, so they are derived only when the
document lists cdxgen in `metadata.tools`, the same rule identity claims
follow. Converting another tool's document adds neither. Derived entries have
fixed refIds (`risk-pqc-<asset bom-ref>`, `party-agent-<agent bom-ref>`,
`blueprint-declared-agents`). Reading a 2.0 document drops the derived entries
that match what the render derives again from the read model, with no loss; a
derived entry that no longer matches is reported as a loss and replaced. Every
other risk, blueprint and party is kept and comes first, so a round trip never
declares a party or blueprint twice. A cdxgen 2.0 document whose crypto assets
have no risks yet gains them on `--to 2.0`; that is an addition, not a loss.

##### Post-quantum migration risks

`risks.risks[]` gets one entry per cryptographic asset with a `bom-ref` that
falls into a class of `data/pqc-migration.json`. The classes and their members
come from NIST's
[Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines)
page (last updated 30 December 2026), which supersedes the dates of NIST IR
8547 and SP 800-131A, and, for DSA, from FIPS 186-5:

| Class | Members | Status and dates | Likelihood | Impact |
| --- | --- | --- | --- | --- |
| `quantum-vulnerable-signature` | ECDSA, EdDSA, RSA signatures, SM2 | By schedule | high | major |
| `quantum-vulnerable-key-establishment` | Finite-field and elliptic-curve DH and MQV, RSA with OAEP | By schedule | high | major |
| `quantum-vulnerable-public-key` | rsaEncryption, id-ecPublicKey, when the use is not stated | By schedule | high | major |
| `key-transport-not-approved` | RSAES-PKCS1-v1_5, and rsaEncryption that encrypts with `cdx:crypto:padding` of `pkcs1v15` or `raw` | Disallowed | high | major |
| `below-minimum-strength` | RSA and finite-field keys under 2048 bits, curves under 224 bits | Disallowed | very-high | major |
| `hash-sha1` | SHA-1 outside signatures | Deprecated; disallowed after 2030 | high | moderate |
| `symmetric-112-bit` | SHA-224, SHA-512/224, SHA3-224 | Deprecated; disallowed after 2030 | medium | moderate |
| `legacy-hash-construction` | HMAC, HKDF, PBKDF2, Hash_DRBG, HMAC_DRBG and the SP 800-108 and SP 800-56C key derivation functions on SHA-1, SHA-224, SHA-512/224 or SHA3-224 | Deprecated; disallowed after 2030 | medium | moderate |
| `dsa-generation-not-approved` | DSA | Disallowed for signing | high | moderate |

"By schedule" means that the size of the key, the curve and the digest decide.
The `schedules` list in `data/pqc-migration.json` is ordered from the strictest
to the least strict, and the first schedule that applies wins: disallowed now,
then curves under 384 bits (deprecated now, disallowed after 2027), then 112-bit
hashes (deprecated now, disallowed after 2030), then the binary curves from 409
bits (deprecated now, disallowed after 2032), then every other
quantum-vulnerable algorithm (acceptable now, deprecated after 2028, disallowed
after 2032). A signature over SHA-1 is therefore disallowed whatever its key,
and ECDSA on P-384 over SHA-224 is disallowed after 2030, while ECDSA on P-256 over
SHA-224 follows its curve and is disallowed after 2027. An algorithm that states
no curve or key size gets the last schedule. The
[table of schedules](PQC_MIGRATION.md#the-nist-schedules) lists the algorithms
of each one, and says which curves cdxgen places by inference.

An algorithm asset is classified by `algorithmFamily`, then by OID
(rsaEncryption, id-ecPublicKey, the RSA, ECDSA, EdDSA and DSA signature OIDs,
X25519 and X448, X9.42 and PKCS #3 DH, SHA-1, SHA-224, SHA-512/224, SHA3-224),
then by its name in lower case with only letters and digits kept, and last by the
curve or group its name states (`ECMQV-P-256`, `FFDH-modp14`, `nistp256`). A
quantum-safe family (ML-DSA, SLH-DSA, LMS, XMSS, ML-KEM, AES, Ascon, SHA-2 and
SHA-3 at 128 bits and more, HMAC, HKDF, KMAC) gets no entry, unless its name or
OID states one of the hashes of `legacy-hash-construction`. An HMAC or PBKDF2
that states no hash is not classified, because the default would be a guess.
Neither a hybrid combiner (IR 8547 Section 3.2.1) nor a scheme the NIST page does
not list (X3DH, HMAC-MD5) gets an entry. A signature name such as `SHA256withDSA` or
`dsa-with-sha256` is classified by its signature algorithm, not its digest. An
RSA or finite-field key under 2048 bits and an elliptic-curve key under 224 bits
(112 bits of strength, SP 800-57 Part 1 Table 2) is `below-minimum-strength`:
an algorithm whose name, RFC 7919 group (`ffdhe2048` and up), parameter set or
curve gives the key size, and a public or private key asset whose own `size` is
smaller. A number that follows a digest name, as in `RSASSA-PSS-SHA-512`, is the
digest size, not the key size.

Each entry has `refId`, `name`, the class `statement`, `domains`
`[{type: "security"}]`, `affects` (the asset), `inherentRisk` with the
likelihood and impact levels above and the class rationale, the `cdx:crypto:pqc:*`
properties (see [CUSTOM_PROPERTIES.md](CUSTOM_PROPERTIES.md)) and the NIST page
as an external reference, with FIPS 186-5 beside it for DSA. The levels are cdxgen's fixed rating per
class. No `confidence`, owner, status or response is emitted.

##### Declared coding agents

See [AI_BOM.md](AI_BOM.md#declared-coding-agents-at-cyclonedx-20).

##### Hardware components

See [HBOM.md](HBOM.md#cyclonedx-20-output).

`--fail-on-loss` exits 2, before writing, when a 1.x or SPDX target lacks
something the read losses name, when the 2.0 render drops a value or a 2.0
to 2.0 conversion lacks one, when a CycloneDX version conversion drops a
field path, or when the output leaves out a dependency reference. That is the
case for a reference that names no component of the document, and for every
`provides` reference in an SPDX export, since SPDX has no equivalent. The
number of references left out is printed with or without the option.

Output is schema-validated unless `--no-validate` is passed. cdxgen bundles
CycloneDX schemas for `1.6`, `1.7`, and `2.0`; converting to any other version
skips the schema check and says so.

When a conversion is refused, for example because the SPDX target lacks
something the input needs, the refusal withholds only the refused file: the
CycloneDX outputs are still written, stdout still carries the CycloneDX
document, and the run explains the refusal on stderr and exits 1 once. A
pipeline that fans one input out to several formats therefore loses only the
format that failed, and the exit code says so.

## SPDX conversion algorithm

The conversion logic uses `convertCycloneDxToSpdx()` in
`lib/stages/postgen/spdxConverter.js`.

High-level flow:

```text
read input file
  -> parse JSON or decode protobuf
  -> validate input shape and CycloneDX specVersion (1.6 or 1.7)
  -> convert CycloneDX object to SPDX 3.0.1 JSON-LD graph
  -> validate SPDX output (unless --no-validate)
  -> write output file
```

SPDX mapping behavior includes:

- document-level creation info and root element mapping
- component mapping to SPDX packages/files
- component `type` mapping to `software_primaryPurpose` (`operating-system`
  becomes `operatingSystem`, `device-driver` becomes `deviceDriver`,
  `machine-learning-model` becomes `model`); `cryptographic-asset` has no
  SPDX purpose, and every element keeps its CycloneDX type as `componentType`
  in the `extension_CdxPropertiesExtension` block
- an empty component list exports as a document with an empty `element` list
- service mapping: a CycloneDX service has no SPDX element class of its own,
  so it becomes a synthetic package whose `software_primaryPurpose` is
  `other`, with the service data kept in the extension. Nested services
  (`services` inside a service) become elements of their own, related to
  their parent with `contains`
- formulation mapping: formulation components and services export like the
  components and services of the document; workflows and their tasks stay
  synthetic packages with the CycloneDX data in the extension (see
  [Why formulation workflows are not build_Build elements](#why-formulation-workflows-are-not-build_build-elements))
- dependency mapping to SPDX relationships
- nested components (`components` inside a component, including
  `metadata.component.components`) become elements of their own, and a
  `contains` relationship goes from each parent to its nested components
- license mapping to the SimpleLicensing profile: each distinct license
  expression becomes one `simplelicensing_LicenseExpression`, related to its
  components with `hasDeclaredLicense`, or with `hasConcludedLicense` when the
  CycloneDX license has `acknowledgement: concluded`. A license id or
  expression is written only when it is a valid SPDX license expression whose
  ids are on the SPDX License List; a license name or any other value becomes
  a `LicenseRef-` reference built from it, and a license text that comes with
  the name becomes a `simplelicensing_SimpleLicensingText` that
  `simplelicensing_customIdToUri` points to. Without a text, the reference
  points to the license's `http` or `https` URL instead, written without
  credentials; licenses that share a name but have different URLs, such as
  the `CUSTOM` name cdxgen gives a license it knows only by URL, get
  different references. `NOASSERTION` and `NONE` are not mapped. A license
  the component's `evidence.licenses` section detected joins the declared
  licenses in `hasDeclaredLicense`, without repeating a license the
  component already declares. Whether
  several `licenses` entries mean a choice is decided where it is known, in
  the parser that reads the manifest: the documentation of a Maven POM's
  `<licenses>` list, a `composer.lock` license array and npm's legacy
  `licenses` array defines the list as a choice, so those parsers fold a
  list of SPDX License List ids into one `A OR B` expression, and the export
  reads it as one `hasDeclaredLicense`. The `Bundle-License` list of a jar
  manifest is not folded. An ecosystem
  whose documentation does not define the combination, RubyGems among them
  (its specification reference states that the array itself does not state
  how the licenses combine), keeps one entry per license, and the export
  writes one `hasDeclaredLicense` relationship per entry.
- the SPDX document does not list the `extension` profile in
  `profileConformance`, although packages carry extension data: under the
  official 3.0.1 JSON-LD context the value `extension` expands to the wrong
  IRI and fails SHACL validation
  ([spdx/spdx-3-model#1477](https://github.com/spdx/spdx-3-model/issues/1477)),
  while the full IRI fails the SPDX JSON schema. Declaring a profile is
  optional, so the document stays valid under both.
- supplier mapping: the CycloneDX supplier becomes an `Organization`, named in
  the package's `suppliedBy`; its URLs are written without userinfo, query
  string or a token-like fragment
- originator mapping: a component's `manufacturer` becomes an `Organization`
  and its `authors` (and the deprecated `author` string) become `Person`
  elements, named in the package's `originatedBy`. An organization that
  shares its name with the supplier is the same `Organization` element the
  `suppliedBy` property names. Only a name is written: an email address or
  phone number has no SPDX property and can carry secrets. An npm author
  string such as `Jane Doe <jane@example.com> (https://jane.example)` keeps
  only `Jane Doe`, and a value that is only a contact detail names no one
- a CPE becomes an `externalIdentifier` of type `cpe23` or `cpe22`
- `dataLicense` is left unset. SPDX 2 required `CC0-1.0` here, while SPDX
  3.0.1 makes `dataLicense` optional, and cdxgen does not choose a license
  for the SBOM data of its users; a consumer that needs one can add it to
  the document after conversion
- hashes use the SPDX 3.0.1 `HashAlgorithm` names; Streebog, which SPDX 3.0.1
  does not list, is written as `other` with the CycloneDX name in `comment`
- `software_homePage` comes only from a `website` external reference
- `created` is written as UTC with a resolution of seconds, as the SPDX
  `DateTime` type requires (a CycloneDX timestamp without an offset is read
  as UTC)
- `createdBy` names who created the document and `createdUsing` the tooling:
  cdxgen is written as a `Tool` element, with its version in the element
  comment, because the SPDX 3.0.1 model gives `Tool` no version property.
  `createdBy` names the BOM's metadata authors as `Person` elements and its
  manufacturer as an `Organization`, with a `SoftwareAgent` element for
  cdxgen defined only when the BOM names nobody. `OWASP Foundation`, which
  cdxgen writes as the author when `--author` is not given, names the
  tool's maintainer rather than the creator of the BOM and is left out. `CDXGEN_SPDX_CREATED_BY`
  overrides both: an IRI is written as a reference to an Agent defined in
  another SPDX document, and a plain name defines an `Organization` element
  of the export
- retention of CycloneDX-specific data in `extension_CdxPropertiesExtension`
  fields when there is no direct SPDX 3.0.1 field

### Why formulation workflows are not build_Build elements

The SPDX 3.0.1 Build profile describes "a build instance of
software/artifacts", and a CycloneDX workflow looks like a fit at first
glance. The mapping was prototyped against real cdxgen formulation data
(`cdxgen -t js --include-formulation` on this repository, 30 workflows and
107 tasks) and dropped, because the fields that would make an honest
`build_Build` element do not exist in the data:

- `build_buildType` is required and must be an IRI that hints at the
  toolchain, platform or infrastructure the build was invoked on. cdxgen
  carries no such IRI; the `taskTypes` values its parsers write
  (`build`) come from a CycloneDX enumeration, and an IRI minted per CI
  system would be an invention rather than a fact of the scanned project.
- `build_buildId` is "a locally unique identifier used by a builder to
  identify a unique instance of a build produced by it". The `uid` of a
  cdxgen workflow is a UUID cdxgen generates at scan time; the builder, such
  as GitHub Actions, never issued it, so writing it as `build_buildId`
  asserts provenance that does not hold.
- `build_buildStartTime` and `build_buildEndTime` and the `hasInput` and
  `hasOutput` relationships, the part of the profile that carries
  information, have nothing to draw from: no cdxgen formulation parser
  writes workflow or task start and end times, and no workflow in real
  cdxgen data names an input or output resource (the times and resource
  references exist in the CycloneDX model and in hand-written BOMs, so the
  conversion of such a document could map them, but the elements would be
  empty for every BOM cdxgen generates).

What an audit needs from a workflow, such as the `cdx:github:workflow:*`
properties, the job steps and the permissions data, sits in properties and
tasks and reaches the extension either way. A `build_Build` element would
add a name, a generated id and an invented type IRI, and its tasks would
stay packages because the Build profile has no sub-build concept, so the
workflows keep their synthetic export. Revisit this when cdxgen records
builder-issued build ids or build times in the formulation.

## Features

- deterministic field mapping for CycloneDX 1.6/1.7 to SPDX 3.0.1 conversion
  when the input BOM includes stable `serialNumber` and `metadata.timestamp`
- optional SPDX validation after conversion
- predictable output naming (`<input>.spdx.json` when `-o` is omitted)
- directory auto-creation for output paths
- preservation of key compliance metadata in extension fields, including
  authors, publisher, maintainers, tags, and a copy of the licenses
- preservation of the `cryptoProperties` of a cryptographic asset in the same
  extension fields, which cdxgen reads back when it opens the SPDX file

## Limitations

- input must be CycloneDX JSON or protobuf, not XML
- the SPDX path accepts only CycloneDX `1.6`, `1.7` and `2.0` input, and its
  output target is fixed to SPDX `3.0.1`
- a CycloneDX downgrade is lossy by nature; keep the source BOM if you need the
  dropped fields
- protobuf output requires the optional `@cdxgen/cdx-proto` dependency
- CycloneDX fields without equivalent SPDX core fields are retained via
  extension fields, not promoted to standard SPDX core fields

## When to use cdx-convert vs cdxgen --format spdx

Use `cdx-convert` when you already have a CycloneDX JSON or protobuf file and
need SPDX, or need it at a different CycloneDX version.

Use `cdxgen --format spdx` or `cdxgen --format cyclonedx,spdx` when you are
generating a new BOM and want SPDX output during the same run, and
`cdxgen --spec-version` when you are generating a new BOM at an older version.
