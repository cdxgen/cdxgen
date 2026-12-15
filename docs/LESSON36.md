# Lesson 36 - Reading a BOM like a critic

Every BOM is a set of claims: this is what the project depends on, this is
what it uses, this is who signed it. A BOM consumed without review passes
those claims to every tool downstream, so the most valuable person in the
pipeline is sometimes the one who reads the document and asks what is wrong
with it. This lesson practices that role on machine-generated documents,
using the defect classes that real triage keeps finding: invented
identities, copied attributes, services that were never called, and rules
that silently failed. Prerequisites: cdxgen 13.11 or newer with
`cdx-validate`, `cdx-audit`, and `cdxi` available, and any BOM to practice
on, ideally one from a tool other than cdxgen.

By the end of this lesson you should be able to:

1. Run the structural pass and explain what each severity means for the
   exit code.
2. Check identities: which components carry a purl, which must not, and
   which claims of identity are inventions.
3. Check attribution: whether providers, endpoints, and credentials are
   evidenced or guessed.
4. Run the audit packs over a document another tool wrote, and confirm the
   rules actually evaluated.
5. Write a critique that names each defect class with the property or rule
   that proves it.

## Step 1: The structural pass

A critic starts with the cheapest test that can sink the document. Run the
validator before anything else:

```bash
cdx-validate -i bom.json
```

The severity model is the vocabulary of the critique. An `error` means the
document is not well-formed CycloneDX and exits with code 3. A `warning`
means the document is well-formed but has a quality issue, such as a
`metadata.component` with no purl, and never fails by default. An `info`
never fails. When schema validation produces any error, the semantic rules
are skipped, so a broken document reports the breakage rather than a cascade
of consequences; if your first run shows only schema errors, fix those and
rerun before you critique anything else.

Add the benchmarks that match the document's purpose. A software BOM for a
regulator gets `--benchmark scvs-l2,cra`; an AI-BOM gets `cisa-ai`; a CBOM
gets the interim `cbom-completeness` check. A document can be valid and
still fail its benchmark, which is exactly the gap a critic exists to
report: the schema cannot say that a migration plan is missing its key
material, but the benchmark can.

```bash
cdx-validate -i cbom.json --benchmark cbom-completeness
```

A document that is not a CycloneDX BOM at all exits with code 1, and the
report is still written when the document carries a format identifier or a
spec version. Read that report before declaring the file garbage: SPDX
documents and CycloneDX XML are common in pipelines that expect CycloneDX
JSON, and the critique should say which one arrived.

## Step 2: The identity pass

The identity pass asks one question per component: is this who it claims to
be? The rule registry in `docs/VALIDATION_RULES.md` encodes the identity
rules the validator applies, and three of them reward a second look.

First, a `cryptographic-asset` must not carry a `purl`; the rule
`purl.crypto-asset-has-purl` treats one as an error, because package
coordinates mean nothing for a cipher suite or a certificate. A document
from a tool that invents `pkg:npm/aes@1.0` for an algorithm fails this rule,
and the critique writes itself.

Second, a component without a purl is a fact, not a defect to fix by
invention. An embedded SBOM inside a jar or an application may legitimately
describe components with no package coordinates; cdxgen keeps them purl-less
rather than fabricating one, and a name that cannot form a purl is skipped
with a log line instead of producing a nameless `pkg:` string. A critic who
finds purl-less components should ask where they came from, not demand a
purl for each. The failure mode to hunt is the opposite: purls that look
precise but were synthesized from a display name, such as an AI model that
arrived in a mixed scan carrying an npm purl because the collector that saw
it last owned the purl synthesis.

Third, one entity should have one reference. The deep checks tolerate
same-entity copies that differ only by a missing optional field, but a
document that lists the same model twice under different bom-refs because
two collectors each saw it is a defect, and so is a comma-joined property
that grew by concatenation instead of deduplication. The identity pass
closes when every duplicated name in the document is either a different
version or a recorded same-entity tolerance.

## Step 3: The attribution pass

Attribution defects are quieter than identity defects because the wrong
value still looks plausible. The recurring patterns come from collectors
that copy what they saw first, or fill gaps with guesses. cdxgen's current
behavior encodes the discipline, and any BOM can be checked against it.

Provider and runtime belong to the call that names the model, not to the
file that contains it. A file with one provider may fall back to it and say
so in `cdx:ai:providerAttribution`; a file with several providers and no
clue at the call leaves the provider unset instead of guessing. A service
exists only for a client the code constructs or calls, not for an SDK
import; an `import openai` alone is not an OpenAI service. An endpoint is
never invented: an unresolved base URL gets `cdx:ai:endpointSource=unresolved`
rather than a plausible URL, and a client pointed at a local or private base
URL belongs to that local server, not to a hosted provider. `authenticated`
is set only when a credential that is not a placeholder literal or an
environment read reaches that client's constructor, and the secret itself is
never stored.

Run the checks that encode this pass. An AI-BOM gets the `ai-bom` audit
category, which reports model identity, provider attribution, and service
trust findings with the evidence behind each:

```bash
cdx-audit --bom aibom.json --direct-bom-audit --categories ai-bom
```

Read one service and one model closely and ask three questions. Does the
endpoint match a call the code makes? Does the provider attribution name its
evidence? Is `authenticated` backed by a constructor argument rather than a
comment? Any "no" is a finding.

## Step 4: The audit pass over a foreign document

A direct audit classifies and audits a BOM written by another tool, so the
packs run on documents cdxgen did not produce. The classification happens on
read: a CBOM from another tool gets the same post-quantum classification as
a native one, which is why `.pqc` in the REPL works on it too.

```bash
cdx-audit --bom foreign-bom.json --direct-bom-audit
```

The pass has a trap the critic must know: a rule that cannot evaluate its
inputs must skip, not fire or crash. Earlier releases had AI rules that
failed with a cast error on any model missing a context window, which meant
they never reported anything, and seven more rules across other rule packs
carried the same cast pattern. That class of bug is invisible in a happy-path
run because the rules
quietly produce nothing. When a pack reports zero findings on a document you
believe should have findings, test the rule on a component whose properties
are empty or non-numeric before you trust the zero. The audit suite now runs
every rule against such values and fails on any evaluation error, which is
the guarantee to check for in any tool you audit with.

Pickle detection shows the same discipline from the other side. Model files
with pickle extensions are flagged when their bytes start with pickle, zip,
or compression magic, so an empty or text file with a `.pkl` extension is
ignored. A critic reading a report that flags every `.ckpt` file in a
repository should check whether the tool read the bytes or only the
extension, because a false positive list is as corrosive to trust as a
missed one.

## Step 5: The hygiene pass

The hygiene pass looks for what the document must not contain. Copy a
secret, a token, a raw environment value, a full command line, or a URL
query string into a property, annotation, evidence object, or service, and
the BOM becomes the leak. Search the document for the values you know are
sensitive: keys, tokens, and the internal hostnames a client config names.
Key material in a CBOM means public facts, the algorithm, the size, the
public-key digest, never the private key, and a certificate with its private
key attached is an incident to escalate, not a critique point.

Then check the properties themselves. Every `cdx:` property cdxgen emits is
documented in `docs/CUSTOM_PROPERTIES.md`; a property the document does not
explain is either a custom extension the producer must document or a bug.
The hygiene pass closes with the BOM label: a document with models, data
components, or AI files is an AI-BOM, and a pedigree or model card bolted
onto an ordinary library does not make it one.

```mermaid
flowchart TD
    bom[BOM to critique] --> structural[Structural pass: schema, severity, benchmarks]
    structural --> identity[Identity pass: purls, bom-refs, duplicates]
    identity --> attribution[Attribution pass: providers, endpoints, credentials]
    attribution --> audit[Audit pass: direct audit, rule packs, zero-finding check]
    audit --> hygiene[Hygiene pass: secrets, undocumented properties, label]
    hygiene --> report[Written critique with evidence per finding]
```

## Step 6: Writing the critique

A critique is useful when each finding names the defect class, the property
or rule that proves it, and the consumer the defect would mislead. The
reading order that finds the most per minute is: `metadata` first, for the
component identity, timestamp, and tools; then `compositions`, because an
`incomplete` aggregate next to a confident component list is the document
admitting its own gaps; then `components`, sampled by type, checking one
cryptographic asset, one AI model, one OS package against reality; then
`services` for the attribution questions of step 3; then `dependencies`,
looking for cycles and orphans the graph claims but the component list does
not.

Keep the tone factual. "The model carries an npm purl that its registry
entry does not resolve to; consumers that look it up will query the wrong
registry" is a finding. "The BOM quality is poor" is not. Where a defect is
a tolerance rather than a bug, say that too: the critique that reports only
faults teaches the reader to ignore it.

## Recap

The critic's funnel runs from cheapest to most expensive: schema and
benchmarks, identities, attribution, audit packs, hygiene, and finally the
manual read. The defect classes worth memorizing are the ones triage keeps
finding: a purl invented where the spec forbids one or the evidence cannot
support one, an attribute copied from the first sighting instead of the
owning call, a service created from an import, an endpoint filled in when
the configuration said nothing, and a rule that reported nothing because its
inputs did not cast. Every one of those fails a check that ships in this
toolkit, and the critique that cites the failing check is the critique that
gets the document fixed.
