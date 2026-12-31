# CBOM corpus and scorer

Small inputs whose cryptography is known, and a scorer that says how much of it
the CBOM of this checkout states, and how much it states that is not there
(https://github.com/cdxgen/cdxgen/issues/4971).

This is the first part of the corpus. It holds keys and certificates,
configuration files, programs in JavaScript, TypeScript, Python, Go, Rust,
Kotlin, Java, C#, PHP, Ruby, Scala and Swift, and TLS settings written in Java,
Python, C, PHP and Ruby code. Other languages and container images are not in it
yet.

```bash
pnpm test:cbom-corpus                      # every case against baseline.json
node test/cbom-corpus/run.js --case go-stdlib --json result.json
node test/cbom-corpus/run.js --producer kosi
node test/cbom-corpus/run.js --update-baseline
```

`--case` can be repeated, `--concurrency N` limits the parallel scans (4 by
default) and `--keep` leaves the scanned copies and their BOMs in place.

## What a run needs

The optional dependencies of cdxgen (atom and `@cdxgen/cdxgen-plugins-bin`),
Node.js, Go for the golem cases, Rust for the rusi cases, a JDK 21 in
`JAVA_HOME` for kosi and atom, PHP 8.3 or newer and Ruby 3.4 or newer for the
atom cases in those languages, and the .NET 11 runtime for dosai.

The Swift cases need no Swift toolchain. cdxgen reads CryptoKit and
CommonCrypto from a semantics slice, so each case commits one as
`semantics-slice.json` and names it in `semanticsSlice`. sourcekitten wrote
the slice from a `swift build` of the case on macOS; only its `projectPath` and
`fileIndexes` are kept, with relative paths. Write it again when the sources of
the case change.

The scans do not use the network. The Rust cases depend on crates, which are
fetched beforehand, once, with `node test/cbom-corpus/run.js --prepare`
(`cargo fetch --locked`). The other programs use only the standard library of
their language, or the framework that ships with its SDK.

A case names the analyzer processes it needs. When one is missing, exits with
an error or marks its own report as degraded, the case is reported as NOT RUN.
It is then not scored and not compared with the baseline, and the run ends as
INCOMPLETE. With `CDXGEN_REQUIRE_CBOM_CORPUS=1`, which CI sets, it fails.

## Scoring a newer analyzer

cdxgen lets a local build replace a bundled helper through `RUSI_CMD`,
`KOSI_CMD`, `GOLEM_CMD`, `DOSAI_CMD` and `TRUSTINSPECTOR_CMD`, and atom through
`ATOM_CMD` or `ATOM_HOME`. A newer build finds things the baseline lists as missing, so
pass `--allow-improved`:

```bash
KOSI_CMD=/path/to/kosi RUSI_CMD=/path/to/rusi \
  node test/cbom-corpus/run.js --allow-improved
```

Without the flag an improvement fails too, so that the baseline is updated in
the change that brings it.

## Cases

A case is `cases/<id>/case.json` with the files to scan in `cases/<id>/files`,
so a label is never scanned. A case can instead name files of an existing
fixture under `test/data` (`fixture`). `case.schema.json` is the format.

A finding is one asset at one place: an algorithm, a key, a certificate, a
keystore or a configured protocol setting, in a file and, where the BOM can
say it, at a line. A label states what is true there. The labels of a case are
exhaustive, so a finding that no label takes is a false positive, and `absent`
lists what must not be found, with the reason.

Labels come from the source, the standard or an independent tool (openssl,
keytool, ssh-keygen), never from what cdxgen prints. These are the conventions:

- A generated key pair in JavaScript gives an algorithm, a private key and a
  public key. A language that returns one private key object gives the
  algorithm and the private key.
- A certificate file gives the certificate, its public key, the key's
  algorithm and the signature algorithm.
- A name in a configuration file is a protocol setting. An algorithm asset is
  required for what the file names as an algorithm (a cipher, a MAC, the parts
  of a cipher suite) and optional for a key-exchange group.
- `optional` marks an asset a BOM may list or leave out: a second call site of
  one algorithm, the declared algorithm of an altered certificate. It counts
  neither for recall nor against precision.
- A line is labelled where the BOM has a place to state it.
- `parameterSet: null` or `size: null` means the source does not state one, so
  a finding that does is wrong.
- `rules` lists, for each rule of `data/rules/cbom-pqc.yaml`, the assets it
  should fire on under its own description. Both policies are evaluated.
- `securityRules` names rules of `data/rules/cbom-security.yaml` that are
  scored for the case as well, with their assets in `rules`. The findings of the
  other rules of that file are ignored. It is for a case about a boundary that
  such a rule draws, such as a Diffie-Hellman group that is not weak.

The names of algorithms, curves and groups are compared through the table in
`names.js` (beside the matcher), which is separate from cdxgen's own naming on purpose.

## Scores

A match is exact when the name, parameters, file and line all agree, and
partial when the asset is there and one of them differs; the report lists the
difference. One finding never satisfies two labels. Recall and precision are
given per analyzer, both strict (exact only) and counting partial matches.

The analyzers are `js` (the JavaScript analyzer), `atom`, `golem`, `rusi`,
`kosi`, `dosai`, `swift` (cdxgen's reader of the Swift semantics slice),
`config` (the configuration readers), `trustinspector` and
`certificate-reader`. The Scala labels count for `atom`, although cdxgen does
not run it for Scala today. The certificate and key cases run twice, with the
trustinspector plugin and without it, to tell the two apart.

## Facts about one use

An algorithm label can state three more things. They are scored apart, so they
change neither the match of the asset nor its recall and precision, and a label
without them is not scored.

- `source` says how the algorithm was chosen at the call, as cdxgen/cdxgen#4968
  defines it: `literal` (a string at the call, or an API whose name states the
  algorithm), `constant`, `configuration` (an environment variable, system
  property or configuration lookup, with or without a literal default),
  `parameter` (of the enclosing function, unmodified) or `conditional` (one of
  several known values). It is compared with `nameSource=` in the
  `additionalContext` of the occurrence, where `runtime-rejected` counts as
  literal, `default` with a `nameSourceDetail` as configuration and
  `computed-member` as conditional.
- `callstack` is an object with the entry `function`, its `file`, or both. One
  frame of `evidence.callstack.frames` of the component must name them.
- `transition` is an object with the `status` that NIST gives the algorithm for
  new protection (`disallowed`, `deprecated` or `acceptable`) and, where NIST
  gives them, the years `deprecatedAfter` and `disallowedAfter`. All three must
  equal the `cdx:crypto:pqc:` properties of the same names, so a year the label
  leaves out must not be in the BOM. Take the values from
  https://csrc.nist.gov/projects/crypto-transitions/timelines, not from
  cdxgen's data file.

For each analyzer the report gives the recall of each fact, over the labels
that state it, and the precision, over the matched findings that state
anything. A fact that is missing or wrong is a baseline entry of type
`source`, `callstack` or `transition`, also when the asset itself is missed, so
that an analyzer that starts to find the asset is not read as a new failure.

## Baseline

`baseline.json` lists every known miss, partial match and false positive with a
short reason and, where one exists, an issue. A run fails on anything not in
it, on a partial match whose difference changed, and, without
`--allow-improved`, on an entry that no longer occurs.
`--update-baseline` rewrites it and keeps the reasons; write the reason of each
new entry, which a unit test requires.

## Data from others

`third-party/` holds the licence, notice and list of changes of the data taken
from other projects, and `corpus-manifest.json` lists each such file with its
source and digest, in the format of
https://github.com/cdxgen/.github/blob/main/plans/corpus-manifest.schema.json.

Every private key in `cases/*/files` was generated for this corpus or for the
fixture it references. They protect nothing.
