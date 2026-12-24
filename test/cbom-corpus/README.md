# CBOM corpus and scorer

Small inputs whose cryptography is known, and a scorer that says how much of it
the CBOM of this checkout states, and how much it states that is not there
(https://github.com/cdxgen/cdxgen/issues/4971).

This is the first part of the corpus. It holds keys and certificates,
configuration files, programs in JavaScript, TypeScript, Python, Go, Rust,
Kotlin and Java, and TLS settings written in Java, Python, C, PHP and Ruby code.
Other languages and container images are not in it yet.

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
Node.js, Go for the golem cases, Rust for the rusi cases, and a JDK 21 in
`JAVA_HOME` for kosi and atom.

The scans do not use the network. The Rust cases depend on crates, which are
fetched beforehand, once, with `node test/cbom-corpus/run.js --prepare`
(`cargo fetch --locked`). The Go and Kotlin programs use only their standard
libraries, and the Java program only the JDK.

A case names the analyzer processes it needs. When one is missing, exits with
an error or marks its own report as degraded, the case is reported as NOT RUN.
It is then not scored and not compared with the baseline, and the run ends as
INCOMPLETE. With `CDXGEN_REQUIRE_CBOM_CORPUS=1`, which CI sets, it fails.

## Scoring a newer analyzer

cdxgen lets a local build replace a bundled helper through `RUSI_CMD`,
`KOSI_CMD`, `GOLEM_CMD` and `TRUSTINSPECTOR_CMD`, and atom through `ATOM_CMD`
or `ATOM_HOME`. A newer build finds things the baseline lists as missing, so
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

The names of algorithms, curves and groups are compared through the table in
`names.js` (beside the matcher), which is separate from cdxgen's own naming on purpose.

## Scores

A match is exact when the name, parameters, file and line all agree, and
partial when the asset is there and one of them differs; the report lists the
difference. One finding never satisfies two labels. Recall and precision are
given per analyzer, both strict (exact only) and counting partial matches.

The analyzers are `js` (the JavaScript analyzer), `atom`, `golem`, `rusi`,
`kosi`, `config` (the configuration readers), `trustinspector` and
`certificate-reader`. The certificate and key cases run twice, with the
trustinspector plugin and without it, to tell the two apart.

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
