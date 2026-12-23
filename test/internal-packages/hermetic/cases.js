/**
 * The cases of the hermetic harness, at least one per tool family.
 *
 * `control` lists what the run without protection has to send, so that a case
 * whose tool never ran fails as blind. A `routed` case has a configuration
 * that already sends internal names to a trusted host: there is no leak to see
 * without protection, so the protected run has to show the tool asking that
 * host.
 */

const NPM_CLIENT = /^npm\//;

/** The Go fixtures hold module names only; these make `go` load them. */
const GO_SOURCES = {
  "go.mod": `module example.com/app

go 1.22

require (
	git.corp.invalid/cdxcanary/Billing v1.0.0
	git.corp.invalid/cdxcanary/billing/v2 v2.0.0
)
`,
  "main.go": `package main

import (
	_ "git.corp.invalid/cdxcanary/Billing"
	_ "git.corp.invalid/cdxcanary/billing/v2"
)

func main() {}
`,
};

const GO_PROXY = { host: /^proxy\.golang\.org$/, path: /cdxcanary/ };
const GO_SUMDB = { host: /^sum\.golang\.org$/, path: /cdxcanary/ };
const GO_PATTERNS = ["pkg:golang/git.corp.invalid/cdxcanary/"];

const GO_ALONE = [["go", "mod", "graph"]];

const goCase = (name, fixture, settings) => ({
  family: "go",
  name,
  fixture: `data:go/${fixture}`,
  drop: ["go.sum"],
  write: GO_SOURCES,
  ...settings,
});

export const CASES = [
  goCase("go-patterns", "private-module", { control: [GO_PROXY, GO_SUMDB] }),
  goCase("go-patterns-mod-mod", "private-module", {
    env: { GOFLAGS: "-mod=mod" },
    control: [GO_PROXY, GO_SUMDB],
  }),
  // With one of the Go privacy variables set, cdxgen protects the module even
  // without patterns, so the control is `go` alone: with GONOPROXY it still
  // asks the checksum database, and with GONOSUMDB the proxy.
  goCase("go-gonoproxy-only", "gonoproxy", {
    patterns: GO_PATTERNS,
    control: [GO_SUMDB],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonoproxy-detected", "gonoproxy", { control: [GO_SUMDB],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonosumdb-only", "gonosumdb", {
    patterns: GO_PATTERNS,
    control: [GO_PROXY],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonosumdb-detected", "gonosumdb", {
    control: [GO_PROXY],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-goprivate-set", "goprivate", {
    routed: [{ host: /^git\.corp\.invalid$/ }],
  }),
  // `go mod why` runs for a BOM made from go.sum.
  {
    family: "go",
    name: "go-mod-why",
    fixture: "data:go/private-module",
    write: { "main.go": GO_SOURCES["main.go"] },
    env: { USE_GOSUM: "true" },
    control: [{ path: /cdxcanary/, host: /golang\.org$/ }],
  },
];
