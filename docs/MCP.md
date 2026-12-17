# MCP inventory for JavaScript and dedicated MCP project scans

cdxgen can catalog Model Context Protocol (MCP) server surfaces from JavaScript and TypeScript source trees during normal `-t js` analysis, or via the dedicated `-t mcp` project type.

By default, `-t js` now also reports shipped MCP configuration files and AI instruction/skill files that can influence build and post-build lifecycles. Use:

- `--exclude-type mcp` to drop the MCP inventory overlay, config file components, discovered services, and MCP primitives (tools/prompts/resources), from the final BOM. Genuine MCP **SDK dependency packages** (for example `@modelcontextprotocol/*`, PyPI `mcp`, `io.modelcontextprotocol.sdk`) are real supply-chain components and are always retained.
- `--exclude-type ai-skill` to drop AI skill / instruction inventory from the final BOM
- `-t mcp` for an exact MCP-focused BOM. This includes the SDK packages, discovered services, primitives, and MCP config files (for example `.vscode/mcp.json`); `--type mcp` and `--exclude-type mcp` cover the same set of subjects so the two flags stay in lockstep.
- `-t ai-skill` for an exact AI skill / instruction BOM

## What cdxgen detects

For high-confidence JavaScript MCP patterns, cdxgen emits:

- **components** for well-known MCP SDK packages such as `@modelcontextprotocol/*`
- **services** for discovered MCP servers
- **synthetic components** for MCP primitives exposed by those servers:
  - tools
  - prompts
  - resources
  - resource templates
- **dependency/provides links** from the server service to the primitive components it exposes

## Current detection scope

- official and non-official MCP SDK imports, including the split
  `@modelcontextprotocol/server` and `@modelcontextprotocol/client` packages
- `McpServer`-style server construction and the stateless `createMcpHandler` factory
- `Client`-style MCP client construction
- stdio, Streamable HTTP, SSE, and the web-standards Streamable HTTP transports
- MCP tool / prompt / resource registration calls
- prompt / tool / resource client usage call sites
- explicit capability declarations
- authentication helpers for HTTP MCP servers
- OAuth metadata literals and MCP auth-discovery wiring
- explicit provider and model literals such as `provider`, `providerName`, `model`, and `modelName`
- provider SDK imports, outbound provider hosts, and MCP gateway patterns for a wide
  provider set (OpenAI, Anthropic, Google, Azure OpenAI, Mistral, Cohere, DeepSeek,
  Groq, xAI/Grok, AWS Bedrock, OpenRouter, Cerebras, DashScope/Qwen, NVIDIA NIM, and more)
- AI agent instruction files that reference hidden MCP endpoints or wrappers
- MCP client configuration files such as `.vscode/mcp.json`, `.cursor/mcp.json`,
  `.mcp.json`, `claude_desktop_config.json`, `opencode.json`, `.gemini/settings.json`,
  `.windsurf/mcp_config.json`, `.zed/settings.json`, `.roo/mcp.json`, the Kiro
  `.kiro/settings/mcp.json`, and the Codex CLI
  `.codex/config.toml` (`[mcp_servers.*]` TOML tables)
- MCP Registry `server.json` manifests, resolving declared distributable packages to
  purls and separating registry-hosted remotes (marked `composition=unknown`)
- MCPB / DXT desktop-extension bundles (`.mcpb`, `.dxt`), summarizing the bundled server,
  its tools/prompts, declared user-configuration fields, and whether it injects secret
  configuration as environment variables
- MCP 2026-07-28 protocol signals: an explicitly pinned protocol version, deprecated
  features (legacy SSE transport, dynamic client registration, sampling, logging, roots),
  and hardened authorization signals (Client ID Metadata Documents, audience-bound tokens)
- community agent tooling layouts such as OpenCode (`opencode.json`, `.opencode/agents`, `.opencode/tools`, `.opencode/skills`), Nanocoder (`.mcp.json`, `.nanocoder/agents`, `.nanocoder/commands`), LangGraph (`langgraph.json`), and common CrewAI project files (`agents.py`, `tasks.py`, `config/agents.yaml`, `config/tasks.yaml`)
- the open Agent Skills standard (`skills/<name>/SKILL.md`) and `.codex/skills`, plus Claude
  Code plugins (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`) and
  subagents (`.claude/agents`)
- config-derived auth posture, trust profile, dynamic client registration, and inline credential exposure

The analysis is intentionally conservative. cdxgen prefers literal, explainable signals over speculative reconstruction.

## Key emitted properties

### MCP package components

- `cdx:mcp:package=true`
- `cdx:mcp:official=true|false`
- `cdx:mcp:role=server-sdk|client-sdk|transport-sdk|sdk|integration`
- `cdx:mcp:catalogSource=official-sdk|known-integration|heuristic`

### MCP server and configured services

- `cdx:mcp:serviceType=server|client|gateway|endpoint|inferred-endpoint|configured-server|registry-remote`
- `cdx:mcp:transport=stdio|streamable-http|sse|websocket`
- `cdx:mcp:protocolVersion` (e.g. `2026-07-28`)
- `cdx:mcp:deprecatedFeatures` (comma-separated: `sse-transport`, `dynamic-client-registration`, `sampling`, `logging`, `roots`)
- `cdx:mcp:composition=unknown` (registry remotes with no resolvable local package)
- `cdx:mcp:auth:cimd` and `cdx:mcp:auth:audienceBound` (hardened MCP authorization signals)
- `cdx:mcp:officialSdk=true|false`
- `cdx:mcp:capabilities:*`
- `cdx:mcp:toolCount`
- `cdx:mcp:promptCount`
- `cdx:mcp:resourceCount`
- `cdx:mcp:sdkImports`
- `cdx:mcp:modelNames`
- `cdx:mcp:modelFamilies`
- `cdx:mcp:providerNames`
- `cdx:mcp:providerFamilies`
- `cdx:mcp:outboundHosts`
- `cdx:mcp:usageSignals`
- `cdx:mcp:usageConfidence`
- `cdx:mcp:inventorySource`
- `cdx:mcp:exposureType`
- `cdx:mcp:configFormat`
- `cdx:mcp:configKey`
- `cdx:mcp:command`
- `cdx:mcp:args`
- `cdx:mcp:argsTruncated`
- `cdx:mcp:containerFlags`
- `cdx:mcp:packageRefs`
- `cdx:mcp:authPosture`
- `cdx:mcp:trustProfile`
- `cdx:mcp:credentialExposure`
- `cdx:mcp:credentialExposureFieldCount`
- `cdx:mcp:credentialIndicatorCount`
- `cdx:mcp:credentialReferenceCount`
- `cdx:mcp:credentialExposedServiceCount` (for config file components)
- `cdx:mcp:security:confusedDeputyRisk`
- `cdx:mcp:security:tokenPassthroughRisk`
- `cdx:mcp:reviewNeeded`
- `cdx:mcp:auth:*`

`cdx:mcp:args` holds the launch tokens from the `args` list, from an array form `command`, or from a string `command` after the executable, with credential values replaced by `[redacted]` token by token and a cap of 32 tokens and 1024 characters. When a string `command` and an `args` array are both present, the tokens after the executable in the string come first in document order and the `args` tokens follow them, for both the args record and `cdx:mcp:containerFlags`. Environment references such as `${HOME}` and `$HOME` are kept. Every `${VAR}` form with an operator and a non-empty operand is reduced to `${VAR}`, covering `${VAR-default}`, `${VAR:-default}`, `${VAR:=default}`, `${VAR:?default}`, `${VAR:+default}`, `${VAR#pattern}`, `${VAR%pattern}` and `${VAR/pattern/replacement}`, because the operand text can hold a secret. A form with an empty operand such as `${VAR:-}` is kept as written because it holds no operand text. The same reduction runs again in the property sanitizer for `cdx:mcp:args` as a second line of defence, together with `--hmac` handling in both passes. Plain positional tokens that match no credential pattern are kept verbatim by design: that freeze tradeoff keeps `/`, `~` and `$HOME` tokens that the dep-scan filesystem root rule reads, and it means a short plain positional value is part of the args record rather than redacted. Known credential shapes, key-like runs, over-long tokens and hidden characters are still redacted.

A spaced `-p` token, or `-p=value`, is treated as a password flag for non-container launchers and its value is redacted. For docker, podman and nerdctl, `-p` publishes a port, so its value is kept, including the attached `-p8080:80` form. The attached `-pvalue` form is not treated as a password form for other launchers either, because the same spelling is an attached port value in container launches. `-k` is not treated as a secret flag, because it is commonly a boolean flag with no value and the following token must be left alone. The sanitizer pass sees only the joined args text and no launcher name, so it redacts a spaced `-p` unless a `run` or `create` token appears earlier in the same list, which is how container launch lists are written.

`cdx:mcp:argsTruncated` is set when a cap cuts the list short, and `cdx:mcp:containerFlags` holds the sorted container launch flags from the allowlist in `docs/CUSTOM_PROPERTIES.md` for docker, podman, or nerdctl launches that contain a `run` or `create` token. Leading `sudo`, `command` and `env` wrappers, with their flags and assignments, are skipped when the launcher is found, so `command` set to `sudo` with args starting `docker run ...`, a string such as `sudo -n docker run ...`, and an array command such as `["sudo", "docker", "run", ...]` all reach the same container flag detection as a plain docker launch. Flag scanning starts after the `run` or `create` token and stops at the image token, which is the first non-flag token that is not the value of a known value flag: flag-like tokens after the image are the container argv and do not count as run flags. A capability value written as a plain `${VAR}` or `$VAR` token is resolved against the string values in the same server `env` map for detection only, so `--cap-add=${CAP}` with `CAP` set to `SYS_ADMIN` gives `cap-add-sys-admin` while the resolved value itself is never copied (only the allowlisted flag label is emitted). In a combined short cluster, a `v` preceded only by boolean letters such as `i`, `t` or `d`, as in `-iv`, takes the attached remainder or the next token as its volume spec, so `-iv <socket path>` and `-iv<socket path>` both register a socket volume. A shell string command is tokenised on whitespace with quoted segments kept together where possible, so whitespace inside a token still collapses and an absolute executable path with spaces can shift the first token. A shell wrapper entry such as `command` set to `sh` with args `["-c", "docker run ..."]` is not unwrapped: the launcher is the shell, so no container flags are derived for it. Config entries also still pass the existing explicit MCP gate before any service is created, so a docker entry whose image token carries no MCP classified package reference, no non-stdio transport, and no `mcp` marker can be dropped without an args record, and the same gate can drop a `sh -c` entry. For Codex files, an explicit `default_permissions` profile takes precedence over the legacy `sandbox_mode` and `approval_policy` pair and the two do not compose: built-in profile names map to the legacy sandbox values, a custom profile resolves through its `[permissions.<name>]` table by allowlisted `sandbox_mode` and by `approval_policy` when that field is present in the table, and a safe resolved profile suppresses a legacy danger pair while a danger resolved profile replaces a legacy safe pair. The custom profile name itself is never copied, and an unresolved custom name with no table falls back to the legacy pair. Agent file facts use `cdx:agent:sandboxMode`, `cdx:agent:permissionBypass`, and `cdx:agent:permissionMode`, as described in `docs/CUSTOM_PROPERTIES.md`.

### MCP primitive components

- `cdx:mcp:role=tool|prompt|resource|resource-template`
- `cdx:mcp:serviceRef=<service bom-ref>`
- `cdx:mcp:description`
- `cdx:mcp:resourceUri`
- `cdx:mcp:toolAnnotations`

### Community agent/tool/skill components

- `cdx:agent:framework=opencode|nanocoder|langgraph|crewai`
- `cdx:agent:inventorySource=community-config`
- `cdx:agent:description`
- `cdx:agent:mode`
- `cdx:agent:model`
- `cdx:tool:description`
- `cdx:tool:category`
- `cdx:tool:tags`
- `cdx:tool:triggers`
- `cdx:skill:name`
- `cdx:skill:description`
- `cdx:skill:license`
- `cdx:langgraph:graphEntryPoint`
- `cdx:crewai:*`

MCP servers discovered through a harness plugin carry the same origin
properties as the plugin they belong to (`cdx:agent:origin`,
`cdx:agent:marketplace`, `cdx:agent:pluginRef`), so an audit can tell a
server the harness bundles from one a third-party plugin adds. The
`ai-agent` audit category rule AGT-010 reports a third-party plugin that
ships an MCP server or hooks. The approved marketplace allowlist (AGT-015)
checks the marketplace source recorded on agent artifacts such as plugins,
extensions and skills, not the MCP servers themselves; an MCP server that
belongs to a plugin is covered through the plugin. See docs/BOM_AUDIT.md and
docs/AGENTIC_INVENTORY.md for the vocabulary.

### MCP Registry manifest components

For `server.json` manifests, cdxgen emits a file component
(`cdx:file:kind=mcp-server-manifest`) plus one component per declared
distributable package and one service per remote endpoint:

- `cdx:registry:server:name`, `cdx:registry:server:version`
- `cdx:registry:server:packageCount`, `cdx:registry:server:remoteCount`
- `cdx:registry:server:packageRegistryType=npm|pypi|nuget|oci|mcpb`
- `cdx:registry:server:packageTransport`

### MCPB / DXT bundle components

For `.mcpb` / `.dxt` bundles, cdxgen reads only the embedded `manifest.json`:

- `cdx:file:kind=mcp-bundle`
- `cdx:mcpb:manifestVersion`, `cdx:mcpb:serverType`
- `cdx:mcpb:toolCount`, `cdx:mcpb:promptCount`
- `cdx:mcpb:userConfigFieldCount`, `cdx:mcpb:secretFieldCount`, `cdx:mcpb:injectsSecretEnv`
- `cdx:mcpb:platformBinaryCount`

### Claude Code plugin and subagent components

- `cdx:file:kind=agent-plugin|agent-plugin-listing`
- `cdx:plugin:description`, `cdx:plugin:author`
- `cdx:plugin:commandCount`, `cdx:plugin:agentCount`, `cdx:plugin:skillCount`, `cdx:plugin:hookCount`, `cdx:plugin:mcpServerCount`
- `cdx:skill:specValid`, `cdx:skill:hasScripts`, `cdx:skill:hasReferences`, `cdx:skill:hasAssets`

## Example

```bash
cdxgen -t mcp /path/to/mcp-server -o bom.json --bom-audit --bom-audit-categories mcp-server
```

Things to inspect in the resulting BOM:

- `.services[]` for discovered MCP servers
- `.components[] | select(.properties[]?.name == "cdx:file:kind" and .properties[]?.value == "mcp-config")` for shipped MCP config files
- `.components[] | select(.properties[]?.name == "cdx:file:kind" and (.properties[]?.value == "agent-instructions" or .properties[]?.value == "skill-file"))` for shipped AI instruction/skill files
- `.components[] | select(.properties[]?.name == "cdx:mcp:role")` for tools/prompts/resources
- `.dependencies[] | select(.ref | startswith("urn:service:mcp:"))` for service-to-primitive links
- `.annotations[]` for MCP BOM-audit findings

## Security notes

The most important current security checks are:

- unauthenticated Streamable HTTP MCP servers
- unauthenticated MCP tool exposure
- network-exposed servers built on non-official MCP SDKs or wrappers
- networked MCP endpoints discovered only from configuration files
- inline credentials or token-forwarding settings in MCP configs
- dynamic client registration paired with static client identities in MCP configs
- public or tunneled MCP endpoints referenced only from AI agent files
- hidden Unicode in AI agent instruction and skill files
- agent-file MCP references that are not otherwise declared in package or source inventory
- build/post-build BOMs that contain shipped MCP configs or AI instruction/skill files
- configurations still relying on features deprecated by the MCP 2026-07-28 spec (MCP-009)
- MCPB/DXT bundles that inject secret configuration as environment variables (MCP-010)

## Recommended release-review commands

Keep and flag the files:

```bash
cdxgen -t js \
  --bom-audit \
  --bom-audit-categories mcp-server,ai-agent \
  --tlp-classification AMBER \
  -o bom.json \
  /path/to/repo
```

Drop them for a package-only SBOM:

```bash
cdxgen -t js \
  --exclude-type ai-skill \
  --exclude-type mcp \
  -o bom.json \
  /path/to/repo
```

HTTP MCP endpoints should be authenticated, Origin-validated, and pinned to trusted SDK provenance before external exposure.

## Known limits

- the current implementation is strongest for literal ESM/CJS patterns and explicit object literals
- dynamically generated tool names, endpoints, or capability objects may be missed
- provider/model detection is best-effort and only records explicit literals
- stdio servers are inventoried, but HTTP-centric auth rules intentionally focus on network-exposed servers
- MCP configs, registry manifests, MCPB bundles, agent instruction files and the community agent, rule and skill files are read only when they are regular files of at most 4 MiB inside the scanned directory. A symbolic link is not followed, even one that stays inside the project, so a `CLAUDE.md` that links to `AGENTS.md` is inventoried once, as `AGENTS.md`, and a skill's `scripts`, `references` or `assets` folder counts only when it is a real directory

## Gap analysis: server pinning, transport, and composition

This section records the gap between the current MCP inventory and what an
Agent BOM needs, and what cdxgen does about it. The CycloneDX working group's
agent-BOM proposal is still an open discussion (the `#895` reference in earlier
planning does not resolve to a published, ratified standard), so every new
field below is **experimental, off by default, and namespaced under `cdx:mcp:`**
so migration is mechanical when a standard lands.

### Relationship to `-t ai-provenance`

`-t ai-provenance` (aliases `ai-authorship`, `aicode`, `ai-codegen`) is a
distinct concern: it is an opt-in **generation-time property injector** that
runs `collectAiProvenance` / `collectAiOversight` over git history and CI
config and writes `cdx:ai:codegen:*` / `cdx:ai:oversight:*` to the document
root. It does not inventory MCP servers. The MCP inventory itself is produced
by the `mcp` / `js` / `python` project types via `lib/inventory/mcp*.js` and
`lib/inventory/analyzer.js`. The work below extends that inventory; it does not
change what `-t ai-provenance` emits.

### What already works

- **Local npm-package MCP servers are not opaque.** A server shipped as an npm
  package is produced by the normal language pipeline as one `library` component
  per installed package (server plus each transitive), each carrying its own
  purl and ssri integrity from the lockfile. Transitive dependencies are
  therefore already resolved. `enrichComponentWithMcpMetadata` only adds the
  `cdx:mcp:package` / `cdx:mcp:role` tags on top.
- **Transport and exposure are recorded for discovered _services_.** Config-file
  servers (`mcpConfigParser`) and source-code servers (`analyzer`) emit
  `cdx:mcp:transport` (`stdio` / `sse` / `streamable-http` / `websocket`) and
  `cdx:mcp:exposureType` (`local-only` / `networked-public`).

### The two real gaps

1. **Pinning is decorative without an explicit pinning state.** A package
   component may carry a hash, but nothing says _whether_ a given MCP server is
   pinned, and an unpinned or unhashable server can serialize identically to a
   pinned one. A remote server discovered only as a service has no package
   component and therefore no hash at all, yet nothing records that absence.
2. **Transport is not recorded on package components.** `mcp.js` stamps a _role_
   (`server-sdk`, `client-sdk`, `transport-sdk`, …) but never the transport
   mechanism, so a package-typed server cannot be distinguished from a
   transport-layer library without reading the service inventory.

### What cdxgen does about it (experimental)

Behind `--experimental-mcp-pinning` (or `CDXGEN_EXPERIMENTAL_MCP_PINNING=true`),
off by default:

- For every component tagged `cdx:mcp:package`, cdxgen records an explicit
  `cdx:mcp:pinning` property:
  - `pinned` when the component carries a `hashes[]` entry (or an ssri
    `_integrity` that `processHashes` converts),
  - `unpinned` when the component is a package but has no hash,
  - `unhashable` for servers discovered only as services with no resolvable
    package.
    Absence is never implied: an unhashable server is labelled, not left blank.
- One CycloneDX 1.7 citation covers every pinned package, recording that the
  integrity values came from the package registry. It is attributed to the
  cdxgen tool component, the only object in the BOM that can carry the claim;
  in a document with no cdxgen tool component the citation is omitted rather
  than pointed at an invented reference.
- Remote servers (no local package) additionally get
  `cdx:mcp:composition=unknown`, so a consumer never mistakes a
  composition-unknown remote for a fully-resolved local package.
- Package-typed servers that can be linked to a discovered service inherit the
  service's `cdx:mcp:transport`.

These properties are subject to change and will be renamed or removed to match
the eventual standard.
