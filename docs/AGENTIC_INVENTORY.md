# Cataloging installed agentic CLI tools

Developers increasingly run more than one agentic coding assistant on the same
machine. A build host might have Kiro CLI, zcode, opencode, and Claude Code all
installed at once, each with its own agents, plugins, and provider settings.
The `agentic` project type gives you a Software Bill of Materials for that
layer, in the same spirit as the `ide-extension` type that inventories editor
extensions.

```shell
cdxgen -t agentic -o agentic-bom.json
```

Discovery is based on the current user's home directory rather than a
repository, so this type does not take a path argument. Because that is a
host-wide scan rather than a project scan, passing an explicit path other than
the current directory is rejected with an error rather than silently ignored,
and the command prints a notice before it scans. The scan reads the well known
home directories of each supported tool and emits one component per tool that
is present.

## What it discovers

```mermaid
flowchart LR
  host["Host home directory"] --> scan["agentic host scan"]
  scan --> kiro["Kiro CLI (~/.kiro)"]
  scan --> zcode["zcode (~/.zcode)"]
  scan --> opencode["opencode (~/.config/opencode)"]
  scan --> claude["Claude Code (~/.claude)"]
  kiro --> kagents["agent definitions"]
  zcode --> zplugins["cached plugins"]
  opencode --> ocprov["provider services"]
```

Each installed tool becomes a `type: application` component with a
`pkg:generic/cdxgen-agentic/<tool>` package URL. A generic purl is the honest
representation here: these tools ship as self contained executables, not as a
resolvable source package or dependency graph. The `cdxgen-agentic` namespace
keeps these identifiers from colliding with unrelated `pkg:generic` components
when BOMs are merged. When a tool records its version in a declarative file,
that version is added to the purl. Tools that only report their version by
running the binary are cataloged without a version, because the scan never
executes tool binaries.

The scan also parses the configuration each tool defines and attaches it as
child components or services with dependency edges back to the tool:

- Kiro CLI agent definitions under `~/.kiro/agents/*.json`, with the model and
  redacted counts of MCP servers, tools, and allow listed tools.
- zcode plugins from the plugin cache, each with its version, license, MCP
  server count, and whether it bundles skills.
- opencode providers declared in `opencode.json` or `opencode.jsonc`, emitted as
  CycloneDX services to match how inference providers are modeled elsewhere in
  the AI inventory.

For Codex and Gemini CLI, the scan reads their MCP server declarations
(`~/.codex/config.toml` and `~/.gemini/settings.json`) to record a server count.
Host scans do not yet emit the project scan sandbox and permission bypass facts for Claude, Codex, or OpenCode settings, and that parity work is deferred.

The diagram illustrates the flow for a subset of tools; the table below
lists every supported home directory.

## Kiro CLI V3 permission posture

The Kiro CLI V3 upgrade rewrites the agent definitions under `~/.kiro/agents`
with a `permissions` object holding `capability`/`effect` rules, and keeps
scope policies in YAML files: the user-scope
`~/.kiro/settings/permissions.yaml` and one
`~/.kiro/workspace-roots/<hash>/permissions.yaml` per workspace. Because what
an agent may do is more security-relevant than how many tools it lists, the
scan summarizes all of it.

Each agent definition carries the same `cdx:agentic:permission*` suffixes that
the project scan emits under `cdx:agent:permission*`:

- `permissionRuleCount` with per-effect counts (`permissionAllowRuleCount`,
  `permissionDenyRuleCount`, `permissionAskRuleCount`,
  `permissionEvaluateRuleCount`),
- `permissionCapabilities`, the sorted capability names such as `all`,
  `fs_write`, or `shell`,
- `permissionAllowsAll` and
  `permissionUnrestrictedAllowCapabilities`, the posture booleans and tokens
  for allow rules with no `match` restriction,
- `permissionPolicyPresets`, the allowlisted policy presets such as
  `approve-for-me`, and `permissionUnknownPolicyPresetCount`, the number of
  listed presets outside the allowlist, whose names are not copied,
- `permissionWorkspaceTrusted` when the summarized document declares it, and
- `upgradeRevision`, the integer `kiroUpgrade.revision` of the V3 upgrade.

The kiro-cli tool component counts the MCP servers in
`~/.kiro/settings/mcp.json` in `cdx:agentic:mcpServerCount`, and carries the user-scope posture from
`~/.kiro/settings/permissions.yaml` plus aggregate workspace counts:
`workspacePermissionFileCount`, `trustedWorkspaceCount`, and
`workspaceWithAllowRuleCount`.

The rule `match` and `exclude` patterns, reasons, paths, agent prompts, and
the `kiroUpgrade` fingerprint and source are never copied. Capability names
must match a strict lowercase token shape, and policy presets must be on the
allowlist, so a crafted file cannot smuggle free text into the BOM. The
hash-named workspace directories are never emitted; only the counts above
describe them.

## Supported tools

| Tool               | Home directory scanned                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------------ |
| Kiro CLI           | `~/.kiro`, recognised by `settings/cli.json` or `sessions/cli`, and the platform support directory           |
| Kiro (editor)      | `~/.kiro`, recognised by `~/.kiro/extensions`                                                                |
| zcode              | `~/.zcode`                                                                                                   |
| opencode           | `~/.config/opencode`, `~/.opencode`, `~/.local/share/opencode`                                               |
| Claude Code        | `~/.claude`, plus the user MCP servers in `~/.claude.json`                                                   |
| Claude Desktop     | `~/Library/Application Support/Claude`, `%APPDATA%\Claude`, `~/.config/Claude`                               |
| OpenAI Codex       | `~/.codex`                                                                                                   |
| Gemini CLI         | `~/.gemini`                                                                                                  |
| Qwen Code          | `~/.qwen`                                                                                                    |
| Amazon Q           | `~/.aws/amazonq`                                                                                             |
| Aider              | `~/.aider`                                                                                                   |
| Cursor             | `~/.cursor`                                                                                                  |
| Windsurf           | `~/.codeium/windsurf`                                                                                        |
| Devin Desktop      | `~/.devin`, with MCP servers in `~/.config/devin/config.json`                                                |
| Trae               | `~/.trae`                                                                                                    |
| Antigravity        | `~/.antigravity`                                                                                             |
| Antigravity IDE    | `~/.antigravity-ide`                                                                                         |
| Qoder              | `~/.qoder`                                                                                                   |
| Void               | `~/.void-editor`                                                                                             |
| Goose              | `~/.config/goose`                                                                                            |
| Amp                | `~/.config/amp`                                                                                              |
| GitHub Copilot CLI | `~/.copilot-cli`, `~/.copilot`                                                                               |
| Crush              | `~/.config/crush`                                                                                            |
| Factory Droid      | `~/.factory`                                                                                                 |
| Augment Auggie CLI | `~/.augment`                                                                                                 |
| Continue           | `~/.continue`                                                                                                |
| Cline CLI          | `~/.cline`                                                                                                   |

The AI editors in this list (Cursor, Windsurf, Devin Desktop, Kiro, Trae,
Antigravity, Qoder and Void) also report the version of the installed editor,
read from its `product.json` without running it, its install folder in
`cdx:agentic:ideInstallDir`, and the number of extensions in its extensions
folder in `cdx:agentic:extensionCount`. `cdx:agentic:ide` and the `ai-ide` tag
are added only when the editor itself is found, because `~/.cursor` or
`~/.codeium/windsurf` can also come from a CLI or an editor plugin alone. To list those extensions themselves,
with their versions, target platforms, install times and entry-file hashes,
run `cdxgen -t vscode-extension` (see [PROJECT_TYPES.md](PROJECT_TYPES.md)); the
two types can be combined as `-t agentic,vscode-extension`. For Cursor, the scan
also counts the user rules in `~/.cursor/rules`, the skills in `~/.cursor/skills`
and the allow and deny rules in the Cursor CLI's `cli-config.json`, without
copying the rules.

Claude Code and Codex versions come from the release folder that the native
installer's launcher links to (`~/.local/bin/claude` and
`~/.codex/packages/standalone/current`).

## Safety and privacy

These directories hold sensitive material next to configuration: credential
files, session transcripts, plan histories, and telemetry. The scan is built to
stay away from all of it. It reads declarative configuration files to derive
counts and small enumerated values such as the default agent name, but it never
opens credential stores, session logs, or transcript files, and it never copies
prompt text or secret values into the BOM. The emitted properties are limited to
tool identity, versions, directory paths, and structural counts.

Configuration files are read only when they are regular files of bounded
size, so a FIFO or a device in their place cannot stall the scan. A symlinked
configuration file, as dotfile managers create, is followed, except when cdxgen
runs as root.

Local filesystem paths are redacted to a `~`-relative form (for example
`~/.kiro`) so the BOM does not carry the local user name in `cdx:agentic:home`,
`cdx:agentic:supportDir`, or `internal:SrcFile`.

Because this is a fixed host scan rather than a project scan, it does not apply
project scan filters such as `--exclude`; those options have no effect on this
path.

## Reading the result

Useful things to inspect in `agentic-bom.json`:

- `.components[] | select(.purl | startswith("pkg:generic/cdxgen-agentic/"))`
  for the installed tools and their versions.
- `cdx:agentic:mcpServerCount` on an agent or plugin to see how much MCP surface
  a tool wires in.
- `cdx:agentic:pluginCount` and `cdx:agentic:enabledPluginCount` to compare
  installed against active plugins.
- `.services[]` for opencode provider services.
- `.dependencies[]` to trace which agents, plugins, and providers belong to each
  tool.

## Origin of every artifact

Every agent skill, plugin, hook file, extension and MCP server the scan
reports carries the origin vocabulary next to the tool facts, so a BOM can
say not just what is installed but where it came from:

- `cdx:agent:harness`: the harness or harnesses whose loader reads the
  artifact. A folder more than one harness reads, such as `~/.agents/skills`,
  lists all of them.
- `cdx:agent:origin`: one of `harness-bundled`, `admin-managed`,
  `org-synced`, `vendor-marketplace`, `vendor-listed-third-party`,
  `third-party-marketplace`, `package-registry`, `project`, `user-local` or
  `unknown`. The order is the trust order: bundled and admin locations are
  only written by the harness or an administrator, while anything a
  marketplace lists is self-declared content.
- `cdx:agent:installScope`: the harness's own scope word for the location
  (`user`, `project`, `repo`, `system`, `plugin`, `git`, `link`, `package`,
  `local`).
- `cdx:agent:originEvidence`: what the decision rests on: `registry-record`
  (read from the harness's own install state), `marker-file`,
  `harness-binary`, `package-owner`, `reserved-marketplace`, or the weaker
  `path-convention`.
- `cdx:agent:marketplace`, `cdx:agent:marketplaceSource`,
  `cdx:agent:pluginRef`: the marketplace the content came from, its reduced
  source (`github:owner/repo`, `git:host/org/repo`, `local`), and the
  harness's own `plugin@marketplace` reference.
- Lifecycle flags: `cdx:agent:installed=false` marks a marketplace checkout
  that is a listing rather than an install, `cdx:agent:bundledMismatch=true`
  marks a bundled skill with a file the installed harness binary does not
  carry (see below), and `cdx:skill:shadowsBundled` names the bundled skills
  a project or user skill replaces by taking their name. The bundled names
  are read from the scanned system: the Codex `.system` folder and the
  `skills/builtin` folder of an installed Gemini CLI package. A harness that
  is not installed names nothing.
- `cdx:agent:contentHash`: the SHA-256 of a skill's SKILL.md, hex, so fleet
  tools can compare one version of a skill across hosts.

### Verifying bundled Codex skills

Codex compiles its `.system` skills into its executable and installs them to
`$CODEX_HOME/skills/.system/<name>/` beside a `.codex-system-skills.marker`
file. The scan compares every file of every `.system` skill with the Codex
binary that is installed on the scanned system, so no list of release hashes
is kept in cdxgen. The binary is found without reading PATH and is never run:
the standalone layout `<CODEX_HOME>/packages/standalone/current/bin/codex`
(`codex.exe` on Windows), the npm package
`node_modules/@openai/codex/vendor/<target>/codex/codex`, and the Homebrew
cask layout `Caskroom/codex/<version>/bin/codex`. The npm and Homebrew
folders belong to the machine, so only a scan of the scanning user's own
home looks at them; an image root and a copied home use the standalone
layout alone. A link that leaves the layout's folder is refused, and a
binary over 512 MiB is skipped. The binary is read once, in chunks, and the
answer is kept for the process.

A skill whose files are all in the binary reports the origin evidence
`harness-binary` and `cdx:agent:verifiedAgainst` with the binary's version.
When the binary is installed and a skill has a file it does not carry, a
file that was changed, or an extra file, the skill keeps the marker
evidence and gets `cdx:agent:bundledMismatch=true`. A link inside a skill
folder, a file over 1 MiB and a skill with more than 256 files cannot be
genuine and count as a mismatch. When no binary is found, or the binary
holds none of the installed skills' `<skill>/SKILL.md` paths (a build that
does not embed the skills, such as some Homebrew or other packaged builds),
nothing is said about verification and no mismatch is reported. A mismatch
is reported only when at least one of those paths is in the binary, so a
planted skill or a modified genuine one stands out.

The binary stores each embedded file as a table entry of four 64-bit words
(path pointer, path length, contents pointer, contents length) beside the
contents. When at least one installed file has such an entry, every
non-empty file must have one with its own path length and size, which is
what rejects a file that was cut short at the end. A plain substring match
accepts a truncated file, because a prefix of the embedded text is still a
substring. The entry layout was confirmed on the 64-bit macOS build of
Codex 0.137.0, where all 49 files of the five bundled skills have exactly
one matching entry. A binary with a different layout falls back to the
substring match, and a truncated file is not detected there. A skill file
that was deleted is not detected either: the check covers the files that are
present.

Gemini CLI reads its built-in skills from its own npm package, so there is
no second copy to compare them with. They keep the `package-owner` evidence
and are not verified.

The same file gets the same answer whichever scan found it. The table below
comes from the fixture in test/data/agent-origin/make-fixture.sh, which
downloads the two genuine bundled Codex skills (skill-creator and imagegen)
from the openai/codex commit behind tag rust-v0.137.0 and checks their
SHA-256 digests, then embeds them in a fake Codex binary under
`packages/standalone/releases/0.137.0-<target>/bin/codex`, so building it
needs network access; run
`-t ai-skill` over the fixture home and project, and `-t agentic` with
`HOME` at the fixture home, and every artifact reports the origin in this
table:

| Artifact | Harness(es) | Origin | Scope | Evidence |
| --- | --- | --- | --- | --- |
| team-lint | amp,codex,gemini-cli,opencode | user-local | user | path-convention |
| gopls-lsp and its contents | claude-code | vendor-marketplace | user | registry-record,reserved-marketplace |
| vendor-scanner and its contents | claude-code | vendor-listed-third-party | user | registry-record,reserved-marketplace |
| deploy-helper and its contents | claude-code | third-party-marketplace | project | registry-record |
| cc-plugin-diff | claude-code | harness-bundled | | registry-record |
| skill-creator, imagegen | codex | harness-bundled | system | harness-binary |
| planted | codex | harness-bundled | system | marker-file |
| my-notes | codex | user-local | user | path-convention |
| git-ext | gemini-cli | third-party-marketplace | git | registry-record |
| linked-ext | gemini-cli | user-local | link | registry-record |
| opencode-example-plugin | opencode | package-registry | package | registry-record |
| local-notify | opencode | user-local | local | path-convention |
| .claude/skills/deploy | amp,claude-code,copilot | project | project | path-convention |
| .agents/skills/skill-creator | amp,codex,copilot,gemini-cli,opencode | project | repo | path-convention |

`planted` is the point of the table: it sits in the bundled location and
carries the marker evidence, but the installed Codex binary does not carry
its content, so
`cdx:agent:bundledMismatch=true` and the AGT-012 audit rule fire on it. The
project `skill-creator` additionally reports
`cdx:skill:shadowsBundled=codex,gemini-cli`.

The `unknown` origin is a real answer, not a gap: a file whose path matches
no rule and no registry record is reported with `cdx:agent:origin=unknown`
rather than guessed. The OBOM path classifies its osquery rows the same way,
and the REPL's `.agentorigins` command groups the BOM by harness, origin and
marketplace.

Audit rules AGT-010 to AGT-017 read these properties; see
docs/BOM_AUDIT.md, including the `--allowed-agent-marketplaces` allowlist
that AGT-015 compares against.

## Related docs

- [AI-BOM Guide](AI_BOM.md)
- [MCP Inventory](MCP.md)
- [Supported Project Types](PROJECT_TYPES.md)
- [Custom Properties](CUSTOM_PROPERTIES.md)
