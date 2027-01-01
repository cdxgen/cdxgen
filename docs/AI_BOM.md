# AI-BOM Guide

AI-BOM in cdxgen is the CycloneDX-first workflow for cataloging AI usage, model references, prompt/config artifacts, MCP surfaces, and AI-specific BOM audit findings from one scan.

cdxgen writes this AI and agentic inventory to the top-level `components[]` and `services[]` of the BOM. The `ai-agent`, `ai-inventory` and `ai-bom` audit rule categories read the agent files from there, and from `formulation[].components` in BOMs written by earlier releases.

## What AI-BOM covers

cdxgen can already emit AI-related evidence in standard CycloneDX documents, including:

- AI inference services discovered from source or config
- model components and local model artifacts, including GGUF, safetensors, ONNX, and
  pickle checkpoints (`.pkl`/`.pickle`/`.joblib`/`.pth`/`.pt`/`.ckpt` with pickle or zip magic bytes, plus corroborated `.bin`)
- agent frameworks and SDKs such as LangChain/LangGraph, LlamaIndex, the Vercel AI SDK,
  the Claude Agent SDK, Google ADK, Pydantic AI, AWS Strands, Agno, the Microsoft Agent
  Framework, Semantic Kernel, smolagents, DSPy, and CrewAI
- inference providers spanning OpenAI, Anthropic, Google, Azure OpenAI, Mistral, Cohere,
  DeepSeek, Groq, xAI/Grok, AWS Bedrock, OpenRouter, Cerebras, DashScope/Qwen, NVIDIA NIM,
  and local runtimes
- prompt and model-routing config files
- AI agent instruction files and skill files, including the open Agent Skills standard
- MCP configs, discovered MCP services, MCP Registry `server.json` manifests, and
  MCPB/DXT bundles

### Kiro project artifacts

`-t ai` inventories the project-level artifacts of Kiro CLI V3 under `.kiro/`,
alongside the same coverage that `.cursor/rules` and friends get:

| Files                                          | Component                                                                                        |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `.kiro/steering/**/*.md`                       | `file` component with `cdx:file:kind=agent-instructions`                                         |
| `.kiro/specs/**/*.md`                          | `file` component with `cdx:file:kind=agent-spec`                                                 |
| `.kiro/skills/*/SKILL.md`                      | skill-file component, modeled like the other Agent Skills                                        |
| `.kiro/agents/*.json`                          | `agent-definition` component with the model, MCP server/tool counts, permission posture, and upgrade revision |
| `.kiro/agents/*.md`                            | `agent-definition` component from the frontmatter                                                |
| `.kiro/settings/permissions.yaml`              | `permission-policy` component with the summarized rule counts and capability names                |
| `.kiro/settings/cli.json`                      | `settings` component with the default agent and a boolean feature-flag count                      |
| `.kiro/hooks/*.{json,sh,bash,zsh,ps1}`         | `hook-file` component; JSON manifests add allowlisted lifecycle events, action types, and a count |
| `.kiro/workflows/*.{yaml,yml,json}`            | `workflow-file` component                                                                        |

The permission posture uses the same suffixes as the host scan, under the
`cdx:agent:` namespace: rule counts per effect, capability names, the
unrestricted-allow booleans, the allowlisted policy presets, and the integer
`kiroUpgrade` revision of an agent. Match patterns, excludes, prompts,
resource values, tool settings, fingerprints, hook commands, and workflow
contents are never copied. A planted credential in a hook script still sets
`cdx:agent:credentialExposure=true` through the indicator labels, never
through its content.

Repositories that keep this content outside `.kiro`, such as
aws-samples/sample-kiro-cli-multiagent-development, are covered too, but not
by a bare `steering/*.md` glob, which would fire on every documentation
repository. A directory counts as a Kiro configuration root only when its
`settings/permissions.yaml` holds rules with `capability` and `effect`, or its
`settings/cli.json` carries a `chat.`-prefixed key. Only a validated root
contributes its `steering/*.md`, `settings/cli.json`,
`settings/permissions.yaml`, and `hooks/*.json`; a plain documentation
`steering/` folder yields nothing.

Project scans also inventory Claude Code `.claude/settings.json` and `.claude/settings.local.json`, Codex sandbox and approval facts from `.codex/config.toml`, and OpenCode allow-all permission facts at file and per-agent level, recorded as `cdx:agent:sandboxMode`, `cdx:agent:permissionBypass`, `cdx:agent:permissionMode`, and permission rule counts without copying permission patterns.

Every agent skill, plugin, extension and MCP server the inventory reports also
says where it came from through the origin vocabulary: `cdx:agent:origin`
distinguishes content the harness itself ships from a marketplace install, a
project folder and the user's own directory, `cdx:agent:marketplaceSource`
names the marketplace it was fetched from, and the lifecycle flags mark a
marketplace checkout that is not an install (`cdx:agent:installed=false`),
and a skill that shadows a bundled one (`cdx:skill:shadowsBundled`). The vocabulary, its values, and the reproducer
table that exercises them are described in docs/AGENTIC_INVENTORY.md, and the
audit rules that read them are AGT-010 to AGT-016 in docs/BOM_AUDIT.md.

Paths are recorded relative to the scanned directory. An MCP config file, an
MCP Registry `server.json` or an agent instruction file is a `file` component
with the bom-ref `file:<relative path>` (for example `file:.mcp.json`), and the
services found in it, including LangGraph graph services, carry the same
relative path in `internal:SrcFile`, so two scans of the same commit in
different directories produce the same references.

For Hugging Face model repositories, cdxgen uses Hugging Face Package-URL `pkg:huggingface/<namespace>/<name>@<revision>` identifiers when a compliant model repository reference is available. Other `machine-learning-model` components get a `pkg:generic/<provider>/<name>` purl, whatever other project types the scan combines, because a model is not a package of the scanned ecosystem and an ecosystem purl would send it to the wrong registry lookup. The provider and runtime of a model found in source code come from the call that names it, such as the client object (including a client kept on `self` or `this`, an aliased `from x import Y as Z` import, a CommonJS `require` binding, a LangChain chat model, a Vercel AI SDK provider factory such as `openai("gpt-4o")` or a `GenerativeModel`), a `from_pretrained` receiver, a `pipeline` call or an `InferenceClient`. `cdx:ai:providerAttribution` records which evidence decided the provider: `call-site`, `model-route` (a route such as `anthropic/claude-3-5-haiku`), `file-singleton` (the call gave no clue and the file declares exactly one provider, so the provider is inferred), `huggingface-reference` and `model-name` (the identity the name implies) or `ambiguous`. When a file declares two or more providers and the call gives no clue, the provider is not taken from whichever came first: the model keeps the identity its name implies, or none, and is attached to no service. A model is attached to a service only through `call-site`, `model-route` and `file-singleton` evidence, or through `huggingface-reference` when the call runs it with a local runtime. A model has one `cdx:ai:provider` and one `cdx:ai:providerAttribution`; where two sightings disagree the stronger evidence wins. A `model="org/name"` given to another provider's client belongs to that provider's service and is not also a Hugging Face reference. The BOM annotation follows the same contents: a BOM holding machine-learning-model components, data components or files of an AI kind (model artifacts, prompt files, agent instructions and skills) reads as an AI-BOM even when it also holds services, so `-t ai-skill` alone gives an AI-BOM, and SaaSBOM is reserved for BOMs whose subject is services alone, such as `-t mcp`. A pedigree, model card or data entry on an ordinary library does not make a BOM an AI-BOM.

A call often names its model through something else, and cdxgen follows the name when the value can be read from the source. In Python, JavaScript and TypeScript it follows constants, class attributes and `self` or `this`, entries of a dict or object, enum members, parameter defaults, fields of data classes and pydantic models, `argparse`, `click` and `typer` defaults, the default of an environment variable, both arms of a conditional, and the value that a function of the same file returns or is called with. Scope and order count: a parameter hides a constant of the same name, the last assignment before the call wins, and when several branches assign the name each of them is listed. `cdx:ai:modelReference` says how the model was named, so that a constant can be told from a default that the environment may replace. The occurrence points at the call.

Nothing is guessed. A template or an f-string with a value in it, a concatenation, the result of an unknown function, a local path, a bucket URL and an environment variable without a default give no model, and the service then reads `cdx:ai:modelSelection` `implicit`. A table that is read with a key only the running program knows, such as `MODELS[size]`, lists all its entries when it is written out in the source and has at most 64 of them; a longer table is a catalogue to choose from and is left out. A name that is imported from another file of the project is followed through at most two files. Only relative imports, packages below the scan root and the `@/` and `~/` prefixes are looked up, among the files the scan already reads, and the model then has a second occurrence where the name is defined. Arguments that are passed from one file to a function in another are not followed.

A name counts only at a call that is known to take a model: a method of a recognised client, a `from_pretrained`, an HTTP request whose URL is a model endpoint, an object that holds both `model` and `messages`, and the loaders of sentence-transformers, faster-whisper, whisper, vLLM, huggingface_hub, PEFT, transformers, `torch.hub`, LangChain, litellm, DSPy, pydantic-ai, the OpenAI Agents SDK and the Gemini SDKs. SentenceTransformer completes a short name such as `all-MiniLM-L6-v2` with the owner `sentence-transformers`, so cdxgen lists `sentence-transformers/all-MiniLM-L6-v2` with its Hugging Face purl; the few names the library loads from the root of the Hub, such as `bert-base-uncased`, stay as they are. A quoted `model` in any other call or object is still listed, unless the value is unknown to the catalogue and no name around it hints at a language model, as in `Car(model="Tesla-Y")` or `{ make: "BMW", model: "X5" }`.

AI provider services describe the clients the code constructs and the models it calls, one service per deployment. An SDK import alone makes no service: a service exists once a client is constructed, a model is called or a provider URL appears in code. The constructor's own `base_url`, `baseURL`, `host`, `azure_endpoint` or `endpoint` argument decides which service a client belongs to: a host listed in `data/ai-providers.json` names that provider (OpenRouter, Together, DeepInfra and so on), a loopback host names the local server by its conventional port (an OpenAI client on `localhost:11434` is an ollama service, never an OpenAI one), and a same-file constant holding the URL is followed. When the argument is not a literal URL, or names a host the table does not know, the client is a service named `<sdk>-compatible endpoint` with no endpoint, `cdx:ai:endpointSource` `unresolved` and no trust facts, and its models carry no `cdx:ai:provider`. Hosted services carry their canonical endpoint and provider URL from `data/ai-providers.json` when the source names none (`cdx:ai:endpointSource` `provider-default`, or `observed` where the code wrote the URL), `x-trust-boundary: true`, `trustZone` `external` and the property `cdx:service:direction` `outbound`, because a hosted AI provider is a call the application makes out. A hosted provider with a known host but no default endpoint (DeepInfra, Hugging Face) gets the same facts once a remote endpoint is seen; providers whose endpoint depends on a tenant or region (Azure OpenAI, Bedrock, Vertex AI) get no invented endpoint and read `unresolved`. Local runtimes get `x-trust-boundary: false`, `trustZone` `local` and no direction, as separate services from any hosted service of the same provider id: `ollama.Client(host="https://ollama.com")` is the hosted `Ollama Cloud API`, a transformers pipeline is `<provider> transformers runtime (local)` even when the same file also calls a hosted `InferenceClient`, and a local `gpt2` pipeline never creates an OpenAI service. `authenticated` is `true` only when the credential is passed to that client's constructor: an `api_key`, `apiKey`, `token` or Authorization header value that is a literal other than a placeholder (`ollama`, `EMPTY`, `dummy`, `lm-studio`, `none`, `sk-no-key-required` and the like), an expression that reads the environment, or a variable the file assigned from either. A client that relies on the SDK's implicit environment variable, `api_key=None`, an unrelated environment read and a config dict that is not passed to the client leave it unset. The value of a key is never recorded. Services are merged across files by name, so one credentialed client marks that service for the whole scan. The provider hosts, default endpoints and local ports live in `data/ai-providers.json`, with a source URL and review date on every row.

A URL that no client is given makes a service only when it is the address of an API. News, documentation, settings and repository pages on the host of a provider are left out, and so are the files and pages of the Hugging Face Hub, whose models are still reported. On `gitlab.com` and `api.cloudflare.com` only the AI paths count. A loopback URL counts on port 11434 or 4891, which Ollama and GPT4All use and other servers rarely do. On any other port, 8080, 8000 and 1234 included, it needs further evidence: a path of the OpenAI-compatible API such as `/v1/chat/completions`, a word such as `llm`, `vllm` or `openai` before it on its line, or a path below `/v1` in a file that imports an AI package. A loopback URL passed to the constructor of a client always counts.

Source scans read code only. Comments, docstrings, template literals and the contents of strings are blanked before the import, URL, model, client and unsafe-load patterns run, so a model named in a comment or a `pickle.load` inside a string is not inventoried. This applies to Python and to JavaScript or TypeScript files, to the code cells of notebooks and to the `<script>` blocks of Vue and Svelte components. A notebook is read in the language of its kernel; a cell in another language (a VS Code language id, or a magic such as `%%bash` or `%%javascript`) and a file written with `%%writefile` are read apart, while Markdown cells, outputs and package installs are not read. An occurrence is a line of the `.ipynb` file, which is always line 1 when the notebook is stored on one line. The markup of a component contributes only the URLs that start a quoted value, such as a form action: an expression like `:model="form"` names a variable, not a model. In shell, prompt and agent files an unquoted model counts only as the whole value of a `model:` key at the start of a line, or in a YAML flow mapping, and a type name or `inherit` is not a model. `torch.load`, `pickle`, `joblib` and `numpy` loads count only where the file imports that module, and the call's arguments are read with string-aware parentheses, so `weights_only=True` is found after a `)` inside a string and ignored inside a comment. Source files under `site-packages`, `node_modules`, `vendor`, `third_party`, `build`, `.tox`, `.nox` or `__pypackages__` below the scan root, and under any virtual environment (a directory holding `pyvenv.cfg` or `conda-meta`), are skipped, as are paths the regular exclude options skip.

When model cards reference Hugging Face datasets, cdxgen also keeps those dataset links stable by emitting reusable dataset component references with explicit Hugging Face purls alongside inline dataset summaries where appropriate.

When remote resolution is enabled for a Hugging Face URL or purl, cdxgen now follows the revision-aware Hub endpoints used by the official `huggingface.js` client. This lets AI-BOM preserve explicit purl revisions, remote popularity/runtime hints, and Space-linked model/dataset relationships instead of treating every remote reference as an unversioned HEAD lookup.

You can then audit that BOM with AI-focused rule packs.

## Quick start

```bash
# Generate an AI/ML BOM and run the preferred AI-BOM audit alias
cdxgen -r --include-formulation -o aibom.json --bom-audit --bom-audit-categories ai-bom .

# Same flow via the dedicated AI-BOM CLI
aibom .

# Explicit project type form when combining AI inventory with other cdxgen options
cdxgen -t ai --include-formulation .

# Generate a direct AI-BOM from a Hugging Face purl, URL, Modelfile, or GGUF file
aibom pkg:huggingface/rohitnagareddy/Qwen3-0.6B-Coding-Finetuned-v1
aibom https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Qwen-7B
aibom /absolute/path/to/Modelfile
aibom /absolute/path/to/model.gguf

# Re-audit a saved AI BOM later
cdx-audit --bom aibom.json --direct-bom-audit --categories ai-bom

# Focus only on governance findings
cdx-audit --bom aibom.json --direct-bom-audit --categories ai-governance
```

## Command and project-type aliases

The dedicated `aibom` command is the focused AI-BOM entry point. Internally it defaults to:

- `--type ai`
- `--include-formulation`
- `--bom-audit-categories ai-bom`

The accepted project-type aliases for this mode are:

- `ai`
- `aibom`
- `ai-bom`

An AI-BOM scan also includes the community agent-configuration files that
`-t ai-skill` models: the Kiro project artifacts described above, Cursor and
Windsurf rules, Claude Code subagents, commands and skills, OpenCode and
Nanocoder configurations, LangGraph and CrewAI definitions. The top-level
instruction files (`CLAUDE.md`, `.github/copilot-instructions.md`, and
similar) stay with `-t ai-skill`. Pass `--exclude-type ai-skill` to keep only
the models, services, and prompt-config artifacts.

Use `aibom <input>` when you want the dedicated AI-oriented defaults for a single scan. Use `cdxgen -t ai ...` when you want to combine AI inventory with other `cdxgen` project types or flags explicitly.

A scan whose every project type is one of the AI types (`ai`, `mcp`, `ai-skill`, alone or combined, for example `-t ai,mcp`) keeps dependency installation off unless the operator passes `--install-deps` or sets `CDXGEN_INSTALL_DEPS=true`. An AI scan reads agent configurations and source signals and never needs the dependencies of the manifests it meets, so installs of the scanned project's own code stay an explicit choice. A mixed selection such as `-t js,ai` keeps the default behaviour of a JavaScript scan.

## AI-BOM categories

`ai-bom` is the preferred umbrella alias. It expands to:

- `ai-governance`
- `ai-security`
- `ai-performance`
- `ai-agent`
- `mcp-server`

The older `ai-inventory` alias still works for `ai-agent,mcp-server` compatibility.

## Formal CycloneDX output

For AI/ML scans, the primary AI and agentic evidence is emitted under:

- `formulation[].components`
- `formulation[].services`
- `formulation[].workflows`

and any discovered formulation services are also merged into top-level `services` for normal BOM consumers.

### Agent tool allow lists

`cdx:agent:tools` and `cdx:agent:disallowedTools` record the tools an agent
definition allows or denies, at every spec version. The allow list is split on
the commas outside parentheses and each entry keeps only its tool name, so the
commands, paths and arguments an entry scopes its tool to never reach the BOM.
An entry that had a scope is written `Name(...)`: `Read, Bash(git status:*)`
becomes `Read,Bash(...)`. Names that are not plain tool names, such as paths or
anything that looks like an access token, are dropped. The rules are in
`lib/inventory/agentToolNames.js`.

### Declared coding agents at CycloneDX 2.0

At `--spec-version 2.0` the declared side of coding-agent behaviour becomes
2.0 parties and a behavioral blueprint. Only real agent definitions count: a
component with `cdx:agent:role` (Kiro agents, Claude subagents), or whose
`cdx:file:kind` is `agent-definition` or `claude-subagent`. Instruction files
(`AGENTS.md`, steering), specs, agent configs and plugins are not agents.

- Each agent with a `bom-ref` becomes a party `party-agent-<bom-ref>` in
  `definitions.parties` with the role `agent` and a `system` of kind `agent`
  whose `ref` is the agent component, `label` its name, and `permissions` the
  tool names its config allows (`cdx:agent:tools`,
  `cdx:agent:permissionCapabilities`). Each permission is cut to the tool name
  before any `(`, so `Bash(git status:*)` is `Bash`; Kiro's `@server/tool`
  form is kept; names with other characters, or that look like an access
  token, are dropped; the list is unique and sorted.
- One blueprint, `blueprint-declared-agents`, with `modelTypes: ["behavioral"]`,
  lists the agent parties as actors. Its `behaviors.instances` have
  `acknowledgment: ["declared"]` and a behavior from
  `data/behavior-taxonomy.schema.json`: `ai:agent:invokesTool` for an agent
  that declares tools or MCP servers, and `ai:agent:requestsUserApproval` for
  one whose permission policy has ask rules. The inventory records how many
  MCP servers an agent's own config names but not which, so instances have no
  `targets`.

Nothing is copied from instruction, skill or MCP files: no descriptions,
prompts, commands, arguments, environment values or URLs. Business objectives,
use cases and observed behaviour are out of scope. The 1.7 output is unchanged.
Reading a 2.0 AI-BOM back and rendering it again declares each agent party and
the blueprint once (see
[CDX_CONVERT.md](CDX_CONVERT.md#sections-cdxgen-derives-at-20)).

`-t ai` runs the community agent parsers; add `-t mcp` to also read MCP client
configurations such as `mcp.json`.

## GGUF model inventory behavior

When AI-BOM scans a local `.gguf` artifact, cdxgen now tries to model the result in three layers:

1. a `type: "file"` component for the GGUF artifact itself
2. a `type: "machine-learning-model"` component for the model represented by that artifact
3. standard CycloneDX ML metadata under `modelCard` and `pedigree`, with GGUF-specific details preserved as namespaced custom properties

### Standard CycloneDX fields populated from GGUF

- `modelCard.modelParameters.architectureFamily` from `general.architecture`
- `modelCard.modelParameters.modelArchitecture` from `general.basename`
- `modelCard.modelParameters.task` when GGUF metadata strongly suggests a text-generation or embedding task
- `modelCard.modelParameters.datasets[]` from `general.datasets`
- `modelCard.modelParameters.inputs[]` / `outputs[]` when tokenizer metadata indicates text I/O
- `pedigree.ancestors[]` from `general.base_model.*`
- `externalReferences[]` from `general.url`, `general.repo_url`, `general.source.*`, `general.license.link`, and DOI fields

### GGUF-specific custom properties

GGUF still carries artifact-level details that do not have a direct CycloneDX core field. cdxgen keeps those under namespaced properties such as:

- `cdx:gguf:sizeLabel`
- `cdx:gguf:sidecar`
- `cdx:gguf:shard`, `cdx:gguf:shardIndex`, `cdx:gguf:shardCount`
- `cdx:gguf:tokenizerModel`
- `cdx:gguf:tokenizerTokenCount`
- `cdx:gguf:chatTemplateDetected`
- `cdx:gguf:huggingFaceTokenizer`

The raw tokenizer vocabulary, merge rules, Hugging Face tokenizer JSON, and raw chat template text are **not** copied into the BOM as properties. Instead, cdxgen emits safe derivatives such as counts, booleans, and bounded IDs so the resulting BOM stays useful for policy and review without duplicating large or potentially sensitive payloads.

### Practical review guidance for GGUF

- Review `cdx:ai:quantization` together with `cdx:gguf:quantizationVersion` for local-runtime fit.
- Review `cdx:ai:contextWindow` for governance and performance pressure.
- Review `modelCard.modelParameters.datasets[]` and `pedigree.ancestors[]` to understand training/evaluation lineage.
- Review `cdx:gguf:chatTemplateDetected` and tokenizer properties when prompt packaging or serving behavior matters.
- Review shard metadata on the file component when a deployment expects a multi-file GGUF layout.

## Hugging Face parser behavior

### Remote models, datasets, and Spaces

For direct Hugging Face URLs or `pkg:huggingface/...` inputs, cdxgen resolves the Hub metadata into standard CycloneDX components:

- model repos → `type: "machine-learning-model"`
- dataset repos → `type: "data"`
- Spaces → `type: "application"`

The remote parser now preserves several important relationships:

- explicit purl or `/revision/<rev>` inputs keep that revision in the lookup path
- model-card datasets become reusable `type: "data"` components plus dependency edges
- Space `models[]` and `datasets[]` metadata become related components plus dependency edges from the Space application
- model lineage from `base_model`, `base_models`, and `finetuned_from` is normalized into `pedigree.ancestors[]`
- base models are looked up with the Hugging Face token only while the lineage stays in the namespace of the requested repository; a base model in any other namespace, and everything below it, is looked up anonymously, so a private repository there appears by name only

### Standard Hugging Face → CycloneDX mappings

cdxgen prefers standard CycloneDX fields where the Hub metadata maps cleanly:

- `modelCard.modelParameters.task` from `pipeline_tag` or `model-index`
- `modelCard.modelParameters.datasets[]` from model-card dataset references
- `modelCard.modelParameters.inputs[]` / `outputs[]` from task and widget metadata when I/O shape is clear
- `modelCard.considerations.useCases[]` from the primary task and selected model tags
- `modelCard.considerations.environmentalConsiderations.properties[]` for bounded CO2 metadata derivatives
- `externalReferences[]` for repo distribution URLs, DOI links, arXiv citations, and selected related Spaces

### Hugging Face-specific bounded properties

Some useful Hub metadata still does not fit a stable CycloneDX core field, so cdxgen emits narrow namespaced properties such as:

- `cdx:huggingface:downloads`, `cdx:huggingface:downloadsAllTime`
- `cdx:huggingface:likes`, `cdx:huggingface:likesRecent`
- `cdx:huggingface:gated`, `cdx:huggingface:gatedFieldCount`
- `cdx:huggingface:inferenceProvider`, `cdx:huggingface:inferenceStatus`
- `cdx:huggingface:sdk`, `cdx:huggingface:runtimeStage`, `cdx:huggingface:modelCount`, `cdx:huggingface:datasetCount`

As with GGUF, cdxgen intentionally avoids copying raw high-entropy or reviewer-hostile payloads such as widget conversations, raw gated-access form prompts, or other unbounded metadata blobs directly into top-level BOM properties. Instead it emits stable URLs, counts, enums, booleans, and bounded identifiers.

## What the new AI-BOM rules look for

### Governance

- prompt or model-routing config files shipped in build/post-build BOMs
- AI services used without explicit model identifiers

### Security

- remote AI endpoints using insecure HTTP transport
- model artifacts that load via unsafe pickle deserialization, and source files calling `pickle.load`, `torch.load` without `weights_only=True`, `joblib.load` or `numpy.load(..., allow_pickle=True)`

### Performance

- local AI models with very large context windows
- large local AI models missing quantization metadata

## Local model artifact formats

When AI-BOM scans local model files, cdxgen recognizes several formats and records
format-appropriate metadata without loading tensors or executing model code:

- **GGUF**, full metadata parse (architecture, quantization, tokenizer signals, base-model
  pedigree). See the GGUF section below.
- **safetensors**, reads and validates the JSON header: the tensors must tile the byte buffer without holes or overlaps, each byte range must match its dtype and shape, and the file size must equal the header plus the buffer. A scalar tensor counts as one element. The file component gets `cdx:safetensors:*` properties (tensor count, dtypes, parameter count, the `__metadata__.format` token and a count of metadata keys, never their values). A quantization method is derived when present. A `<stem>.safetensors.index.json` is compared with the shards on disk, and the model records `cdx:safetensors:missingShardCount` and `cdx:safetensors:unexpectedShardCount`.
- **ONNX**, the protobuf header is read by offset (without loading the graph) and must be a plausible `ModelProto`: known fields use their schema wire types, `ir_version` is between 1 and 64, and an `opset_import` or a `graph` is present. The file component records the exporter, its version, the IR version, the domain and the operator sets as `cdx:onnx:*` properties (the default operator set is labelled `ai.onnx`), plus the number of `metadata_props` and the names of a few allowlisted keys, never their values. Exports named with a transformers.js or Optimum data-type suffix (`_quantized`, `_fp16`, `_int8`, `_uint8`, `_q4`, `_q4f16`, `_bnb4`) record it as `cdx:ai:artifactVariant`. External data files beside the model (`<name>.onnx_data`, `<name>.onnx.data`, `<name>.onnx.data_N`) become file components that the ONNX file depends on. The graph is not walked, so an external-data `location` that has no matching sibling file is not reported.
- **Pickle checkpoints**, `.pkl`, `.pickle` and `.joblib` files (`python-pickle`) and `.pt`, `.ckpt`, corroborated `.bin` and magic-checked `.pth` files (`pytorch-pickle`) are inventoried and flagged with `cdx:ai:unsafeDeserialization=true` on both the model and the file component, with a SHA-256 of the file, because loading a pickle checkpoint executes code. The pickle extensions have no name or size gate, but every one of them needs pickle (`0x80`) or zip (`PK`) magic bytes, so an empty file, a text file or a `.pth` path-configuration shim is not taken for a model (`.joblib` also accepts joblib's zlib, gzip, bzip2 and xz compression signatures). The generic `.bin` extension keeps a model-like name and minimum-size corroboration. The audit rule AIS-003 reports each artifact once, on the file component. Unsafe loads in source code (`pickle.load`/`loads`, `joblib.load`, `torch.load` without a literal `weights_only=True`, and `numpy.load` with `allow_pickle=True`) flag the source file component the same way, recording the call as `cdx:ai:unsafeDeserializationUse` and each load's file and line as an occurrence.

### Models and artifact files

A model and the files that hold its weights are separate components. The
`machine-learning-model` component carries logical facts: `cdx:ai:artifactFormat`
(once per format the model is available in), a single `cdx:ai:confidence`, a
single `cdx:ai:parameterCount` when the artifacts agree, the provider, the family
and the quantization. Everything read from a file header (`cdx:onnx:*`,
`cdx:safetensors:*` apart from the shard counts) sits on the `file` component of
that file, together with a SHA-256 hash.

Two artifacts belong to one model only when there is evidence for it: the same
Hugging Face identity from a `config.json` `_name_or_path` beside the file (for a
file in an `onnx/` directory, beside that directory, inside the scan root), or
the same directory and de-sharded stem. Otherwise each artifact is its own model
whose group carries its relative directory (`local/a`, giving the purl
`pkg:generic/local/a/model`), so same-named files in different directories stay
apart. `cdx:ai:confidence` keeps the highest value
seen, and when two artifacts give different parameter counts the model keeps none
and each file keeps its own.

Every local model format (GGUF, safetensors, ONNX and PyTorch pickle) uses one
dependency direction: the model depends on its artifact files, and an ONNX file
depends on its external data files. The root component therefore depends on
models, never directly on their files.

A file whose header does not validate gets no model. It stays in the BOM as a
`file` component tagged `unparsed` with `cdx:ai:confidence=low`. Files up to 4 GiB
are hashed in chunks; larger files are listed without a hash.

Non-GGUF quantization methods (GPTQ, AWQ, EXL2, bitsandbytes, and similar) are recorded as
`cdx:ai:quantizationMethod`, separate from the container format and the GGUF encoding.

## Recommended workflow

1. Generate the BOM with `--bom-audit --bom-audit-categories ai-bom`
2. Review high and medium findings first
3. Inspect the affected service, file, or model in `cdxi`
4. Re-run the audit after governance or deployment changes

`cdxi` now includes an `.aibom` command that renders an operator-friendly AI view with pedigree trees, fine-tune/distillation lineage, quantization explanations, licenses, and dataset summaries.

## CISA and G7 minimum elements for AI SBOMs

On 12 May 2026 the G7 Cybersecurity Working Group (BSI, ACN, ANSSI, CSE, CISA,
NCSC and NCO, with the European Commission) published [Software Bill of
Materials for AI: Minimum Elements](https://www.cisa.gov/resources-tools/resources/software-bill-materials-si-minimum-elements)
([PDF](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/KI/SBOM-for-AI_minimum-elements.pdf?__blob=publicationFile&v=4)),
a voluntary baseline organised in seven clusters. Its elements are in
addition to the general SBOM minimum elements, so `cdx-validate --benchmark
cisa` checks the general elements, and the AI-specific elements that a BOM can
show are rules under `cdx-validate --benchmark cisa-ai` (rule ids
`CISA-AI-001` to `CISA-AI-016`). Every AI rule, the system rules included,
passes with a note on a BOM that holds no model or dataset components.

The tables below list all 50 elements under the names the guidance uses: 10
in the Metadata cluster, 9 System Level Properties, 13 Models, 10 Datasets, 2
Infrastructure, 4 Security Properties and 2 Key Performance Indicators. The
test suite checks that the rules cite every element outside the Metadata
cluster, apart from System components and Infrastructure software, which are
the component inventory itself.

### Metadata cluster

| Element | Where it lands in a cdxgen AI-BOM | Rule |
| --- | --- | --- |
| SBOM author | `metadata.authors[]`, from `--author` | `CISA-MIN-001` |
| SBOM version | `version` and `serialNumber` | `CISA-MIN-006` |
| SBOM data format name | `bomFormat` (`specFormat` in 2.0) | `CISA-MIN-003` |
| SBOM data format version | `specVersion` | `CISA-MIN-003` |
| SBOM author signature | the JSF `signature` written by `cdx-sign` | `CISA-MIN-002` |
| SBOM tool name | `metadata.tools.components[].name` | `CISA-MIN-005` |
| SBOM tool version | `metadata.tools.components[].version` | `CISA-MIN-005` |
| SBOM generation context | `metadata.lifecycles[].phase` | `CISA-MIN-004` |
| SBOM timestamp | `metadata.timestamp` | `CISA-MIN-007` |
| SBOM dependency relationship | `dependencies[]` for inclusion; a model fine-tuned, adapted, distilled, merged or quantised from another records it in `pedigree.ancestors[]`, and other relations in `pedigree.variants[]` | `CISA-MIN-014` (inclusion only) |

These rules belong to the `cisa` benchmark and are documented in
[CDX_VALIDATE.md](CDX_VALIDATE.md).

### System Level Properties cluster

| Element | Where it lands in a cdxgen AI-BOM | Rule |
| --- | --- | --- |
| System name | `metadata.component.name` | `CISA-AI-001` |
| System components | `components[]` (models, datasets, software) and `services[]` (inference endpoints) | none; the `cisa-ai` rules apply only when such components exist |
| System producer | `metadata.supplier.name`, the deprecated `metadata.manufacture.name`, or the `manufacturer`, `supplier` or `authors` of `metadata.component`; cdxgen does not populate any of them, so add the producer after generation | `CISA-AI-002` |
| System version | `metadata.component.version` | `CISA-AI-001` |
| System timestamp | not emitted; `metadata.timestamp` records when the BOM was generated, not when the system last changed | `CISA-AI-011` |
| System data flow | `services[].endpoints` for inference and MCP services; a data-flow graph between components is not emitted | `CISA-AI-011` |
| System data usage | not emitted; needs the producer's technical documentation | `CISA-AI-011` |
| System input/output properties | not emitted at system level; per-model inputs and outputs are in `modelCard.modelParameters` | `CISA-AI-011` |
| Intended application area | not emitted at system level; models with a Hub model card carry `modelCard.considerations.useCases[]` | `CISA-AI-011` |

### Models cluster

| Element | Where it lands in a cdxgen AI-BOM | Rule |
| --- | --- | --- |
| Model name | `components[type=machine-learning-model].name` | `CISA-AI-003` |
| Model identifier | `purl` (`pkg:huggingface/<namespace>/<name>@<revision>`) | `CISA-AI-005` |
| Model version | `version` (repository sha or revision) | `CISA-AI-003` |
| Model timestamp | the `cdx:huggingface:lastModified` property on Hub models; CycloneDX has no standard component timestamp, and local-only artifacts have none | `CISA-AI-011` |
| Model producer | The organisation that created the model is recorded as `manufacturer.name` (CycloneDX 1.6 and later) under its full name: OpenAI, Anthropic, Google, Meta, Mistral AI, Cohere, DeepSeek, xAI, Zhipu AI or Alibaba Cloud. The Hugging Face account that published the repository is recorded separately as `supplier.name`, with `supplier.url` set to `https://huggingface.co/<namespace>` when the model comes from the Hub, because a namespace such as TheBloke, unsloth or mlx-community supplies a re-packaged model it did not create. The manufacturer is taken from the first source that applies: the `general.organization` field of a GGUF file (trimmed, dropped above 128 characters, written with the full name when it names a known creator); a Hub namespace that is the creator's own organisation, such as meta-llama, mistralai, google or Qwen; or, for a model that source code or dosai names, a model name prefix only one creator uses, such as `claude`, `gpt-4`, `o3`, `gemini`, `gemma`, `mixtral`, `command-r`, `llama`, `grok`, `qwen` or `glm`. A name-based creator is kept when the code uses no SDK or host, uses that creator's own SDK or host or a hosting or routing service, or also uses the creator's SDK elsewhere in the file. Another creator's SDK leaves it unset, as does the openai SDK alone, since an OpenAI-compatible client can point at any server. An unrecognised name is credited only to an API that serves nothing but its creator's models (Anthropic, Cohere, DeepSeek, Mistral AI, xAI, Zhipu AI). Local runtimes such as ollama, vLLM, LM Studio and llama.cpp name no creator. litellm routes such as `groq/llama3-8b-8192` and Google resource names such as `models/gemini-1.5-flash` are not treated as Hub repositories. Hosting and routing providers stay in `cdx:ai:provider` and are never the manufacturer or supplier. | `CISA-AI-004` |
| Model description | `description` and the CycloneDX `modelCard` for capabilities and limitations; lineage in `pedigree.ancestors[]` from the card's `base_model` | `CISA-AI-008` |
| Model hash value | `hashes[].content` (dosai computes SHA-256 for artifacts) | `CISA-AI-006` |
| Model hash algorithm | `hashes[].alg` | `CISA-AI-006` |
| Model properties | `modelCard.modelParameters.architectureFamily` and `modelArchitecture`, from a Hub `config.json` or the GGUF header, plus the `cdx:ai:quantization`, `cdx:ai:parameterCount` and `cdx:ai:contextWindow` properties | `CISA-AI-012` |
| Model input-output properties | `modelCard.modelParameters.inputs[]` / `outputs[]`, from the Hub pipeline tag or the GGUF tokenizer | `CISA-AI-013` |
| Model training properties | not emitted; CycloneDX `modelCard.modelParameters.approach.type` holds the learning type, and the post-training techniques need the producer's model card | `CISA-AI-011` |
| Model license | `licenses[]` from the model card | `CISA-AI-007` |
| Model external references | `externalReferences[]` (repository, DOI, arXiv, license link) | `CISA-AI-014` |

### Datasets cluster

| Element | Where it lands in a cdxgen AI-BOM | Rule |
| --- | --- | --- |
| Dataset name | `components[type=data].name` and `data[].name` | `CISA-AI-009` |
| Dataset description | `description` / `data[].description` from the dataset card | `CISA-AI-015` |
| Dataset content | `data[].contents.url`; a description of the content and its format is not emitted | `CISA-AI-011` |
| Dataset identifier | `purl` with the datasets repository URL, or `data[].contents.url` | `CISA-AI-009` |
| Dataset hash | not emitted; Hub datasets are referenced by repository, not hashed | `CISA-AI-016` |
| Dataset provenance | `supplier.name` and `supplier.url` (the namespace and its Hub page) plus the repository URL; the collection, processing and labelling methods are not emitted | `CISA-AI-011` |
| Dataset statistical properties | the Hub row count and size, folded into the description; distribution statistics are not emitted | `CISA-AI-011` |
| Dataset sensitivity | not emitted; CycloneDX `data[].classification` and `sensitiveData` can carry the producer's declaration | `CISA-AI-011` |
| Dataset dependency relationship | not emitted; the element lists the software used to create and maintain the dataset and the datasets it derives from, which the dataset card does not provide. The `dependencies[]` edges from a model to its datasets record the model's use of them, not this relationship | `CISA-AI-011` |
| Dataset license | `licenses[]` from the dataset card | `CISA-AI-010` |

### Infrastructure, Security Properties and KPI clusters

Infrastructure software is the regular dependency inventory cdxgen already
emits. The other elements need producer documentation a BOM alone cannot
carry, so `CISA-AI-011` reports them for manual review.

| Element | Where it lands in a cdxgen AI-BOM | Rule |
| --- | --- | --- |
| Infrastructure software | `components[]`, the regular dependency inventory | `cisa` benchmark |
| Infrastructure hardware | not emitted; link an HBOM generated separately with the `hbom` command | `CISA-AI-011` |
| Security controls | not emitted; `cdx:ai:unsafeDeserialization` flags a risk in a model file, which is not a control | `CISA-AI-011` |
| Security compliance | not emitted; needs the producer's documentation | `CISA-AI-011` |
| Cybersecurity policy information | not emitted; a link to the producer's `security.txt` | `CISA-AI-011` |
| Vulnerability referencing | not emitted; needs the producer's documentation | `CISA-AI-011` |
| Security metrics | not emitted; needs the producer's documentation | `CISA-AI-011` |
| Operational performance KPIs | not emitted; needs the producer's documentation | `CISA-AI-011` |

## Standards mappings

The AI, agent, and MCP rule packs now include guidance mappings for:

- **OWASP AI Top 10**
- **OWASP Top 10 for Agentic Applications (2026)**
- **EU AI Act**
- **EU Cyber Resilience Act**
- **NIST AI RMF**
- **NIST SSDF**

## Related docs

- [BOM Audit](BOM_AUDIT.md)
- [cdx-audit](CDX_AUDIT.md)
- [MCP Inventory](MCP.md)
- [Agentic CLI tool inventory](AGENTIC_INVENTORY.md)
- [Tutorial: AI-BOM governance and audit](LESSON15.md)
