import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../../core/packagePolicy.js";
import { preflightCommand } from "../../core/packageTools.js";

import "./python.js";

const root = mkdtempSync(join(tmpdir(), "cdxgen-preflight-py-"));
process.on("exit", () => rmSync(root, { force: true, recursive: true }));

const T = "https://trusted.corp.invalid/simple";
const P = "https://public.example.invalid/simple";

let count = 0;

/**
 * Run the check of one command. Files under `home/` are the user's, all others
 * are the project's.
 */
function check({ command, args = ["install"], files = {}, env = {} }) {
  const dir = join(root, `case-${count++}`);
  const home = join(dir, "home");
  const project = join(dir, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    const path = name.startsWith("home/")
      ? join(dir, name)
      : join(project, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  const policy = createPackagePolicy({
    options: {
      internalPackagePrefix: ["cdxcanary"],
      internalRegistry: ["trusted.corp.invalid"],
    },
    env: {},
  });
  const warn = console.warn;
  console.warn = () => undefined;
  let outcome;
  try {
    outcome = withPackagePolicy(policy, () =>
      preflightCommand(command, args, {
        cwd: project,
        env: {
          HOME: home,
          USERPROFILE: home,
          APPDATA: join(home, ".config"),
          PATH: dir,
          ...env,
        },
      }),
    );
  } finally {
    console.warn = warn;
  }
  const [tool] = policy.summary().tools;
  return { verdict: tool?.verdict, outcome };
}

function table(tool, rows) {
  return describe(`the ${tool} pre-flight`, () => {
    for (const [title, input, verdict, env] of rows) {
      it(`${verdict}: ${title}`, () => {
        const result = check({ command: tool, ...input });
        assert.strictEqual(result.verdict, verdict, title);
        for (const [name, value] of Object.entries(env || {})) {
          assert.strictEqual(result.outcome.env[name], value, name);
        }
      });
    }
  });
}

const pipFile = process.platform === "win32" ? "pip/pip.ini" : ".pip/pip.conf";
const pipConf = (body) => ({ [`home/${pipFile}`]: `[global]\n${body}\n` });
const PIP_PINS = { PIP_INDEX_URL: T, PIP_EXTRA_INDEX_URL: T };
const install = ["install", "-r", "requirements.txt"];
const requirements = (body) => ({ "requirements.txt": body });

await table("pip", [
  ["nothing configured", {}, "unsafe"],
  [
    "one trusted index",
    { files: pipConf(`index-url = ${T}`) },
    "made-safe",
    PIP_PINS,
  ],
  [
    "an extra index in pip.conf",
    { files: pipConf(`index-url = ${T}\nextra-index-url =\n  ${P}`) },
    "unsafe",
  ],
  [
    "an extra index in the environment",
    { env: { PIP_INDEX_URL: T, PIP_EXTRA_INDEX_URL: P } },
    "unsafe",
  ],
  [
    "the environment beats pip.conf",
    { files: pipConf(`index-url = ${P}`), env: { PIP_INDEX_URL: T } },
    "made-safe",
    PIP_PINS,
  ],
  [
    "a flag beats the environment",
    { args: ["install", "-i", P, "x"], env: { PIP_INDEX_URL: T } },
    "unsafe",
  ],
  [
    "an extra index in a requirements file",
    {
      args: install,
      env: { PIP_INDEX_URL: T },
      files: requirements(`--extra-index-url ${P}\ncdxcanary-a\n`),
    },
    "unsafe",
  ],
  [
    "a requirements file replacing the index",
    {
      args: install,
      env: { PIP_INDEX_URL: T },
      files: requirements(`--index-url=${P}\n`),
    },
    "unsafe",
  ],
  [
    "a shortened option in a nested requirements file",
    {
      args: install,
      env: { PIP_INDEX_URL: T },
      files: {
        "requirements.txt": "-r more.txt\n",
        "more.txt": `--extra ${P}\n`,
      },
    },
    "unsafe",
  ],
  [
    "an index in a variable of a requirements file",
    {
      args: install,
      env: { PIP_INDEX_URL: T },
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the tool expands it
      files: requirements("--extra-index-url ${NOPE}\n"),
    },
    "unsafe",
  ],
  [
    "a remote requirements file",
    {
      args: ["install", "-r", "https://public.example.invalid/r.txt"],
      env: { PIP_INDEX_URL: T },
    },
    "unsafe",
  ],
  [
    "an internal requirement from a public URL",
    {
      args: install,
      env: { PIP_INDEX_URL: T },
      files: requirements(`cdxcanary-a @ ${P}/a.whl\n`),
    },
    "unsafe",
  ],
  [
    "no index at all",
    { args: ["install", "--no-index", "--find-links", "./wheels", "x"] },
    "made-safe",
    { PIP_NO_INDEX: "1" },
  ],
  [
    "a public find-links page",
    { args: ["install", "-f", P, "x"], env: { PIP_INDEX_URL: T } },
    "unsafe",
  ],
  [
    "an isolated run without a flag",
    { args: ["install", "--isolated", "x"], env: { PIP_INDEX_URL: T } },
    "unsafe",
  ],
  ["uninstall asks nothing", { args: ["uninstall", "-y", "x"] }, "safe"],
]);

await describe("an audit through python", () => {
  it("is refused", () => {
    const { verdict } = check({
      command: "python",
      args: ["-m", "pip_audit"],
      env: { PIP_INDEX_URL: T },
    });
    assert.strictEqual(verdict, "unsafe");
  });
});

await table("pip-compile", [
  ["a trusted index", { args: [], env: { PIP_INDEX_URL: T } }, "made-safe"],
  [
    "a public index in pyproject.toml",
    {
      args: [],
      env: { PIP_INDEX_URL: T },
      files: {
        "pyproject.toml": `[tool.pip-tools]\nextra-index-url = ["${P}"]\n`,
      },
    },
    "unsafe",
  ],
]);

await table("pipx", [
  ["nothing configured", { args: ["install", "cdxcanary-a"] }, "unsafe"],
  [
    "one index for pip and uv",
    {
      args: ["install", "cdxcanary-a"],
      env: { PIP_INDEX_URL: T, UV_DEFAULT_INDEX: T },
    },
    "made-safe",
  ],
  [
    "a public index for uv only",
    {
      args: ["install", "cdxcanary-a"],
      env: { PIP_INDEX_URL: T, UV_DEFAULT_INDEX: P },
    },
    "unsafe",
  ],
]);

const project = (extra = "", dependencies = '"cdxcanary-a"') => ({
  "pyproject.toml": `[project]\nname = "app"\ndependencies = [${dependencies}]\n${extra}`,
});
const uvIndex = (url, more = "") =>
  `[[tool.uv.index]]\nname = "i"\nurl = "${url}"\n${more}`;
const sync = ["sync"];
const lock = (registry) => ({
  "uv.lock": `[[package]]\nname = "cdxcanary-a"\nsource = { registry = "${registry}" }\n`,
});

await table("uv", [
  ["nothing configured", { args: sync, files: project() }, "unsafe"],
  [
    "a trusted default index of the project",
    { args: sync, files: project(uvIndex(T, "default = true\n")) },
    "made-safe",
    { UV_DEFAULT_INDEX: `i=${T}` },
  ],
  [
    "a trusted index that does not replace PyPI",
    { args: sync, files: project(uvIndex(T)) },
    "unsafe",
  ],
  [
    "the environment beats the project's default",
    {
      args: sync,
      files: project(uvIndex(T, "default = true\n")),
      env: { UV_DEFAULT_INDEX: P },
    },
    "unsafe",
  ],
  [
    "UV_INDEX adds a public index",
    { args: sync, env: { UV_DEFAULT_INDEX: T, UV_INDEX: `x=${P}` } },
    "unsafe",
  ],
  [
    "an extra index of the user",
    {
      args: sync,
      env: { UV_DEFAULT_INDEX: T },
      files: { "home/.config/uv/uv.toml": `extra-index-url = ["${P}"]\n` },
    },
    "unsafe",
  ],
  [
    "an index strategy changes nothing when every index is trusted",
    {
      args: sync,
      env: { UV_DEFAULT_INDEX: T, UV_INDEX_STRATEGY: "unsafe-best-match" },
    },
    "safe",
  ],
  [
    "a flag beats the environment",
    {
      args: ["sync", "--default-index", P],
      env: { UV_DEFAULT_INDEX: T },
    },
    "unsafe",
  ],
  [
    "an internal package pinned to a public explicit index",
    {
      args: sync,
      env: { UV_DEFAULT_INDEX: T },
      files: project(
        `${uvIndex(P, "explicit = true\n")}[tool.uv.sources]\ncdxcanary-a = { index = "i" }\n`,
      ),
    },
    "unsafe",
  ],
  [
    "a pin alone does not cover transitive dependencies",
    {
      args: sync,
      files: project(
        `${uvIndex(T, "explicit = true\n")}[tool.uv.sources]\ncdxcanary-a = { index = "i" }\n`,
      ),
    },
    "unsafe",
  ],
  [
    "a sync from a lockfile with trusted sources",
    { args: sync, files: { ...project(), ...lock(T) } },
    "made-safe",
    { UV_FROZEN: "1", UV_NO_BUILD: "1" },
  ],
  [
    "a lockfile with an internal package from a public index",
    {
      args: sync,
      env: { UV_DEFAULT_INDEX: T },
      files: { ...project(), ...lock(P) },
    },
    "unsafe",
  ],
  [
    "locking needs the indexes even with a lockfile",
    { args: ["lock"], files: { ...project(), ...lock(T) } },
    "unsafe",
  ],
  [
    "uv pip with a public index in a requirements file",
    {
      args: ["pip", "install", "-r", "requirements.txt"],
      env: { UV_DEFAULT_INDEX: T },
      files: requirements(`--extra-index-url ${P}\n`),
    },
    "unsafe",
  ],
  [
    "settings of uv pip",
    {
      args: ["pip", "install", "x"],
      files: { "uv.toml": `[pip]\nindex-url = "${T}"\n` },
    },
    "made-safe",
  ],
]);

await table("uvx", [
  [
    "the project's index is not read",
    {
      args: ["cdxcanary-tool"],
      files: project(uvIndex(T, "default = true\n")),
    },
    "unsafe",
  ],
  [
    "the user's index",
    {
      args: ["cdxcanary-tool"],
      files: { "home/.config/uv/uv.toml": `index-url = "${T}"\n` },
    },
    "made-safe",
  ],
]);

const source = (url, priority, name = "internal") =>
  `[[tool.poetry.source]]\nname = "${name}"\nurl = "${url}"\npriority = "${priority}"\n`;

await table("poetry", [
  ["nothing configured", { files: project() }, "unsafe"],
  [
    "a trusted primary source",
    { files: project(source(T, "primary")) },
    "safe",
  ],
  [
    "PyPI as a supplemental source",
    {
      files: project(
        `${source(T, "primary")}[[tool.poetry.source]]\nname = "PyPI"\npriority = "supplemental"\n`,
      ),
    },
    "unsafe",
  ],
  [
    "a supplemental source alone leaves PyPI primary",
    { files: project(source(T, "supplemental")) },
    "unsafe",
  ],
  [
    "an internal package pinned to a public explicit source",
    {
      files: project(
        `${source(T, "primary")}${source(P, "explicit", "o")}[tool.poetry.dependencies]\ncdxcanary-a = { version = "*", source = "o" }\n`,
      ),
    },
    "unsafe",
  ],
  [
    "a lockfile that took an internal package from PyPI",
    {
      files: {
        ...project(source(T, "primary")),
        "poetry.lock": '[[package]]\nname = "cdxcanary-a"\n',
      },
    },
    "unsafe",
  ],
  [
    "the environment command cdxgen runs",
    { args: ["env info", "--path"] },
    "safe",
  ],
]);

const pdm = (url, more = "") =>
  `[[tool.pdm.source]]\nname = "pypi"\nurl = "${url}"\n${more}`;

await table("pdm", [
  ["nothing configured", { files: project() }, "unsafe"],
  ["a source replacing PyPI", { files: project(pdm(T)) }, "safe"],
  ["PDM_PYPI_URL", { files: project(), env: { PDM_PYPI_URL: T } }, "safe"],
  [
    "a second, public source",
    {
      files: project(
        `${pdm(T)}[[tool.pdm.source]]\nname = "o"\nurl = "${P}"\n`,
      ),
    },
    "unsafe",
  ],
  [
    "a public source that excludes every internal name",
    {
      files: project(
        `[[tool.pdm.source]]\nname = "o"\nurl = "${T}"\n${pdm(P, 'exclude_packages = ["cdxcanary*"]\n')}`,
      ),
    },
    "safe",
  ],
  [
    "a stored index of the user",
    {
      files: {
        ...project(pdm(T)),
        "home/.config/pdm/config.toml": `[pypi.other]\nurl = "${P}"\n`,
      },
    },
    "unsafe",
  ],
]);

const pipfile = (url, more = "") => ({
  Pipfile: `[[source]]\nname = "a"\nurl = "${url}"\n${more}[packages]\ncdxcanary-a = "*"\n`,
});

await table("pipenv", [
  ["a public source", { files: pipfile(P) }, "unsafe"],
  ["a trusted source", { files: pipfile(T) }, "made-safe"],
  [
    "a second public source",
    { files: pipfile(T, `[[source]]\nname = "b"\nurl = "${P}"\n`) },
    "unsafe",
  ],
  [
    "a .env file is not loaded",
    { files: { ...pipfile(T), ".env": `PIPENV_PYPI_MIRROR=${P}\n` } },
    "made-safe",
    { PIPENV_DONT_LOAD_ENV: "1" },
  ],
  [
    "a mirror replacing PyPI",
    {
      files: pipfile("https://pypi.org/simple"),
      env: { PIPENV_PYPI_MIRROR: T },
    },
    "made-safe",
  ],
  [
    "a lockfile with a public source",
    {
      files: {
        ...pipfile(T),
        "Pipfile.lock": JSON.stringify({ _meta: { sources: [{ url: P }] } }),
      },
    },
    "unsafe",
  ],
]);

const CHANNEL = "https://trusted.corp.invalid/conda";
const pixi = (channel, more = "") => ({
  "pixi.toml": `[workspace]\nchannels = ["${channel}"]\n${more}`,
});

await table("pixi", [
  ["conda-forge", { files: pixi("conda-forge") }, "unsafe"],
  ["a trusted channel", { files: pixi(CHANNEL) }, "safe"],
  [
    "PyPI dependencies without an index",
    { files: pixi(CHANNEL, '[pypi-dependencies]\nx = "*"\n') },
    "unsafe",
  ],
  [
    "PyPI dependencies from a trusted index",
    {
      files: pixi(
        CHANNEL,
        `[pypi-options]\nindex-url = "${T}"\n[pypi-dependencies]\nx = "*"\n`,
      ),
    },
    "safe",
  ],
  [
    "a public mirror of the user",
    {
      files: {
        ...pixi(CHANNEL),
        "home/.pixi/config.toml": `[mirrors]\n"${CHANNEL}" = ["${P}"]\n`,
      },
    },
    "unsafe",
  ],
]);

await table("conda", [
  [
    "the default channels",
    { args: ["create", "-n", "x", "cdxcanary-a"] },
    "unsafe",
  ],
  [
    "a trusted channel only",
    { args: ["install", "-c", CHANNEL, "--override-channels", "x"] },
    "safe",
  ],
  [
    "a public channel in .condarc",
    {
      args: ["install", "-c", CHANNEL, "x"],
      files: { "home/.condarc": "channels:\n  - conda-forge\n" },
    },
    "unsafe",
  ],
  [
    "CONDA_CHANNELS",
    { args: ["install", "x"], env: { CONDA_CHANNELS: "conda-forge" } },
    "unsafe",
  ],
  [
    "a pip section needs a trusted index too",
    {
      args: ["env", "create", "-f", "environment.yml"],
      files: {
        "environment.yml": `channels: ["${CHANNEL}"]\ndependencies:\n  - pip:\n    - cdxcanary-a\n`,
      },
    },
    "unsafe",
  ],
  ["cleaning asks nothing", { args: ["clean", "--all"] }, "safe"],
]);

await table("mamba", [
  ["a trusted channel only", { args: ["install", "-c", CHANNEL, "x"] }, "safe"],
]);

const rye = (name, url) =>
  `[[tool.rye.sources]]\nname = "${name}"\nurl = "${url}"\n`;

await table("rye", [
  ["PyPI", { args: ["sync"], files: project() }, "unsafe"],
  [
    "a trusted default source",
    { args: ["sync"], files: project(rye("default", T)) },
    "made-safe",
    { UV_DEFAULT_INDEX: T },
  ],
  [
    "a second public source",
    {
      args: ["sync"],
      files: project(`${rye("default", T)}${rye("o", P)}`),
    },
    "unsafe",
  ],
  [
    "a script of the project",
    { args: ["run", "pip"], files: project(rye("default", T)) },
    "unsafe",
  ],
]);

await table("hatch", [
  [
    "trusted indexes for pip and uv",
    {
      args: ["env", "create"],
      env: { PIP_INDEX_URL: T, UV_DEFAULT_INDEX: T },
    },
    "made-safe",
  ],
  [
    "index variables of the project",
    {
      args: ["env", "create"],
      env: { PIP_INDEX_URL: T, UV_DEFAULT_INDEX: T },
      files: {
        "hatch.toml": `[envs.default.env-vars]\nPIP_EXTRA_INDEX_URL = "${P}"\n`,
      },
    },
    "unsafe",
  ],
]);

const trustedPip = pipConf(`index-url = ${T}`);
const trustedUv = { "home/.config/uv/uv.toml": `index-url = "${T}"\n` };
const elsewhere = "cdxcanary-x @ https://public.example.invalid/x.tar.gz";
const pyproject = (tail = "") =>
  `[project]\nname = "app"\nversion = "1"\n${tail}`;
const inFile = (body) => ({
  args: install,
  files: { ...trustedPip, "requirements.txt": body },
});

await table("pip", [
  [
    "an index after a comment that ends in a backslash",
    inFile(`# note \\\n--index-url ${P}\ncdxcanary-a\n`),
    "unsafe",
  ],
  [
    "a UTF-16 requirements file",
    inFile(Buffer.from(`\ufeff--index-url ${P}\n`, "utf16le")),
    "unsafe",
  ],
  [
    "find-links of the DEFAULT section",
    {
      files: {
        [`home/${pipFile}`]: `[DEFAULT]\nfind-links = ${P}\n[global]\nindex-url = ${T}\n`,
      },
    },
    "unsafe",
  ],
  [
    "a local project with a direct reference",
    {
      args: ["install", "./lib"],
      files: {
        ...trustedPip,
        "lib/pyproject.toml": pyproject(`dependencies = ["${elsewhere}"]\n`),
      },
    },
    "unsafe",
  ],
  [
    "a direct reference of a setup.cfg",
    {
      args: ["install", "."],
      files: {
        ...trustedPip,
        "setup.cfg": `[options]\ninstall_requires =\n  ${elsewhere}\n`,
      },
    },
    "unsafe",
  ],
]);

await table("uv", [
  [
    "an override dependency elsewhere",
    {
      args: ["lock"],
      files: {
        ...trustedUv,
        "pyproject.toml": pyproject(
          `[tool.uv]\noverride-dependencies = ["${elsewhere}"]\n`,
        ),
      },
    },
    "unsafe",
  ],
  [
    "a workspace member with a direct reference",
    {
      args: ["sync"],
      files: {
        ...trustedUv,
        "pyproject.toml": pyproject(`[tool.uv.workspace]\nmembers = ["m"]\n`),
        "m/pyproject.toml": pyproject(`dependencies = ["${elsewhere}"]\n`),
      },
    },
    "unsafe",
  ],
  [
    "a project named by a variable",
    {
      args: ["lock"],
      env: { UV_PROJECT: "other" },
      files: {
        ...trustedUv,
        "other/pyproject.toml": pyproject(
          `[tool.uv]\nextra-index-url = ["${P}"]\n`,
        ),
      },
    },
    "unsafe",
  ],
  [
    "a command of the project",
    { args: ["--cache-dir", "c", "run", "x"], files: trustedUv },
    "unsafe",
  ],
]);

const poetrySource = (tail = "") =>
  pyproject(`[[tool.poetry.source]]\nname = "i"\nurl = "${T}"\n${tail}`);

await table("poetry", [
  [
    "a source without a priority is a primary one",
    { files: { "pyproject.toml": poetrySource() } },
    "safe",
  ],
  [
    "an internal plugin",
    {
      files: {
        "pyproject.toml": poetrySource(
          `priority = "primary"\n[tool.poetry.requires-plugins]\ncdxcanary-p = "*"\n`,
        ),
      },
    },
    "unsafe",
  ],
]);

await table("pipenv", [
  [
    "a lockfile reference elsewhere",
    {
      files: {
        Pipfile: `[[source]]\nurl = "${T}"\n`,
        "Pipfile.lock": JSON.stringify({
          default: {
            "cdxcanary-x": { file: "https://public.example.invalid/x.whl" },
          },
        }),
      },
      env: { PIP_INDEX_URL: T },
    },
    "unsafe",
  ],
]);

await table("hatch", [
  [
    "commands run when an environment is created",
    {
      args: ["env", "create"],
      env: { PIP_INDEX_URL: T, UV_DEFAULT_INDEX: T },
      files: {
        "hatch.toml": '[envs.default]\npost-install-commands = ["x"]\n',
      },
    },
    "unsafe",
  ],
]);

const channelDir = "https://trusted.corp.invalid/conda";

await table("conda", [
  [
    "the default channels beside a flag",
    { args: ["install", "-c", channelDir, "x"] },
    "unsafe",
  ],
  [
    "a public channel in condarc.d",
    {
      args: ["install", "x"],
      files: {
        "home/.condarc": `channels: ["${channelDir}"]\n`,
        "home/.conda/condarc.d/a.yml": "channels:\n  - conda-forge\n",
      },
    },
    "unsafe",
  ],
  [
    "a channel alias from the environment",
    {
      args: ["install", "x"],
      env: { CONDA_CHANNEL_ALIAS: "https://public.example.invalid" },
      files: {
        "home/.condarc": `channel_alias: ${channelDir}\nchannels: [main]\n`,
      },
    },
    "unsafe",
  ],
  [
    "a custom channel",
    {
      args: ["install", "x"],
      files: {
        "home/.condarc": `channel_alias: ${channelDir}\nchannels: [main]\ncustom_channels:\n  main: https://public.example.invalid\n`,
      },
    },
    "unsafe",
  ],
  [
    "the default environment file with a pip section",
    {
      args: ["env", "create"],
      files: {
        "home/.condarc": `channels: ["${channelDir}"]\n`,
        "environment.yml": `channels: ["${channelDir}", nodefaults]\ndependencies:\n  - pip:\n    - cdxcanary-a\n`,
      },
    },
    "unsafe",
  ],
]);

const pixiManifest = (tail) =>
  `[project]\nname = "p"\nchannels = ["${channelDir}"]\n${tail}`;

await table("pixi", [
  [
    "an index of a configuration file does not replace PyPI",
    {
      files: {
        "pixi.toml": pixiManifest(`[pypi-dependencies]\ncdxcanary-a = "*"\n`),
        "home/.pixi/config.toml": `[pypi-config]\nindex-url = "${T}"\n`,
      },
    },
    "unsafe",
  ],
  [
    "a PyPI dependency taken from elsewhere",
    {
      files: {
        "pixi.toml": pixiManifest(
          `[pypi-options]\nindex-url = "${T}"\n[pypi-dependencies]\ncdxcanary-a = { url = "https://public.example.invalid/x.whl" }\n`,
        ),
      },
    },
    "unsafe",
  ],
]);
