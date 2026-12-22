import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { assert, describe, it } from "poku";

import { getCommandName } from "./env.js";
import {
  findOnPath,
  invokedCommandPath,
  scriptRuntime,
  selfExecutablePath,
} from "./invocation.js";

const isWindows = process.platform === "win32";
const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-invocation-"));
const binDir = path.join(workDir, "bin");
mkdirSync(binDir);
const program = path.join(binDir, isWindows ? "atom.cmd" : "atom");
writeFileSync(program, "");
chmodSync(program, 0o755);
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

describe("invokedCommandPath()", () => {
  const executable = {
    isStandalone: true,
    caxaPath: undefined,
    argv1: "/$bunfs/root/cdxgen",
  };

  it("takes the script under Node.js", () => {
    assert.strictEqual(
      invokedCommandPath({ isStandalone: false, argv1: "/x/bin/cdxgen.js" }),
      "/x/bin/cdxgen.js",
    );
  });

  it("takes the name an executable was run as", () => {
    for (const argv0 of ["aibom", "./obom", "/opt/cbom"]) {
      assert.strictEqual(invokedCommandPath({ ...executable, argv0 }), argv0);
    }
    assert.strictEqual(
      getCommandName(
        invokedCommandPath({ ...executable, argv0: "C:\\tools\\AIBOM.exe" }),
      ),
      "aibom",
    );
  });

  it("takes the name of the caxa binary over the fixed inner one", () => {
    assert.strictEqual(
      invokedCommandPath({
        ...executable,
        caxaPath: "/usr/local/bin/obom",
        argv0: "/tmp/caxa/0/app/main",
      }),
      "/usr/local/bin/obom",
    );
  });

  it("lets an entry point name itself", () => {
    assert.strictEqual(
      invokedCommandPath({
        ...executable,
        name: "saasbom",
        caxaPath: "/opt/renamed",
      }),
      "saasbom",
    );
  });
});

describe("selfExecutablePath()", () => {
  const executable = path.join(binDir, "atom.real");
  writeFileSync(executable, "");

  it("uses execPath when argv0 is a bare name or another file", () => {
    assert.strictEqual(selfExecutablePath("aibom", executable), executable);
    assert.strictEqual(selfExecutablePath(program, executable), executable);
    assert.strictEqual(
      selfExecutablePath(path.join(binDir, "gone"), executable),
      executable,
    );
  });

  it("keeps the link that selected an alias", () => {
    if (isWindows) {
      return;
    }
    const link = path.join(binDir, "aibom");
    symlinkSync(executable, link);
    assert.strictEqual(selfExecutablePath(link, executable), link);
  });
});

describe("findOnPath()", () => {
  it("looks in absolute PATH entries", () => {
    const found = findOnPath("atom", ["missing", binDir].join(path.delimiter));
    assert.strictEqual(found?.toLowerCase(), program.toLowerCase());
  });

  it("never looks in the current directory", () => {
    const cwd = process.cwd();
    process.chdir(binDir);
    try {
      const searchPath = ["", ".", "..", path.join("..", "bin")].join(
        path.delimiter,
      );
      assert.strictEqual(findOnPath("atom", searchPath), undefined);
    } finally {
      process.chdir(cwd);
    }
  });
});

describe("scriptRuntime()", () => {
  const withEnv = (values, fn) => {
    const saved = { ...process.env };
    Object.assign(process.env, values);
    try {
      return fn();
    } finally {
      for (const key of Object.keys(values)) {
        if (saved[key] === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = saved[key];
        }
      }
    }
  };

  it("is the running program outside an executable", () => {
    assert.strictEqual(scriptRuntime(false), process.execPath);
  });

  it("is never the executable itself", () => {
    withEnv({ NODE_CMD: "", PATH: workDir }, () => {
      assert.strictEqual(scriptRuntime(true), undefined);
    });
    withEnv({ NODE_CMD: "atom", PATH: binDir }, () => {
      assert.strictEqual(
        scriptRuntime(true)?.toLowerCase(),
        program.toLowerCase(),
      );
    });
  });
});
