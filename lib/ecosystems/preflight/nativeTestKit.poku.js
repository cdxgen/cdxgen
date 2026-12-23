/**
 * Shared by the pre-flight tests of the native tools. It holds no test: it
 * runs a check through `preflightCommand` over files in a temporary
 * directory.
 */

import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../../core/packagePolicy.js";
import { preflightCommand } from "../../core/packageTools.js";

export const TRUSTED = "https://registry.corp.invalid";

const base = mkdtempSync(join(tmpdir(), "cdxgen-preflight-"));
process.on("exit", () => rmSync(base, { force: true, recursive: true }));

export function writeFiles(root, files) {
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(
      join(root, name),
      typeof content === "string" ? content : JSON.stringify(content),
    );
  }
}

/** A stand-in for golem or rusi whose help does or does not have a switch. */
export function helpStub(name, help) {
  const path = join(mkdtempSync(join(base, "stub-")), name);
  writeFileSync(path, `#!/bin/sh\nprintf '%s\\n' '${help}'\n`);
  chmodSync(path, 0o755);
  return path;
}

/**
 * The outcome of one invocation.
 *
 * @returns {{verdict: string, env: Object|undefined, args: string[]|undefined, cwd: string, home: string}}
 */
export function preflight(
  command,
  args,
  {
    project = {},
    home = {},
    env = {},
    patterns = "cdxcanary",
    trusted = TRUSTED,
    scanTarget,
  } = {},
) {
  const root = mkdtempSync(join(base, "case-"));
  const cwd = join(root, "project");
  const homeDirectory = join(root, "home");
  mkdirSync(cwd);
  mkdirSync(homeDirectory);
  writeFiles(cwd, project);
  writeFiles(homeDirectory, home);
  const childEnv = {
    HOME: homeDirectory,
    XDG_CONFIG_HOME: join(homeDirectory, ".config"),
    ...env,
  };
  const policy = createPackagePolicy({
    env: childEnv,
    options: {
      internalPackagePrefix: patterns,
      internalRegistry: trusted,
    },
  });
  if (scanTarget) {
    policy.addScanTarget(scanTarget.name, scanTarget.hosts);
  }
  const outcome = withPackagePolicy(policy, () =>
    preflightCommand(command, args, { cwd, env: childEnv }),
  );
  const verdict = policy.summary().tools[0]?.verdict ?? "unchecked";
  outcome?.cleanup?.();
  return {
    verdict,
    env: outcome?.env,
    args: outcome?.args,
    cwd,
    home: homeDirectory,
  };
}
