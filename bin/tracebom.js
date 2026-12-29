#!/usr/bin/env node
import "../lib/core/directoryOrder.js";

import { basename, resolve } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { exitOnArgumentProblems } from "../lib/cli/argumentChecks.js";
import { validateSpecVersion } from "../lib/cli/cliOptions.js";
import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { exitOnHelpRequest } from "../lib/cli/help.js";
import { createDynamicBom } from "../lib/cli/index.js";
import { tracebomOptions } from "../lib/cli/options/tracebom.js";
import { invokedCommandPath } from "../lib/core/invocation.js";
import { installConsoleShim, restoreConsole } from "../lib/core/ui.js";
import {
  DEBUG_MODE,
  retrieveCdxgenVersion,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";
import { isCycloneDx20SpecVersion } from "../lib/inventory/bomUtils.js";
import { renderCycloneDx20 } from "../lib/inventory/cyclonedx20.js";
import { hardwareRenderContext } from "../lib/inventory/hbomLoader.js";
import { defaultSandboxLimits } from "../lib/inventory/traceRunner.js";
import { applySpecVersionCompatibility } from "../lib/stages/postgen/specVersionCompat.js";

exitOnHelpRequest(
  "tracebom",
  {},
  basename(invokedCommandPath() || "tracebom").replace(
    /\.(?:[cm]?js|exe)$/u,
    "",
  ),
);

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .parserConfiguration({
    "boolean-negation": true,
    "greedy-arrays": false,
    "parse-numbers": true,
    "short-option-groups": false,
  })
  .options(tracebomOptions())
  // Named first, so a mistyped option is not reported as a missing one.
  .check((argv) => {
    exitOnArgumentProblems({
      command: "tracebom",
      parser: _yargs,
      args: argv,
      positionals: { max: 0 },
    });
    return true;
  })
  .check((argv) => {
    const specVersionError = validateSpecVersion(
      argv.specVersion,
      basename(invokedCommandPath() || "tracebom").replace(
        /\.(?:[cm]?js|exe)$/u,
        "",
      ),
    );
    if (specVersionError) {
      throw new Error(specVersionError);
    }
    return true;
  })
  .scriptName(
    basename(invokedCommandPath() || "tracebom").replace(
      /\.(?:[cm]?js|exe)$/u,
      "",
    ),
  )
  .version(retrieveCdxgenVersion())
  .alias("v", "version")
  .help(false)
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

startEnvironmentRun("tracebom");

// stdout carries the payload and nothing else; every diagnostic goes to the
// live region's stream. Without the shim a `--print`/`--json` document shares
// stdout with progress messages and cannot be piped into a parser.
installConsoleShim();
process.once("exit", restoreConsole);

if (args.help) {
  console.log(`${retrieveCdxgenVersion()}\n`);
  _yargs.showHelp();
  process.exit(0);
}

const workingDir = args.workingDir || process.cwd();

const allowHosts = args.allowHost
  ? args.allowHost.split(",").filter(Boolean)
  : [];
// Allowed hosts mean nothing while the network is off, and only the proxy holds
// a command to host names on every platform.
const proxyEgress =
  args.proxyEgress ??
  (allowHosts.length > 0 &&
    args.disableNetwork === undefined &&
    !args.traceHttpUrls &&
    !args.sandboxDryRun);

const { defaults: defaultLimits, note: limitsNote } = defaultSandboxLimits({
  strict: args.strict,
  maxMemoryMB: args.maxMemory,
  maxProcesses: args.maxProcesses,
});
if (limitsNote) {
  console.warn(limitsNote);
}

const options = {
  traceCmd: args.cmd,
  traceWorkingDir: workingDir,
  specVersion: args.specVersion,
  projectName: args.projectName,
  projectVersion: args.projectVersion,
  traceReadPaths: args.readPaths
    ? args.readPaths.split(",").filter(Boolean)
    : [],
  traceWritePaths: args.writePaths
    ? args.writePaths.split(",").filter(Boolean)
    : [],
  traceMaxMemoryMB: args.maxMemory,
  traceMaxProcesses: args.maxProcesses,
  traceTimeoutMs: args.timeout,
  traceDefaultLimits: defaultLimits,
  traceDisableNetwork:
    args.traceHttpUrls || proxyEgress ? false : (args.disableNetwork ?? true),
  traceHTTPURLs: args.traceHttpUrls ?? false,
  tracePeriod: args.tracePeriod,
  traceMaxCPUCores: args.maxCpu,
  traceAllowEnvs: args.allowEnvs
    ? args.allowEnvs.split(",").filter(Boolean)
    : [],
  traceAllowHidden: args.allowHidden ?? true,
  traceAllowListen: args.allowListen
    ? args.allowListen.split(",").filter(Boolean)
    : [],
  traceCryptoProbeMode: args.cryptoProbeMode || "tls-only",
  traceEnableDiff: args.diff ?? false,
  traceStrict: args.strict ?? false,
  traceAllowHosts: allowHosts,
  traceAllowPorts: args.allowPort
    ? args.allowPort
        .split(",")
        .map(Number)
        .filter((n) => !Number.isNaN(n))
    : [],
  traceAllowUrls: args.allowUrl ? args.allowUrl.split(",").filter(Boolean) : [],
  traceBlockFork: args.blockFork ?? false,
  traceTraceExec: args.traceExec ?? false,
  traceAllowExec: args.allowExec
    ? args.allowExec.split(",").filter(Boolean)
    : [],
  traceBlockExec: args.blockExec
    ? args.blockExec.split(",").filter(Boolean)
    : [],
  traceCrypto: args.traceCrypto ?? true,
  traceProxyEgress: proxyEgress,
  traceAllowLoopback: args.allowLoopback ?? false,
  traceDryRun: args.sandboxDryRun ?? false,
  tracePolicy: args.policy,
  tracePolicyFile: args.policyFile ? resolve(args.policyFile) : undefined,
  traceBlockInterpreters: args.blockInterpreters ?? false,
  traceDenyPersistenceWrites: args.denyPersistenceWrites ?? false,
  tracePrivateTmp: args.privateTmp ?? false,
  traceProtectHome: args.protectHome,
  cbom: undefined,
  projectType: ["dynamic"],
  output: resolve(args.output),
};

(async () => {
  const { bomJson } = await createDynamicBom(workingDir, options);

  if (!bomJson) {
    console.error("Dynamic SBOM generation failed: no output was produced.");
    process.exit(1);
  }
  // tracebom skips postProcess, so the downgrade to an older --spec-version
  // (for example dropping the 1.7 algorithmFamily of traced crypto) runs here,
  // and a 2.0 target renders the document with the postgen renderer.
  applySpecVersionCompatibility(bomJson, options);
  const serviceCount = bomJson?.services?.length || 0;
  const componentCount = bomJson?.components?.length || 0;
  const outputBomJson = isCycloneDx20SpecVersion(options.specVersion)
    ? renderCycloneDx20(bomJson, await hardwareRenderContext(bomJson))
    : bomJson;

  const jsonPayload = JSON.stringify(
    outputBomJson,
    null,
    DEBUG_MODE ? 2 : null,
  );

  if (args.print) {
    // The document is the payload, so it bypasses the console shim.
    process.stdout.write(`${jsonPayload}\n`);
  }

  safeWriteSync(options.output, jsonPayload);
  const summaryParts = [
    `SBOM written to ${options.output}`,
    `${componentCount} component(s)`,
  ];
  if (serviceCount > 0) {
    summaryParts.push(`${serviceCount} service(s)`);
  }
  console.log(summaryParts.join(", "));
})().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
