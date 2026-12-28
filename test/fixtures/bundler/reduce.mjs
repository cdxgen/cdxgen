/**
 * Reduces the metadata of a real build to the fields and modules the tests
 * read, and replaces the directories it was built in.
 *
 * node reduce.mjs <metadata.json> <output.json> <directory>=<replacement>...
 */
import { readFileSync, writeFileSync } from "node:fs";

const [input, output, ...replacements] = process.argv.slice(2);
let text = readFileSync(input, "utf8");
for (const replacement of replacements) {
  text = text.replaceAll(...replacement.split("="));
}
const metadata = JSON.parse(text);

const pick = (object, keys) =>
  Object.fromEntries(
    keys
      .filter((key) => object[key] !== undefined && object[key] !== null)
      .map((key) => [key, object[key]]),
  );

const reduceModule = (module) => ({
  ...pick(module, [
    "type",
    "moduleType",
    "identifier",
    "name",
    "nameForCondition",
    "chunks",
    "orphan",
    "optional",
    "filteredChildren",
    "filteredModules",
  ]),
  ...(module.reasons && {
    reasons: module.reasons.map((reason) =>
      pick(reason, ["active", "moduleIdentifier", "resolvedModuleIdentifier"]),
    ),
  }),
  ...(module.modules && { modules: module.modules.map(reduceModule) }),
});

function reduceStats(stats) {
  return {
    ...pick(stats, [
      "version",
      "rspackVersion",
      "errorsCount",
      "outputPath",
      "filteredModules",
    ]),
    ...(stats.chunks && {
      chunks: stats.chunks.map((chunk) => pick(chunk, ["id", "files"])),
    }),
    modules: stats.modules.map(reduceModule),
  };
}

function reduceMetafile({ inputs, outputs }) {
  const kept = new Set();
  for (const chunk of Object.values(outputs)) {
    for (const [path, { bytesInOutput }] of Object.entries(chunk.inputs)) {
      if (bytesInOutput > 0) {
        kept.add(path);
      }
    }
  }
  // Keep what the shipped modules import, so unused imports stay visible
  for (const path of [...kept]) {
    for (const entry of inputs[path]?.imports || []) {
      if (inputs[entry.path]) {
        kept.add(entry.path);
      }
    }
  }
  return {
    inputs: Object.fromEntries(
      [...kept].sort().map((path) => [
        path,
        {
          imports: (inputs[path]?.imports || [])
            .filter((entry) => entry.external || kept.has(entry.path))
            .map((entry) => pick(entry, ["path", "kind", "external"])),
        },
      ]),
    ),
    outputs: Object.fromEntries(
      Object.entries(outputs).map(([file, chunk]) => [
        file,
        {
          imports: chunk.imports.map((entry) =>
            pick(entry, ["path", "kind", "external"]),
          ),
          inputs: Object.fromEntries(
            Object.entries(chunk.inputs).filter(([path]) => kept.has(path)),
          ),
        },
      ]),
    ),
  };
}

writeFileSync(
  output,
  `${JSON.stringify(metadata.inputs ? reduceMetafile(metadata) : reduceStats(metadata), null, 1)}\n`,
);
