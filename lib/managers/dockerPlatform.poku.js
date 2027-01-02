import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";
import { create } from "tar";

import { hostImageArchitecture } from "./imagePlatform.js";

// Scans images from a stand-in daemon and a stand-in docker command that hold
// the platforms each case names. Every platform has one layer with one file
// that says which platform it is, so a case can tell what was unpacked. The
// environment and the connection belong to the process, so the cases run one
// after the other.

const HOST = `linux/${hostImageArchitecture()}`;
// Two platforms that are not the host's, the preferred one first
const [OTHER, THIRD] = ["linux/amd64", "linux/arm64", "linux/s390x"].filter(
  (platform) => platform !== HOST,
);
const INDEX_TYPE = "application/vnd.oci.image.index.v1+json";
const MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json";

const root = mkdtempSync(join(tmpdir(), "cdxgen-platform-"));
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const fields = (platform) => {
  const [os, architecture, variant] = platform.split("/");
  return { os, architecture, ...(variant ? { variant } : {}) };
};

let archives = 0;

/** The blobs of an image, with descriptors for the platforms it is built for. */
class ImageFixture {
  blobs = new Map();
  platforms = new Map();

  add(content) {
    const data = Buffer.isBuffer(content)
      ? content
      : Buffer.from(JSON.stringify(content));
    const hex = sha256(data);
    this.blobs.set(hex, data);
    return { digest: `sha256:${hex}`, size: data.length };
  }

  async addPlatform(platform, { configPlatform = platform } = {}) {
    const dir = mkdtempSync(join(root, "layer-"));
    mkdirSync(join(dir, "etc"));
    writeFileSync(join(dir, "etc", "scanned-platform"), platform);
    const file = join(dir, "layer.tar");
    await create({ cwd: dir, file, portable: true }, ["etc"]);
    const layer = this.add(readFileSync(file));
    const config = this.add({
      ...(configPlatform ? fields(configPlatform) : {}),
      created: "2026-01-02T03:04:05Z",
      config: { Env: [`IMAGE_PLATFORM=${platform}`, "PATH=/usr/bin"] },
    });
    const manifest = this.add({
      schemaVersion: 2,
      mediaType: MANIFEST_TYPE,
      config,
      layers: [layer],
    });
    this.platforms.set(platform, {
      config,
      layer,
      descriptor: {
        mediaType: MANIFEST_TYPE,
        ...manifest,
        platform: fields(platform),
      },
    });
    return this;
  }

  attestation() {
    const config = this.add({ os: "unknown", architecture: "unknown" });
    const layer = this.add({ predicateType: "https://slsa.dev/provenance/v1" });
    return {
      mediaType: MANIFEST_TYPE,
      ...this.add({
        schemaVersion: 2,
        config,
        layers: [{ mediaType: "application/vnd.in-toto+json", ...layer }],
      }),
      platform: { os: "unknown", architecture: "unknown" },
    };
  }

  descriptor(platform) {
    return this.platforms.get(platform).descriptor;
  }

  index(descriptors, annotations) {
    return {
      mediaType: INDEX_TYPE,
      ...this.add({
        schemaVersion: 2,
        mediaType: INDEX_TYPE,
        manifests: descriptors,
      }),
      ...(annotations ? { annotations } : {}),
    };
  }

  dockerEntry(platform, tag = "example:1") {
    const { config, layer } = this.platforms.get(platform);
    const blobPath = ({ digest }) => `blobs/sha256/${digest.split(":")[1]}`;
    return {
      Config: blobPath(config),
      RepoTags: [tag],
      Layers: [blobPath(layer)],
    };
  }

  /** Drop the content of a platform and keep what refers to it. */
  forget(platform) {
    const { config, layer, descriptor } = this.platforms.get(platform);
    for (const { digest } of [config, layer, descriptor]) {
      this.blobs.delete(digest.split(":")[1]);
    }
    return this;
  }

  async archive({ manifest, index }) {
    archives += 1;
    const dir = join(root, `archive-${archives}`);
    mkdirSync(join(dir, "blobs", "sha256"), { recursive: true });
    for (const [hex, data] of this.blobs) {
      writeFileSync(join(dir, "blobs", "sha256", hex), data);
    }
    if (manifest) {
      writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
    }
    if (index) {
      writeFileSync(
        join(dir, "index.json"),
        JSON.stringify({ schemaVersion: 2, manifests: index }),
      );
    }
    const file = `${dir}.tar`;
    await create({ cwd: dir, file, portable: true }, [
      "blobs",
      ...(manifest ? ["manifest.json"] : []),
      ...(index ? ["index.json"] : []),
    ]);
    return file;
  }
}

/** The archive a daemon writes for one platform. */
const platformArchive = async (platform) =>
  (await new ImageFixture().addPlatform(platform)).archiveOf(platform);

ImageFixture.prototype.archiveOf = function (platform) {
  return this.archive({
    manifest: [this.dockerEntry(platform)],
    index: [this.descriptor(platform)],
  });
};

const archiveByPlatform = {};
for (const platform of [HOST, OTHER, THIRD, "linux/arm/v7"]) {
  archiveByPlatform[platform] = await platformArchive(platform);
}

// ---- stand-in daemon

const requests = [];
let images = {};
let registryPlatforms = {};

const sendJson = (res, statusCode, body) => {
  res.writeHead(statusCode, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};

/**
 * A daemon with a containerd image store. `style` is how it behaves when the
 * content for its own platform is missing: "empty" names no architecture,
 * "named" names the one it has and still fails the plain export, "old" knows
 * neither the list of manifests nor the platform parameter.
 */
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  requests.push(`${req.method} ${decodeURIComponent(req.url)}`);
  if (url.pathname === "/_ping") {
    return res.end("OK");
  }
  if (url.pathname === "/images/create") {
    const name = url.searchParams.get("fromImage");
    const platform = url.searchParams.get("platform") || HOST;
    if (!registryPlatforms[name]?.includes(platform)) {
      return sendJson(res, 404, {
        message: `no matching manifest for ${platform} in the manifest list entries: no match for platform in manifest: not found`,
      });
    }
    images[name] ??= { known: registryPlatforms[name], local: [] };
    images[name].local.push(platform);
    return res.end("{}");
  }
  const [, area, rest] = url.pathname.match(/^\/(images|distribution)\/(.+)$/);
  const slash = rest.lastIndexOf("/");
  const name = decodeURIComponent(rest.slice(0, slash));
  const action = rest.slice(slash + 1);
  if (area === "distribution") {
    return registryPlatforms[name]
      ? sendJson(res, 200, { Platforms: registryPlatforms[name].map(fields) })
      : sendJson(res, 403, { message: "denied" });
  }
  const image = images[name];
  if (!image) {
    return sendJson(res, 404, { message: `No such image: ${name}` });
  }
  const { known = image.local, local, style = "empty" } = image;
  const own = local.includes(HOST) ? HOST : undefined;
  if (action === "json") {
    const shown = own ?? (style === "empty" ? undefined : local[0]);
    const data = {
      Id: `sha256:${image.id ?? sha256(name)}`,
      RepoTags: [name],
      RepoDigests: [`example@sha256:${sha256(name)}`],
      Architecture: shown ? fields(shown).architecture : "",
      Os: shown ? fields(shown).os : "",
      Config: shown ? { Env: [`IMAGE_PLATFORM=${shown}`] } : {},
    };
    if (url.searchParams.get("manifests") === "true" && style !== "old") {
      data.Manifests = image.manifests ?? [
        {
          Kind: "attestation",
          Available: true,
          Descriptor: { platform: { os: "unknown", architecture: "unknown" } },
        },
        ...known.map((platform) => ({
          Kind: "image",
          Available: local.includes(platform),
          Descriptor: { platform: fields(platform) },
        })),
      ];
    }
    return sendJson(res, 200, data);
  }
  const query = style !== "old" && url.searchParams.get("platform");
  let wanted = own;
  if (query) {
    const { os, architecture, variant } = JSON.parse(query);
    wanted = [os, architecture, variant].filter(Boolean).join("/");
  }
  if (!wanted || !local.includes(wanted)) {
    return sendJson(res, 404, {
      message: "content digest sha256:0: not found",
    });
  }
  return res.end(readFileSync(archiveByPlatform[wanted]));
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));

// ---- stand-in docker command

const binDir = join(root, "bin");
const cliDir = join(root, "cli");
const cliLog = join(root, "cli.log");
mkdirSync(binDir);

const cliKey = (text) => text.replaceAll(/[^A-Za-z0-9]/g, "_");
writeFileSync(
  join(binDir, "docker"),
  `#!/bin/sh
printf '%s\\n' "$*" >> '${cliLog}'
key() { printf '%s' "$1" | tr -c 'A-Za-z0-9' '_'; }
platform=""
command="$1"; shift
if [ "$command" = image ]; then command="$2"; command=inspect; shift; fi
while [ $# -gt 1 ]; do
  case "$1" in
    --platform)
      if [ -f '${cliDir}/no-platform-flag' ]; then
        echo "unknown flag: --platform" >&2; exit 125
      fi
      platform="$2"; shift 2;;
    -o) out="$2"; shift 2;;
    *) shift;;
  esac
done
base='${cliDir}'/"$command-$(key "$1")-$(key "$platform")"
if [ "$command" = pull ]; then
  [ -d "$base" ] || { echo "no matching manifest" >&2; exit 1; }
  cp "$base"/* '${cliDir}'/; exit 0
fi
if [ ! -f "$base" ]; then
  echo "content digest sha256:0: not found" >&2; exit 1
fi
if [ -n "$out" ]; then cp "$base" "$out"; else cat "$base"; fi
`,
);
chmodSync(join(binDir, "docker"), 0o755);

const inspectOutput = (name, platform) =>
  JSON.stringify([
    {
      Id: `sha256:${sha256(name)}`,
      RepoTags: [name],
      Architecture: platform ? fields(platform).architecture : "",
      Os: platform ? fields(platform).os : "",
      Config: {},
    },
  ]);

/** Answers of the command: `inspect` text, and `save` archives by platform. */
const setCli = (name, { inspect, saves = {}, pulls = {}, oldCli = false }) => {
  rmSync(cliDir, { recursive: true, force: true });
  mkdirSync(cliDir);
  rmSync(cliLog, { force: true });
  const answer = (dir, { inspect, saves = {} }) => {
    if (inspect !== undefined) {
      writeFileSync(join(dir, `inspect-${cliKey(name)}-`), inspect);
    }
    for (const [platform, archivePlatform] of Object.entries(saves)) {
      copyFileSync(
        archiveByPlatform[archivePlatform],
        join(dir, `save-${cliKey(name)}-${cliKey(platform)}`),
      );
    }
  };
  answer(cliDir, { inspect, saves });
  for (const [platform, after] of Object.entries(pulls)) {
    const dir = join(cliDir, `pull-${cliKey(name)}-${cliKey(platform)}`);
    mkdirSync(dir);
    answer(dir, after);
  }
  if (oldCli) {
    writeFileSync(join(cliDir, "no-platform-flag"), "");
  }
};
const cliCalls = () =>
  existsSync(cliLog)
    ? readFileSync(cliLog, "utf-8").split("\n").filter(Boolean)
    : [];

// ---- running a case

const savedEnv = {};
const setEnv = (name, value) => {
  if (!(name in savedEnv)) {
    savedEnv[name] = process.env[name];
  }
  if (value === undefined) {
    delete process.env[name];
  } else {
    process.env[name] = value;
  }
};
for (const name of [
  "DOCKER_CMD",
  "DOCKER_USE_CLI",
  "DOCKER_CERT_PATH",
  "CONTAINERD_ADDRESS",
]) {
  setEnv(name, undefined);
}
mkdirSync(join(root, "home"));
setEnv("HOME", join(root, "home"));
setEnv("DOCKER_CONFIG", join(root, "home"));
setEnv("CDXGEN_TEMP_DIR", join(root, "tmp"));
setEnv("DOCKER_HOST", `http://127.0.0.1:${server.address().port}`);
if (process.platform !== "win32") {
  setEnv("PATH", [binDir, "/usr/bin:/bin"].join(delimiter));
}

const { exportArchive, exportImage, getImage } = await import("./docker.js");
const { getNotes } = await import("../core/notes.js");

const originalConsole = {};
const withOutput = async (run) => {
  const lines = [];
  const notesBefore = getNotes().length;
  for (const method of ["log", "warn", "error"]) {
    originalConsole[method] = console[method];
    console[method] = (...args) => lines.push(args.join(" "));
  }
  try {
    const result = await run();
    for (const { message, action } of getNotes().slice(notesBefore)) {
      lines.push(`${message} ${action}`);
    }
    return { result, output: lines.join("\n") };
  } finally {
    Object.assign(console, originalConsole);
  }
};

const scan = async (name, options = {}) => {
  requests.length = 0;
  const { result, output } = await withOutput(() => exportImage(name, options));
  return { ...summary(result), result, output };
};
const summary = (result) => {
  const marker =
    result?.allLayersExplodedDir &&
    join(result.allLayersExplodedDir, "etc", "scanned-platform");
  return {
    unpacked:
      marker && existsSync(marker) ? readFileSync(marker, "utf-8") : undefined,
    architecture: result?.inspectData?.Architecture,
    env: result?.inspectData?.Config?.Env?.[0],
  };
};
const scanArchive = async (file, options = {}) => {
  const { result, output } = await withOutput(() =>
    exportArchive(file, options),
  );
  return { ...summary(result), result, output };
};
const assertScanned = (scanned, platform) => {
  assert.strictEqual(scanned.unpacked, platform, scanned.output);
  assert.strictEqual(scanned.architecture, fields(platform).architecture);
  assert.strictEqual(scanned.env, `IMAGE_PLATFORM=${platform}`);
};

// On Windows images are exported with the docker command, and the stand-in
// for it is a shell script.
const itWithDaemon = async (name, run) => {
  if (process.platform === "win32") {
    return;
  }
  await it(name, async () => {
    images = {};
    registryPlatforms = {};
    await run();
  });
};
const itWithCli = (name, run) =>
  itWithDaemon(name, async () => {
    setEnv("DOCKER_USE_CLI", "1");
    try {
      await run();
    } finally {
      setEnv("DOCKER_USE_CLI", undefined);
    }
  });

await itWithDaemon("exports the host platform as before", async () => {
  images["example:1"] = { known: [OTHER, HOST, THIRD], local: [OTHER, HOST] };
  const scanned = await scan("example:1");
  assertScanned(scanned, HOST);
  assert.deepStrictEqual(
    requests.filter((request) => !request.includes("_ping")),
    ["GET /images/example:1/json", "GET /images/example:1/get"],
  );
  assert.ok(!scanned.output.includes("Scanning the image"));
});

for (const style of ["empty", "named"]) {
  await itWithDaemon(
    `exports the only local platform when the daemon leaves the architecture ${style}`,
    async () => {
      images["example:1"] = {
        known: [HOST, OTHER, THIRD],
        local: [OTHER],
        style,
      };
      const scanned = await scan("example:1");
      assertScanned(scanned, OTHER);
      assert.match(
        scanned.output,
        new RegExp(`Scanning the image example:1 for ${OTHER}, because`),
      );
      assert.ok(!scanned.output.includes("Pass --platform"));
      assert.deepStrictEqual(scanned.result.inspectData.RepoTags, [
        "example:1",
      ]);
      assert.strictEqual(
        scanned.result.inspectData.Created,
        "2026-01-02T03:04:05Z",
      );
    },
  );
}

await itWithDaemon(
  "chooses among several foreign platforms whatever their order",
  async () => {
    for (const local of [
      [THIRD, OTHER],
      [OTHER, THIRD],
    ]) {
      images["example:1"] = { known: [HOST, ...local], local };
      const scanned = await scan("example:1");
      assertScanned(scanned, OTHER);
      assert.match(
        scanned.output,
        new RegExp(`Pass --platform to scan ${THIRD} instead`),
      );
    }
  },
);

await itWithDaemon("scans the platform the user asked for", async () => {
  images["example:1"] = { local: [HOST, OTHER, THIRD] };
  const scanned = await scan("example:1", { platform: THIRD });
  assertScanned(scanned, THIRD);
  assert.match(scanned.output, new RegExp(`for ${THIRD}, as requested`));
});

await itWithDaemon("keeps the variant of a platform", async () => {
  images["example:1"] = {
    known: [HOST, "linux/arm/v7"],
    local: ["linux/arm/v7"],
  };
  const scanned = await scan("example:1");
  assertScanned(scanned, "linux/arm/v7");
});

await itWithDaemon("pulls a requested platform that is missing", async () => {
  registryPlatforms["example:1"] = [HOST, OTHER];
  for (const local of [undefined, [HOST]]) {
    images = local ? { "example:1": { local } } : {};
    const scanned = await scan("example:1", { platform: OTHER });
    assertScanned(scanned, OTHER);
    assert.ok(
      requests.includes(
        `POST /images/create?fromImage=example:1&platform=${OTHER}`,
      ),
    );
  }
});

await itWithDaemon(
  "never scans another platform than the one asked for",
  async () => {
    registryPlatforms["example:1"] = [HOST, OTHER];
    images["example:1"] = { known: [HOST, OTHER], local: [HOST] };
    let scanned = await scan("example:1", { platform: THIRD });
    assert.strictEqual(scanned.result, undefined);
    assert.match(
      scanned.output,
      new RegExp(`example:1 is not available for the platform ${THIRD}`),
    );
    assert.match(
      scanned.output,
      new RegExp(`cdxgen -t docker --platform ${HOST} example:1`),
    );
    // A daemon that ignores the platform parameter would export its own
    images["example:1"] = { local: [HOST, OTHER], style: "old" };
    scanned = await scan("example:1", { platform: OTHER });
    assert.strictEqual(scanned.result, undefined);
    assert.ok(!requests.some((request) => request.includes("/get")));
  },
);

await itWithDaemon("refuses a malformed platform", async () => {
  images["example:1"] = { local: [HOST] };
  for (const platform of ["linux/amd64&x=1", ["linux/amd64"], "-o/x"]) {
    const scanned = await scan("example:1", { platform });
    assert.strictEqual(scanned.result, undefined);
    assert.match(scanned.output, /is not an image platform/);
    assert.deepStrictEqual(requests, []);
  }
});

await itWithDaemon(
  "names a pull that works when no platform is complete",
  async () => {
    images["example:1"] = { known: [THIRD, OTHER], local: [] };
    const scanned = await scan("example:1");
    assert.strictEqual(scanned.result, undefined);
    assert.match(scanned.output, /No platform of the image example:1/);
    assert.match(
      scanned.output,
      new RegExp(`docker pull --platform ${OTHER} example:1`),
    );
  },
);

await itWithDaemon("explains the failure of an older daemon", async () => {
  images["example:1"] = { known: [HOST, OTHER], local: [OTHER], style: "old" };
  const scanned = await scan("example:1");
  assert.strictEqual(scanned.result, undefined);
  assert.match(
    scanned.output,
    new RegExp(`docker pull --platform ${HOST} example:1`),
  );
});

await itWithDaemon("names a platform the registry offers", async () => {
  registryPlatforms["example:1"] = [THIRD, OTHER];
  const scanned = await scan("example:1");
  assert.strictEqual(scanned.result, undefined);
  assert.match(
    scanned.output,
    new RegExp(`cdxgen -t docker --platform ${OTHER} example:1`),
  );
});

await itWithDaemon("survives unusable lists of manifests", async () => {
  for (const manifests of [
    {},
    [null, 1, {}],
    [{ Kind: "image", Available: true, Descriptor: { platform: "linux" } }],
    [
      {
        Kind: "image",
        Available: true,
        Descriptor: { platform: { os: "linux", architecture: "a&b=/../c" } },
      },
    ],
  ]) {
    images["example:1"] = { local: [OTHER], manifests };
    const scanned = await scan("example:1");
    assert.strictEqual(scanned.result, undefined);
    assert.ok(!requests.some((request) => request.includes("a&b")));
  }
});

await itWithDaemon("looks up the image that the name stands for", async () => {
  const digest = `example@sha256:${"a".repeat(64)}`;
  const withPort = "localhost:5000/team/app:1";
  const id = sha256("example:1").slice(0, 12);
  for (const name of [digest, `example:1@sha256:${"a".repeat(64)}`, withPort]) {
    images = {
      [name]: { known: [HOST, OTHER], local: [OTHER] },
      // What a lookup by the repository alone would find
      example: { local: [HOST] },
      "example:1": { local: [HOST] },
      "team/app": { local: [HOST] },
    };
    assertScanned(await scan(name), OTHER);
  }
  // An ID takes no tag
  images = {
    [id]: { known: [HOST, OTHER], local: [OTHER], id: sha256("example:1") },
  };
  assertScanned(await scan(id), OTHER);
  assert.ok(!requests.some((request) => request.includes(`${id}:latest/get`)));
});

await itWithDaemon(
  "never takes another tag or registry for the image",
  async () => {
    images = {
      example: { local: [HOST] },
      "example:latest": { local: [HOST] },
      "team/app": { local: [HOST] },
    };
    for (const name of [
      "example:2",
      `example@sha256:${"b".repeat(64)}`,
      "localhost:5000/team/app",
    ]) {
      const { result } = await withOutput(() => getImage(name));
      assert.strictEqual(result, undefined, name);
    }
    const { result } = await withOutput(() => getImage("example"));
    assert.deepStrictEqual(result.RepoTags, ["example:latest"]);
  },
);

await itWithCli("saves the host platform with the plain command", async () => {
  setCli("example:1", {
    inspect: inspectOutput("example:1", HOST),
    saves: { "": HOST },
  });
  assert.strictEqual((await scan("example:1")).unpacked, HOST);
  assert.strictEqual(cliCalls().length, 2);
});

await itWithCli("saves a foreign platform that is the only one", async () => {
  for (const shown of [undefined, THIRD]) {
    setCli("example:1", {
      inspect: inspectOutput("example:1", shown),
      saves: { [THIRD]: THIRD },
    });
    const scanned = await scan("example:1");
    assertScanned(scanned, THIRD);
    assert.match(scanned.output, new RegExp(`for ${THIRD}, because`));
  }
});

await itWithCli("finds an image that inspect lists nothing for", async () => {
  setCli("example:1", { inspect: "[]", saves: { [OTHER]: OTHER } });
  writeFileSync(
    join(cliDir, `inspect-example_1-${cliKey(OTHER)}`),
    inspectOutput("example:1", OTHER),
  );
  assertScanned(await scan("example:1"), OTHER);
});

await itWithCli(
  "pulls a requested platform and saves without the flag of newer commands",
  async () => {
    setCli("example:1", {
      inspect: inspectOutput("example:1", HOST),
      saves: { "": HOST, [OTHER]: OTHER },
    });
    assertScanned(await scan("example:1", { platform: OTHER }), OTHER);
    // A classic image store replaces the image when another platform is pulled
    setCli("example:1", {
      inspect: inspectOutput("example:1", HOST),
      saves: { "": HOST },
      pulls: {
        [OTHER]: {
          inspect: inspectOutput("example:1", OTHER),
          saves: { "": OTHER },
        },
      },
    });
    const scanned = await scan("example:1", { platform: OTHER });
    assertScanned(scanned, OTHER);
  },
);

await itWithCli("explains an image the command cannot save", async () => {
  setCli("example:1", {
    inspect: inspectOutput("example:1", undefined),
    oldCli: true,
  });
  const scanned = await scan("example:1");
  assert.strictEqual(scanned.result, undefined);
  assert.match(
    scanned.output,
    new RegExp(`docker pull --platform ${HOST} example:1`),
  );
  // The plain save and one attempt with the option the command does not know
  assert.strictEqual(
    cliCalls().filter((call) => call.startsWith("save")).length,
    2,
  );
});

await itWithCli("inspects and saves an image ID without a tag", async () => {
  const id = sha256("example:1").slice(0, 12);
  setCli(id, {
    inspect: inspectOutput("example:1", HOST),
    saves: { "": HOST },
  });
  assert.strictEqual((await scan(id)).unpacked, HOST);
  assert.ok(cliCalls().every((call) => !call.includes(":latest")));
});

const multiPlatform = async (...platforms) => {
  const image = new ImageFixture();
  for (const platform of platforms) {
    await image.addPlatform(platform);
  }
  return image;
};

await it("reads the best platform of an archived index", async () => {
  const image = await multiPlatform(THIRD, HOST, OTHER);
  const nested = image.index([
    image.descriptor(THIRD),
    image.descriptor(HOST),
    image.descriptor(OTHER),
    image.attestation(),
  ]);
  const flat = [THIRD, HOST, OTHER].map((name) => image.descriptor(name));
  for (const index of [[nested], flat, [...flat, image.attestation()]]) {
    const file = await image.archive({ index });
    assertScanned(await scanArchive(file), HOST);
    const scanned = await scanArchive(file, { platform: THIRD });
    assertScanned(scanned, THIRD);
    assert.strictEqual(scanned.result.manifest.length, 1);
  }
});

await it("skips attestations that carry no platform", async () => {
  const image = await multiPlatform(OTHER);
  const attestation = image.attestation();
  delete attestation.platform;
  const { platform: _platform, ...descriptor } = image.descriptor(OTHER);
  for (const index of [
    [descriptor, attestation],
    [
      descriptor,
      {
        ...attestation,
        annotations: { "io.containerd.manifest.subject": descriptor.digest },
      },
    ],
  ]) {
    assertScanned(await scanArchive(await image.archive({ index })), OTHER);
  }
});

await it("passes over platforms whose blobs are not in the archive", async () => {
  const image = await multiPlatform(HOST, OTHER);
  const index = [
    image.index([
      image.descriptor(HOST),
      image.descriptor(OTHER),
      image.attestation(),
    ]),
  ];
  image.forget(HOST);
  assertScanned(await scanArchive(await image.archive({ index })), OTHER);
  const requested = await scanArchive(await image.archive({ index }), {
    platform: HOST,
  });
  assert.strictEqual(requested.result, undefined);
  assert.match(requested.output, new RegExp(`--platform ${OTHER}`));
});

await it("reports an archive without any usable image", async () => {
  const image = await multiPlatform(OTHER);
  const descriptor = image.descriptor(OTHER);
  const attestation = image.attestation();
  const onlyAttestation = await image.archive({ index: [attestation] });
  image.forget(OTHER);
  for (const file of [
    onlyAttestation,
    await image.archive({ index: [descriptor] }),
  ]) {
    const scanned = await scanArchive(file);
    assert.strictEqual(scanned.result, undefined);
    assert.match(scanned.output, /No platform of the image/);
  }
});

await it("takes the last image of an index that names several", async () => {
  const image = await multiPlatform(HOST, OTHER);
  const named = (platform, name) =>
    image.index([image.descriptor(platform)], {
      "org.opencontainers.image.ref.name": name,
    });
  const index = [named(HOST, "first"), named(OTHER, "second")];
  assertScanned(await scanArchive(await image.archive({ index })), OTHER);
});

await it("chooses the platform of a docker archive", async () => {
  const image = await multiPlatform(HOST, OTHER, THIRD);
  const index = [
    image.index([HOST, OTHER, THIRD].map((name) => image.descriptor(name))),
  ];
  // One entry for each platform under the same tag
  let file = await image.archive({
    manifest: [image.dockerEntry(HOST), image.dockerEntry(OTHER)],
  });
  assertScanned(await scanArchive(file), HOST);
  assertScanned(await scanArchive(file, { platform: OTHER }), OTHER);
  // Different tags: the last one counts
  file = await image.archive({
    manifest: [
      image.dockerEntry(HOST, "one:1"),
      image.dockerEntry(OTHER, "two:1"),
    ],
  });
  assertScanned(await scanArchive(file), OTHER);
  // docker save writes one entry and names the other platforms in the index
  file = await image.archive({ manifest: [image.dockerEntry(HOST)], index });
  assertScanned(await scanArchive(file), HOST);
  const scanned = await scanArchive(file, { platform: THIRD });
  assertScanned(scanned, THIRD);
  assert.deepStrictEqual(scanned.result.inspectData.RepoTags, ["example:1"]);
  const missing = await scanArchive(file, { platform: "linux/ppc64le" });
  assert.strictEqual(missing.result, undefined);
  assert.match(missing.output, /not available for the platform linux\/ppc64le/);
});

await it("accepts an archived image that does not name its platform", async () => {
  const image = new ImageFixture();
  await image.addPlatform(OTHER, { configPlatform: null });
  const file = await image.archive({ manifest: [image.dockerEntry(OTHER)] });
  for (const options of [{}, { platform: OTHER }]) {
    const scanned = await scanArchive(file, options);
    assert.strictEqual(scanned.unpacked, OTHER);
    assert.strictEqual(scanned.architecture, undefined);
  }
});

await it("chooses among the manifests of an archive without an index", async () => {
  const image = await multiPlatform(THIRD, HOST, OTHER);
  image.attestation();
  const file = await image.archive({});
  assertScanned(await scanArchive(file), HOST);
  assertScanned(await scanArchive(file, { platform: OTHER }), OTHER);
});

await it("stops at an index that contains itself", async () => {
  const image = await multiPlatform(OTHER);
  const hex = "c".repeat(64);
  image.blobs.set(
    hex,
    Buffer.from(
      JSON.stringify({
        manifests: Array.from({ length: 50 }, () => ({
          mediaType: INDEX_TYPE,
          digest: `sha256:${hex}`,
        })),
      }),
    ),
  );
  const index = [
    image.descriptor(OTHER),
    { mediaType: INDEX_TYPE, digest: `sha256:${hex}` },
  ];
  assertScanned(await scanArchive(await image.archive({ index })), OTHER);
});

await it("cleans up", async () => {
  await new Promise((done) => {
    server.close(done);
    server.closeAllConnections();
  });
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
  rmSync(root, { recursive: true, force: true });
});
