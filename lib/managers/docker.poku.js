import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, relative, sep } from "node:path";
import process from "node:process";
import { brotliCompressSync, gzipSync, zstdCompressSync } from "node:zlib";

import esmock from "esmock";
import { assert, beforeEach, describe, it } from "poku";
import sinon from "sinon";
import { create, Header, Pax, Header as TarHeader } from "tar";

import {
  addSkippedSrcFiles,
  collectLayerFileCapabilities,
  collectLayerFileModes,
  containerExportHint,
  decodeFileCapabilities,
  dockerPullTimeoutMs,
  exportArchive,
  exportImage,
  extractFromManifest,
  extractTar,
  getPkgPathList,
  imageGemDirs,
  imagePythonDirs,
  isFollowableManifestImage,
  isImageReference,
  isWin,
  parseImageName,
  scanLayerFileCapabilities,
  scanLayerFileModes,
  stripAbsolutePath,
} from "./docker.js";

it("parseImageName tests", () => {
  if (isWin && process.env.CI === "true") {
    return;
  }
  assert.deepStrictEqual(parseImageName("debian"), {
    registry: "",
    repo: "debian",
    tag: "",
    digest: "",
    platform: "",
    group: "",
    name: "debian",
  });
  assert.deepStrictEqual(parseImageName("debian:latest"), {
    registry: "",
    repo: "debian",
    tag: "latest",
    digest: "",
    platform: "",
    group: "",
    name: "debian",
  });
  assert.deepStrictEqual(parseImageName("library/debian:latest"), {
    registry: "",
    repo: "library/debian",
    tag: "latest",
    digest: "",
    platform: "",
    group: "library",
    name: "debian",
  });
  assert.deepStrictEqual(parseImageName("shiftleft/scan:v1.15.6"), {
    registry: "",
    repo: "shiftleft/scan",
    tag: "v1.15.6",
    digest: "",
    platform: "",
    group: "shiftleft",
    name: "scan",
  });
  assert.deepStrictEqual(
    parseImageName("localhost:5000/shiftleft/scan:v1.15.6"),
    {
      registry: "localhost:5000",
      repo: "shiftleft/scan",
      tag: "v1.15.6",
      digest: "",
      platform: "",
      group: "shiftleft",
      name: "scan",
    },
  );
  assert.deepStrictEqual(parseImageName("localhost:5000/shiftleft/scan"), {
    registry: "localhost:5000",
    repo: "shiftleft/scan",
    tag: "",
    digest: "",
    platform: "",
    group: "shiftleft",
    name: "scan",
  });
  assert.deepStrictEqual(
    parseImageName("foocorp.jfrog.io/docker/library/eclipse-temurin:latest"),
    {
      registry: "foocorp.jfrog.io",
      repo: "docker/library/eclipse-temurin",
      tag: "latest",
      digest: "",
      platform: "",
      group: "docker/library",
      name: "eclipse-temurin",
    },
  );
  assert.deepStrictEqual(
    parseImageName(
      "--platform=linux/amd64 foocorp.jfrog.io/docker/library/eclipse-temurin:latest",
    ),
    {
      registry: "foocorp.jfrog.io",
      repo: "docker/library/eclipse-temurin",
      tag: "latest",
      digest: "",
      platform: "linux/amd64",
      group: "docker/library",
      name: "eclipse-temurin",
    },
  );
  assert.deepStrictEqual(
    parseImageName(
      "quay.io/shiftleft/scan-java@sha256:5d008306a7c5d09ba0161a3408fa3839dc2c9dd991ffb68adecc1040399fe9e1",
    ),
    {
      registry: "quay.io",
      repo: "shiftleft/scan-java",
      tag: "",
      digest:
        "5d008306a7c5d09ba0161a3408fa3839dc2c9dd991ffb68adecc1040399fe9e1",
      platform: "",
      group: "shiftleft",
      name: "scan-java",
    },
  );
});

it("parseImageName() reads the registry the way the daemon does", () => {
  // A bare localhost or a first component with an upper-case letter is the
  // registry for the daemon, not a Docker Hub namespace.
  assert.deepStrictEqual(parseImageName("localhost/helper:1"), {
    registry: "localhost",
    repo: "helper",
    tag: "1",
    digest: "",
    platform: "",
    group: "",
    name: "helper",
  });
  assert.deepStrictEqual(parseImageName("Evil/helper:1"), {
    registry: "evil",
    repo: "helper",
    tag: "1",
    digest: "",
    platform: "",
    group: "",
    name: "helper",
  });
  assert.deepStrictEqual(parseImageName("myorg/app:1"), {
    registry: "",
    repo: "myorg/app",
    tag: "1",
    digest: "",
    platform: "",
    group: "myorg",
    name: "app",
  });
  assert.strictEqual(
    parseImageName("--platform=Linux/AMD64 Registry.Example.com/Team/App:1")
      .platform,
    "linux/amd64",
  );
  assert.strictEqual(
    parseImageName("--platform=linux/amd64 Registry.Example.com/Team/App:1")
      .registry,
    "registry.example.com",
  );
});

it("isFollowableManifestImage() refuses paths and unlisted registries", () => {
  const original = process.env.CDXGEN_ALLOWED_HOSTS;
  try {
    delete process.env.CDXGEN_ALLOWED_HOSTS;
    assert.equal(isFollowableManifestImage("alpine:3.20"), true);
    // A manifest that names a local archive must not read it.
    assert.equal(isFollowableManifestImage("/abs/outside/img.tar"), false);
    assert.equal(isFollowableManifestImage("./img.tar"), false);
    assert.equal(isFollowableManifestImage("../img.tar.gz"), false);
    // Relative names that are also valid references must not reach a local
    // directory or archive either.
    const originalCwd = process.cwd();
    const cwdDir = mkdtempSync(join(tmpdir(), "cdxgen-manifest-image-"));
    try {
      mkdirSync(join(cwdDir, "private-service", "app"), { recursive: true });
      writeFileSync(join(cwdDir, "backup.tar"), "");
      process.chdir(cwdDir);
      assert.equal(isFollowableManifestImage("private-service"), false);
      assert.equal(isFollowableManifestImage("private-service/app"), false);
      assert.equal(isFollowableManifestImage("backup.tar"), false);
      assert.equal(isFollowableManifestImage("private-service/db"), true);
    } finally {
      process.chdir(originalCwd);
      rmSync(cwdDir, { recursive: true, force: true });
    }
    process.env.CDXGEN_ALLOWED_HOSTS = "ghcr.io";
    assert.equal(isFollowableManifestImage("ghcr.io/org/app:1"), true);
    assert.equal(
      isFollowableManifestImage("host.docker.internal:19997/x/y:1"),
      false,
    );
    // Images without a registry come from Docker Hub.
    assert.equal(isFollowableManifestImage("alpine:3.20"), false);
    process.env.CDXGEN_ALLOWED_HOSTS = "ghcr.io,docker.io";
    assert.equal(isFollowableManifestImage("alpine:3.20"), true);
    assert.equal(isFollowableManifestImage("myorg/app:1"), true);
    // The daemon treats a bare localhost or a first component with an
    // upper-case letter as the registry, not as a Docker Hub namespace.
    assert.equal(isFollowableManifestImage("localhost/helper:1"), false);
    assert.equal(isFollowableManifestImage("localhost:5000/helper:1"), false);
    assert.equal(isFollowableManifestImage("Evil/helper:1"), false);
    assert.equal(isFollowableManifestImage("Internal-Registry/app"), false);
    process.env.CDXGEN_ALLOWED_HOSTS = "docker.io,localhost,evil";
    assert.equal(isFollowableManifestImage("localhost/helper:1"), true);
    assert.equal(isFollowableManifestImage("Evil/helper:1"), true);
  } finally {
    if (original === undefined) {
      delete process.env.CDXGEN_ALLOWED_HOSTS;
    } else {
      process.env.CDXGEN_ALLOWED_HOSTS = original;
    }
  }
});

it("isImageReference tests", () => {
  // Documented reference styles
  assert.equal(isImageReference("postgres:15-alpine"), true);
  assert.equal(isImageReference("alpine:3.20"), true);
  assert.equal(isImageReference("postgres"), true);
  assert.equal(isImageReference("shiftleft/scan-slim"), true);
  assert.equal(isImageReference("shiftleft/scan-slim:latest"), true);
  assert.equal(isImageReference("docker.io/library/postgres:15-alpine"), true);
  assert.equal(
    isImageReference("ghcr.io/owasp-dep-scan/depscan:nightly"),
    true,
  );
  assert.equal(isImageReference("quay.io/appthreat/dep-container:main"), true);
  assert.equal(
    isImageReference("myregistry.local:5000/testing/test-image"),
    true,
  );
  assert.equal(isImageReference("localhost:5000/foo:bar"), true);
  assert.equal(isImageReference("192.168.1.5:5000/foo"), true);
  assert.equal(isImageReference("registry.example.com/a/b/c:1.0.0"), true);
  // Host edge cases: empty labels, over-long ports and hostile zero runs must
  // reject, and without exponential backtracking on the way.
  assert.equal(isImageReference("a..b/img"), false);
  assert.equal(isImageReference("registry.example.com:999999/img"), false);
  assert.equal(isImageReference("registry.example.com:/img"), false);
  assert.equal(isImageReference(`0.0${"0".repeat(300)}/img`), false);
  assert.equal(
    isImageReference(
      "ubuntu@sha256:45b23dee08af5e43a7fea6c4cf9c25ccf269ee113168c19722f87876677c5cb2",
    ),
    true,
  );
  assert.equal(
    isImageReference(
      "registry.example.com/img:tag@sha256:45b23dee08af5e43a7fea6c4cf9c25ccf269ee113168c19722f87876677c5cb2",
    ),
    true,
  );
  // Filesystem paths must never be treated as image references
  assert.equal(isImageReference("c:\\Users\\prabhu"), false);
  assert.equal(isImageReference("C:\\Users\\prabhu"), false);
  assert.equal(isImageReference("c:/Users/prabhu"), false);
  assert.equal(isImageReference("/tmp/rootfs"), false);
  assert.equal(isImageReference("./relative/path"), false);
  assert.equal(isImageReference("../parent/path"), false);
  assert.equal(isImageReference("."), false);
  // URLs and schemes must never reach the container clients
  assert.equal(isImageReference("file:///etc/passwd"), false);
  assert.equal(isImageReference("https://example.com/img"), false);
  assert.equal(isImageReference("http://registry:5000/img"), false);
  assert.equal(isImageReference("ssh://git@github.com/org/repo"), false);
  assert.equal(isImageReference("docker://ghcr.io/a/b"), false);
  // Options, malformed references and junk
  assert.equal(isImageReference("--platform=linux/arm64"), false);
  assert.equal(isImageReference("-o"), false);
  assert.equal(isImageReference(""), false);
  assert.equal(isImageReference(), false);
  assert.equal(isImageReference(":tag"), false);
  assert.equal(isImageReference("repo:"), false);
  assert.equal(isImageReference("repo::tag"), false);
  assert.equal(isImageReference("repo:-leading-tag"), false);
  assert.equal(isImageReference("repo@sha256:not-hex"), false);
  assert.equal(isImageReference("repo@sha256:123"), false);
  assert.equal(isImageReference("repo@unknown-algo:"), false);
  assert.equal(isImageReference("repo@sha256:abc@sha256:def"), false);
  assert.equal(isImageReference("a b"), false);
  assert.equal(isImageReference("UPPER:tag".repeat(300)), false);
});

async function loadDockerModule({
  clientResponse,
  fsOverrides,
  utilsOverrides,
  osOverrides,
} = {}) {
  const dockerClient = sinon.stub().resolves(
    clientResponse || {
      Id: "sha256:hello-world",
      RepoTags: ["hello-world:latest"],
    },
  );
  dockerClient.stream = sinon.stub();
  const fsStub = {
    createReadStream: sinon.stub(),
    lstatSync: sinon.stub(),
    readdirSync: sinon.stub().returns([]),
    readFileSync: sinon.stub(),
    ...fsOverrides,
  };
  // The undici-backed daemon connection is injected so tests can assert the
  // path/options (and resolved auth headers) passed to each daemon request via
  // the `dockerClient` stub, which stands in for the connection's `request`.
  const daemonConnection = {
    baseUrl: "http://localhost",
    prefixUrl: "http://unix:/var/run/docker.sock:",
    request: dockerClient,
    stream: dockerClient.stream,
    close: sinon.stub().resolves(),
  };
  const createDaemonConnectionStub = sinon.stub().returns(daemonConnection);
  // docker.js derives isWin from node:os at import time, so tests that need
  // Windows-specific CLI selection pass osOverrides (e.g. platform: () => "win32").
  const osStub = osOverrides
    ? {
        homedir: () => "/tmp/cdxgen-home",
        platform: () => "linux",
        userInfo: () => ({ uid: 1000, gid: 1000 }),
        ...osOverrides,
      }
    : undefined;
  const utilsStub = {
    DEBUG_MODE: false,
    createDryRunError: sinon.stub(),
    extractPathEnv: sinon.stub().returns([]),
    getAllFiles: sinon.stub().returns([]),
    getTmpDir: sinon.stub().returns("/tmp"),
    isDryRun: false,
    readEnvironmentVariable: sinon
      .stub()
      .callsFake((varName) => process.env[varName]),
    recordActivity: sinon.stub(),
    recordDecisionActivity: sinon.stub(),
    recordSensitiveFileRead: sinon.stub(),
    safeExtractArchive: sinon.stub().resolves(true),
    safeExistsSync: sinon.stub().returns(false),
    safeMkdirSync: sinon.stub(),
    safeMkdtempSync: sinon.stub().returns("/tmp/docker-images-test"),
    safeRmSync: sinon.stub(),
    safeSpawnSync: sinon.stub().returns({ status: 1, stdout: "", stderr: "" }),
    safeWriteSync: sinon.stub(),
    ...utilsOverrides,
  };
  const dockerModule = await esmock("./docker.js", {
    ...(osStub ? { "node:os": osStub } : {}),
    "node:fs": fsStub,
    "./dockerConnection.js": {
      createDaemonConnection: createDaemonConnectionStub,
    },
    "../core/activity.js": utilsStub,
    "../core/fs.js": utilsStub,
    "../inventory/envcontext.js": utilsStub,
    "../inventory/evidenceUtils.js": utilsStub,
    "../inventory/osPackageResolver.js": utilsStub,
    "../inventory/depsUtils.js": utilsStub,
    "../inventory/osqueryTransform.js": utilsStub,
  });
  return {
    createDaemonConnectionStub,
    daemonConnection,
    dockerClient,
    dockerModule,
    fsStub,
    utilsStub,
  };
}

const decodeRegistryAuthHeader = (header) =>
  JSON.parse(Buffer.from(header, "base64url").toString("utf-8"));

const dockerConfigExistsStub = () =>
  sinon.stub().callsFake((filePath) => filePath.endsWith("config.json"));

const encodedAuth = Buffer.from("trusted-user:trusted-pass").toString("base64");

const authConfigData = (configuredRegistry) =>
  JSON.stringify({
    auths: {
      [configuredRegistry]: {
        auth: encodedAuth,
      },
    },
  });

const credHelperConfigData = (configuredRegistry) =>
  JSON.stringify({
    credHelpers: {
      [configuredRegistry]: "osxkeychain",
    },
  });

const credHelperExe = (helperSuffix) =>
  isWin
    ? `docker-credential-${helperSuffix}.exe`
    : `docker-credential-${helperSuffix}`;

async function loadDockerModuleWithAuths(configuredRegistry) {
  return await loadDockerModule({
    fsOverrides: {
      readFileSync: sinon.stub().returns(authConfigData(configuredRegistry)),
    },
    utilsOverrides: {
      safeExistsSync: dockerConfigExistsStub(),
    },
  });
}

async function loadDockerModuleWithCredHelpers(
  configuredRegistry,
  safeSpawnSync,
) {
  return await loadDockerModule({
    fsOverrides: {
      readFileSync: sinon
        .stub()
        .returns(credHelperConfigData(configuredRegistry)),
    },
    utilsOverrides: {
      safeExistsSync: dockerConfigExistsStub(),
      safeSpawnSync,
    },
  });
}

const withDockerConfig = async (callback) => {
  const originalDockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = "/tmp/cdxgen-docker-config";
  try {
    await callback();
  } finally {
    if (originalDockerConfig === undefined) {
      delete process.env.DOCKER_CONFIG;
    } else {
      process.env.DOCKER_CONFIG = originalDockerConfig;
    }
  }
};

const withEnv = async (updates, callback) => {
  const originalEnv = {};
  for (const envKey of Object.keys(updates)) {
    originalEnv[envKey] = process.env[envKey];
    if (updates[envKey] === undefined) {
      delete process.env[envKey];
    } else {
      process.env[envKey] = updates[envKey];
    }
  }
  try {
    await callback();
  } finally {
    for (const envKey of Object.keys(updates)) {
      if (originalEnv[envKey] === undefined) {
        delete process.env[envKey];
      } else {
        process.env[envKey] = originalEnv[envKey];
      }
    }
  }
};

await it("docker connection uses the detected daemon client", async () => {
  const { dockerModule, createDaemonConnectionStub, daemonConnection } =
    await loadDockerModule();
  const dockerConn = await dockerModule.getConnection();
  // getConnection probes the daemon with a "_ping" request and returns the
  // established connection.
  assert.strictEqual(dockerConn, daemonConnection);
  sinon.assert.calledOnce(createDaemonConnectionStub);
  sinon.assert.calledWith(
    daemonConnection.request,
    "_ping",
    sinon.match.has("method", "GET"),
  );
});

await it("docker connection carries no registry login of its own", async () => {
  // Every later request shares the connection, so a login resolved for the
  // first registry must not ride along on pulls from another registry.
  await withDockerConfig(async () => {
    const { createDaemonConnectionStub, dockerClient, dockerModule } =
      await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              auths: {
                "https://index.docker.io/v1/": {
                  auth: Buffer.from("hub-user:hub-pass").toString("base64"),
                },
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: dockerConfigExistsStub(),
        },
      });
    await dockerModule.makeRequest(
      "images/create?fromImage=alpine:3.20",
      "POST",
      "",
    );
    await dockerModule.makeRequest(
      "images/create?fromImage=registry.example.com/team/helper:1",
      "POST",
      "registry.example.com",
    );
    sinon.assert.calledOnce(createDaemonConnectionStub);
    assert.strictEqual(createDaemonConnectionStub.firstCall.args[1], undefined);
    assert.ok(dockerClient.getCall(-2).args[1].headers["X-Registry-Auth"]);
    assert.strictEqual(dockerClient.lastCall.args[1].headers, undefined);
  });
});

await it("docker makeRequest limits the login of a platform lookup to its registry", async () => {
  const lookUp = async (server, image) => {
    let headers;
    await withDockerConfig(async () => {
      await withEnv(
        {
          DOCKER_AUTH_CONFIG: undefined,
          DOCKER_EMAIL: "env@example.com",
          DOCKER_PASSWORD: "env-pass",
          DOCKER_SERVER_ADDRESS: server,
          DOCKER_USER: "env-user",
        },
        async () => {
          const { dockerClient, dockerModule } = await loadDockerModule();
          await dockerModule.makeRequest(
            `distribution/${image}/json`,
            "GET",
            parseImageName(image).registry,
          );
          headers = dockerClient.lastCall.args[1].headers;
        },
      );
    });
    return headers?.["X-Registry-Auth"];
  };
  for (const [server, image] of [
    [undefined, "evil.example/app:latest"],
    [undefined, "localhost:5000/app:latest"],
    ["registry.example.com", "evil.example/team/app:latest"],
    ["registry.example.com", "alpine:latest"],
    ["registry.example.com", "team/app:latest"],
  ]) {
    assert.strictEqual(await lookUp(server, image), undefined, image);
  }
  for (const [server, image] of [
    [undefined, "alpine:latest"],
    ["registry.example.com", "registry.example.com/team/app:latest"],
  ]) {
    assert.ok(await lookUp(server, image), image);
  }
});

await it("docker getImage returns inspect data from the daemon client", async () => {
  const inspectData = {
    Id: "sha256:hello-world",
    RepoTags: ["hello-world:latest"],
  };
  const { dockerModule, dockerClient } = await loadDockerModule({
    clientResponse: inspectData,
  });
  const imageData = await dockerModule.getImage("hello-world:latest");
  assert.deepStrictEqual(imageData, inspectData);
  sinon.assert.calledWith(
    dockerClient,
    "images/hello-world:latest/json",
    sinon.match.has("method", "GET"),
  );
});

await it("docker getImage falls back to the daemon client when cli inspect fails", async () => {
  const originalDockerUseCli = process.env.DOCKER_USE_CLI;
  process.env.DOCKER_USE_CLI = "1";
  try {
    const inspectData = {
      Id: "sha256:hello-world",
      RepoTags: ["hello-world:latest"],
    };
    const { dockerModule, dockerClient } = await loadDockerModule({
      clientResponse: inspectData,
    });
    const imageData = await dockerModule.getImage("hello-world:latest");
    assert.deepStrictEqual(imageData, inspectData);
    sinon.assert.calledWith(
      dockerClient,
      "images/hello-world:latest/json",
      sinon.match.has("method", "GET"),
    );
  } finally {
    if (originalDockerUseCli === undefined) {
      delete process.env.DOCKER_USE_CLI;
    } else {
      process.env.DOCKER_USE_CLI = originalDockerUseCli;
    }
  }
});

await it("docker getImage uses nerdctl when DOCKER_CMD is configured", async () => {
  const originalDockerCmd = process.env.DOCKER_CMD;
  const originalDockerUseCli = process.env.DOCKER_USE_CLI;
  process.env.DOCKER_CMD = "nerdctl";
  delete process.env.DOCKER_USE_CLI;
  try {
    const inspectData = {
      Id: "sha256:hello-world",
      RepoTags: ["hello-world:latest"],
    };
    const safeSpawnSync = sinon.stub();
    safeSpawnSync.returns({
      status: 0,
      stdout: JSON.stringify([inspectData]),
      stderr: "",
    });
    const { dockerModule, utilsStub } = await loadDockerModule({
      clientResponse: inspectData,
      utilsOverrides: {
        safeSpawnSync,
      },
    });
    const imageData = await dockerModule.getImage("hello-world:latest");
    assert.deepStrictEqual(imageData, inspectData);
    // The local image is answered by inspecting the reference itself, so no
    // listing and no pull run.
    sinon.assert.calledOnceWithExactly(safeSpawnSync, "nerdctl", [
      "image",
      "inspect",
      "hello-world:latest",
    ]);
    sinon.assert.notCalled(utilsStub.safeMkdirSync);
  } finally {
    if (originalDockerCmd === undefined) {
      delete process.env.DOCKER_CMD;
    } else {
      process.env.DOCKER_CMD = originalDockerCmd;
    }
    if (originalDockerUseCli === undefined) {
      delete process.env.DOCKER_USE_CLI;
    } else {
      process.env.DOCKER_USE_CLI = originalDockerUseCli;
    }
  }
});

// wslc (WSL Containers, GA with WSL 3.x) is a docker-compatible container CLI
// that ships with WSL. cdxgen selects it on Windows when the docker CLI is
// missing so `cdxgen -t oci <image>` works on WSL-only hosts.
const wslcInspectData = {
  Id: "sha256:abcdef0123456789",
  RepoTags: ["alpine:latest"],
  RepoDigests: ["alpine@sha256:0123456789abcdef"],
  Config: {
    Env: ["PATH=/usr/local/sbin:/usr/local/bin"],
    WorkingDir: "/",
  },
};

const WSLC_SESSION_HINT = "wslc container session could not start";
const WSLC_ALTERNATIVE_HINT = "Set the environment variable DOCKER_CMD=wslc";
const DOCKER_MISSING = {
  status: 127,
  stdout: "",
  stderr: "",
  error: { code: "ENOENT" },
};
const WSLC_VERSION = { status: 0, stdout: "wslc 3.0.1.0\r\n", stderr: "" };
const HCS_FAILURE = {
  status: 1,
  stdout: "",
  stderr:
    "WSL2 is unable to start since virtualization is not enabled on this machine.\nError code: HCS_E_HYPERV_NOT_INSTALLED\n",
};

/**
 * Build a safeSpawnSync stub that answers by command line rather than call
 * order, so the tests stay valid when the probe sequence changes. Unlisted
 * commands fail like a missing binary.
 */
const fakeContainerCli = (responses) =>
  sinon.stub().callsFake((cmd, args = []) => {
    const cmdLine = [cmd, ...args].join(" ");
    const match = Object.keys(responses)
      .filter(
        (prefix) => cmdLine === prefix || cmdLine.startsWith(`${prefix} `),
      )
      .sort((a, b) => b.length - a.length)[0];
    return match ? responses[match] : DOCKER_MISSING;
  });

/**
 * Run a test with the container CLI environment variables cleared (or set as
 * given), restoring the caller's values afterwards. A developer or CI shell
 * with DOCKER_CMD set would otherwise change which CLI gets selected.
 */
const withContainerCliEnv = async (env, fn) => {
  const names = ["DOCKER_CMD", "DOCKER_USE_CLI", "DOCKER_HOST"];
  const saved = Object.fromEntries(
    names.map((name) => [name, process.env[name]]),
  );
  for (const name of names) {
    if (env[name] === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = env[name];
    }
  }
  try {
    return await fn();
  } finally {
    for (const name of names) {
      if (saved[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = saved[name];
      }
    }
  }
};

const loggedLines = (consoleLogStub) =>
  consoleLogStub.getCalls().map((call) => call.args.join(" "));

const countLogged = (consoleLogStub, text) =>
  loggedLines(consoleLogStub).filter((line) => line.includes(text)).length;

/**
 * Load docker.js with every daemon endpoint unreachable, so getImage exhausts
 * its daemon fallback exactly like a host without a running Docker or Podman.
 */
const loadDockerModuleWithoutDaemon = async (options) => {
  const loaded = await loadDockerModule(options);
  loaded.dockerClient.rejects(new Error("connect ENOENT"));
  return loaded;
};

/**
 * Capture console output for a test. The daemon fallback warns about Docker
 * Desktop on every miss, which would otherwise clutter the test log.
 */
const withCapturedConsole = async (fn) => {
  const consoleLogStub = sinon.stub(console, "log");
  const consoleWarnStub = sinon.stub(console, "warn");
  try {
    return await fn(consoleLogStub);
  } finally {
    consoleLogStub.restore();
    consoleWarnStub.restore();
  }
};

await it("docker getContainerCliCmd prefers wslc on Windows when docker is missing", async () => {
  await withContainerCliEnv({}, async () => {
    const safeSpawnSync = fakeContainerCli({ "wslc version": WSLC_VERSION });
    const { dockerModule, utilsStub } = await loadDockerModule({
      osOverrides: { platform: () => "win32" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.strictEqual(dockerModule.getContainerCliCmd(), "wslc");
    assert.strictEqual(dockerModule.getContainerCliCmd(), "wslc");
    sinon.assert.calledWithExactly(safeSpawnSync, "docker", ["--version"]);
    sinon.assert.calledWithExactly(safeSpawnSync, "wslc", ["version"]);
    // Both probes are cached for the process.
    sinon.assert.calledTwice(safeSpawnSync);
    // The selection is recorded once in the activity log, not per call.
    sinon.assert.calledOnceWithMatch(
      utilsStub.recordDecisionActivity,
      "container-cli:wslc",
      {
        metadata: {
          decisionType: "container-cli-selection",
          selectedCli: "wslc",
        },
      },
    );
  });
});

await it("docker getContainerCliCmd keeps docker when both CLIs are installed", async () => {
  await withContainerCliEnv({}, async () => {
    const safeSpawnSync = fakeContainerCli({
      "docker --version": {
        status: 0,
        stdout: "Docker version 27.0.1\n",
        stderr: "",
      },
      "wslc version": WSLC_VERSION,
    });
    const { dockerModule, utilsStub } = await loadDockerModule({
      osOverrides: { platform: () => "win32" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.strictEqual(dockerModule.getContainerCliCmd(), "docker");
    sinon.assert.calledOnceWithExactly(safeSpawnSync, "docker", ["--version"]);
    sinon.assert.notCalled(utilsStub.recordDecisionActivity);
  });
});

await it("docker getContainerCliCmd keeps docker on Windows when neither CLI is installed", async () => {
  await withContainerCliEnv({}, async () => {
    const safeSpawnSync = fakeContainerCli({});
    const { dockerModule } = await loadDockerModule({
      osOverrides: { platform: () => "win32" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.strictEqual(dockerModule.getContainerCliCmd(), "docker");
    sinon.assert.calledWithExactly(safeSpawnSync, "wslc", ["version"]);
  });
});

await it("docker getContainerCliCmd never selects wslc outside Windows", async () => {
  await withContainerCliEnv({}, async () => {
    const safeSpawnSync = fakeContainerCli({ "wslc version": WSLC_VERSION });
    const { dockerModule } = await loadDockerModule({
      osOverrides: { platform: () => "darwin" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.strictEqual(dockerModule.getContainerCliCmd(), "docker");
    for (const call of safeSpawnSync.getCalls()) {
      assert.notEqual(call.args[0], "wslc");
      assert.notEqual(call.args[0], "docker");
    }
  });
});

await it("docker getContainerCliCmd honours an explicit DOCKER_CMD override", async () => {
  await withContainerCliEnv({ DOCKER_CMD: "wslc" }, async () => {
    const safeSpawnSync = sinon.stub();
    const { dockerModule } = await loadDockerModule({
      osOverrides: { platform: () => "linux" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.strictEqual(dockerModule.getContainerCliCmd(), "wslc");
    sinon.assert.notCalled(safeSpawnSync);
  });
});

await it("docker getImage and exportImage pass only image references to the CLI or daemon", async () => {
  const notReferences = [
    // An option where the image argument goes: docker save -o <tar> -o<file>
    "-o/tmp/owned:latest",
    "--platform=linux/amd64 alpine:latest",
    // The CLI receives the string as is, so a reference that is valid only
    // once trimmed is not one.
    " alpine:latest",
    "alpine:latest\n",
    "../images/app:latest",
    "file:///etc/passwd:latest",
  ];
  // The CLI path (DOCKER_CMD) and the daemon path (Linux default).
  for (const env of [{ DOCKER_CMD: "docker" }, {}]) {
    await withContainerCliEnv(env, async () => {
      const safeSpawnSync = sinon
        .stub()
        .returns({ status: 0, stdout: "", stderr: "" });
      const { dockerModule, dockerClient } = await loadDockerModule({
        osOverrides: { platform: () => "linux" },
        utilsOverrides: { safeSpawnSync },
      });
      await withCapturedConsole(async (consoleLogStub) => {
        for (const name of notReferences) {
          assert.strictEqual(await dockerModule.getImage(name), undefined);
          assert.strictEqual(
            await dockerModule.exportImage(name, {}),
            undefined,
          );
        }
        assert.strictEqual(
          countLogged(
            consoleLogStub,
            "is not a valid container image reference",
          ),
          notReferences.length * 2,
        );
      });
      for (const call of safeSpawnSync.getCalls()) {
        assert.ok(
          !["image", "images", "inspect", "pull", "save"].includes(
            call.args[1]?.[0],
          ),
          `unexpected ${call.args[0]} ${call.args[1]?.join(" ")}`,
        );
      }
      sinon.assert.notCalled(dockerClient);
    });
  }
});

await it("docker getImage keeps the docker.io prefix when the rest names a registry", async () => {
  await withContainerCliEnv({}, async () => {
    const pulledNames = async (fullImageName) => {
      const { dockerModule, dockerClient } = await loadDockerModule({
        osOverrides: { platform: () => "linux" },
      });
      // A daemon without the image that cannot pull it from Docker Hub.
      dockerClient.callsFake((path) =>
        path === "_ping"
          ? Promise.resolve("OK")
          : Promise.reject(new Error("HTTP 404")),
      );
      await withCapturedConsole(async () => {
        assert.strictEqual(
          await dockerModule.getImage(fullImageName),
          undefined,
        );
      });
      return dockerClient
        .getCalls()
        .map((call) => call.args[0])
        .filter((path) => path.startsWith("images/create?fromImage="))
        .map((path) => path.slice("images/create?fromImage=".length));
    };
    // Without docker.io/ these would be images on another registry.
    for (const fullImageName of [
      "docker.io/registry.attacker.example/helper:1",
      "docker.io/10.0.0.5/helper:1",
      "docker.io/localhost/helper:1",
    ]) {
      assert.deepStrictEqual(await pulledNames(fullImageName), [
        fullImageName,
        fullImageName,
      ]);
    }
    // A Docker Hub name is still retried in its short form.
    assert.deepStrictEqual(await pulledNames("docker.io/library/alpine:3.20"), [
      "docker.io/library/alpine:3.20",
      "library/alpine:3.20",
    ]);
  });
});

await it("docker getImage pulls and inspects via wslc on Windows", async () => {
  await withContainerCliEnv({}, async () => {
    // A stateful double: the store starts empty, and a pull makes the
    // inspect of that reference answer with the image data.
    const pulled = new Set();
    const safeSpawnSync = sinon.stub().callsFake((cmd, args = []) => {
      if (cmd === "wslc" && args[0] === "version") {
        return WSLC_VERSION;
      }
      if (cmd !== "wslc") {
        return DOCKER_MISSING;
      }
      if (args[0] === "pull") {
        pulled.add(args[1]);
        return { status: 0, stdout: "", stderr: "" };
      }
      if (args[0] === "image" && args[1] === "inspect") {
        return pulled.has(args[2])
          ? { status: 0, stdout: JSON.stringify([wslcInspectData]), stderr: "" }
          : {
              status: 1,
              stdout: "",
              stderr: "Error: No such image: alpine:latest\n",
            };
      }
      return DOCKER_MISSING;
    });
    const { dockerModule, dockerClient } = await loadDockerModule({
      osOverrides: { platform: () => "win32" },
      utilsOverrides: { safeSpawnSync },
    });
    const imageData = await dockerModule.getImage("alpine:latest");
    assert.deepStrictEqual(imageData, wslcInspectData);
    sinon.assert.calledWithExactly(safeSpawnSync, "wslc", [
      "pull",
      "alpine:latest",
    ]);
    // A successful CLI inspect never falls through to the daemon client.
    sinon.assert.notCalled(dockerClient);
  });
});

await it("docker getImage reuses an image already in the wslc store", async () => {
  await withContainerCliEnv({}, async () => {
    const safeSpawnSync = fakeContainerCli({
      "wslc version": WSLC_VERSION,
      "wslc image inspect alpine:3.20": {
        status: 0,
        stdout: JSON.stringify([wslcInspectData]),
        stderr: "",
      },
    });
    const { dockerModule } = await loadDockerModule({
      osOverrides: { platform: () => "win32" },
      utilsOverrides: { safeSpawnSync },
    });
    assert.deepStrictEqual(
      await dockerModule.getImage("alpine:3.20"),
      wslcInspectData,
    );
    // The reference itself answered, so no pull and no listing ran. The
    // wslc selection probes (docker --version, wslc version) are the only
    // other calls.
    sinon.assert.calledWithExactly(safeSpawnSync, "wslc", [
      "image",
      "inspect",
      "alpine:3.20",
    ]);
    for (const call of safeSpawnSync.getCalls()) {
      assert.notEqual(call.args[1]?.[0], "pull");
    }
  });
});

await it("docker getImage explains wslc session startup failures once", async () => {
  await withContainerCliEnv({}, async () => {
    await withCapturedConsole(async (consoleLogStub) => {
      const safeSpawnSync = fakeContainerCli({
        "wslc version": WSLC_VERSION,
        "wslc image inspect": HCS_FAILURE,
        "wslc pull": HCS_FAILURE,
      });
      const { dockerModule } = await loadDockerModuleWithoutDaemon({
        osOverrides: { platform: () => "win32" },
        utilsOverrides: { safeSpawnSync },
      });
      // A compose file or Kubernetes manifest exports several images in one
      // process; the hint must not repeat for each of them.
      await dockerModule.getImage("alpine:latest");
      await dockerModule.getImage("busybox:latest");
      assert.strictEqual(countLogged(consoleLogStub, WSLC_SESSION_HINT), 1);
      assert.ok(
        loggedLines(consoleLogStub).some((line) =>
          line.includes("Try manually pulling this image using wslc pull"),
        ),
      );
      // wslc was auto-selected, so the docker alternative hint never applies.
      assert.strictEqual(countLogged(consoleLogStub, WSLC_ALTERNATIVE_HINT), 0);
    });
  });
});

await it("docker getImage does not fall back to a Docker daemon for wslc", async () => {
  await withContainerCliEnv({ DOCKER_CMD: "wslc" }, async () => {
    await withCapturedConsole(async (consoleLogStub) => {
      const safeSpawnSync = fakeContainerCli({
        "wslc image inspect": { status: 0, stdout: "", stderr: "" },
        "wslc pull": HCS_FAILURE,
      });
      // A reachable daemon that knows the image: exportImage would still save
      // through wslc, so its inspect data must not be used.
      const { dockerModule, dockerClient } = await loadDockerModule({
        osOverrides: { platform: () => "win32" },
        utilsOverrides: { safeSpawnSync },
      });
      assert.strictEqual(
        await dockerModule.getImage("alpine:latest"),
        undefined,
      );
      assert.strictEqual(
        await dockerModule.exportImage("alpine:latest", {}),
        undefined,
      );
      sinon.assert.notCalled(dockerClient);
      assert.strictEqual(
        countLogged(
          consoleLogStub,
          "Try manually pulling this image using wslc pull alpine:latest",
        ),
        2,
      );
      for (const call of safeSpawnSync.getCalls()) {
        assert.notEqual(call.args[1]?.[0], "save");
      }
    });
  });
});

await it("docker getImage shows wslc pull errors instead of docker hints", async () => {
  for (const pullError of [
    "Error response from daemon: manifest for nosuch/image:latest not found: manifest unknown: manifest unknown\n",
    // wslc runs Docker Engine inside its VM, so errors can name that daemon.
    "Error: docker daemon is not running inside the wslc session\n",
  ]) {
    await withContainerCliEnv({}, async () => {
      await withCapturedConsole(async (consoleLogStub) => {
        const safeSpawnSync = fakeContainerCli({
          "wslc version": WSLC_VERSION,
          "wslc image inspect": {
            status: 1,
            stdout: "",
            stderr: "Error: No such image: nosuch/image:latest\n",
          },
          "wslc pull": { status: 1, stdout: "", stderr: pullError },
        });
        const { dockerModule } = await loadDockerModuleWithoutDaemon({
          osOverrides: { platform: () => "win32" },
          utilsOverrides: { safeSpawnSync },
        });
        await dockerModule.getImage("nosuch/image:latest");
        const lines = loggedLines(consoleLogStub);
        assert.ok(lines.includes(pullError));
        assert.ok(
          !lines.some(
            (line) =>
              line.includes("to use an alternative command such as nerdctl") ||
              line.includes("Ensure Docker for Desktop is running"),
          ),
        );
        assert.strictEqual(countLogged(consoleLogStub, WSLC_SESSION_HINT), 0);
      });
    });
  }
});

await it("docker getImage recognises wslc configured by path", async () => {
  await withContainerCliEnv(
    { DOCKER_CMD: "C:\\Program Files\\WSL\\wslc.exe" },
    async () => {
      await withCapturedConsole(async (consoleLogStub) => {
        const safeSpawnSync = fakeContainerCli({
          "C:\\Program Files\\WSL\\wslc.exe images": HCS_FAILURE,
          "C:\\Program Files\\WSL\\wslc.exe pull": HCS_FAILURE,
          "C:\\Program Files\\WSL\\wslc.exe inspect": HCS_FAILURE,
        });
        const { dockerModule } = await loadDockerModuleWithoutDaemon({
          osOverrides: { platform: () => "win32" },
          utilsOverrides: { safeSpawnSync },
        });
        await dockerModule.getImage("alpine:latest");
        assert.strictEqual(countLogged(consoleLogStub, WSLC_SESSION_HINT), 1);
      });
    },
  );
});

await it("docker getImage points at wslc when the docker CLI cannot provide the image", async () => {
  await withContainerCliEnv({}, async () => {
    await withCapturedConsole(async (consoleLogStub) => {
      // GitHub's windows runners ship a docker CLI bound to a Windows
      // containers daemon, which cannot pull Linux images.
      const safeSpawnSync = fakeContainerCli({
        "docker --version": {
          status: 0,
          stdout: "Docker version 27.5.1, build 9f9e405\n",
          stderr: "",
        },
        "docker images": { status: 0, stdout: "", stderr: "" },
        "docker pull": {
          status: 1,
          stdout: "",
          stderr:
            "no matching manifest for windows(10.0.26100)/amd64 in the manifest list entries\n",
        },
        "docker inspect": {
          status: 1,
          stdout: "",
          stderr: "Error: No such object: alpine:3.20\n",
        },
        "wslc version": WSLC_VERSION,
      });
      const { dockerModule } = await loadDockerModuleWithoutDaemon({
        osOverrides: { platform: () => "win32" },
        utilsOverrides: { safeSpawnSync },
      });
      await dockerModule.getImage("alpine:3.20");
      await dockerModule.getImage("busybox:latest");
      assert.strictEqual(countLogged(consoleLogStub, WSLC_ALTERNATIVE_HINT), 1);
      // cdxgen suggests wslc but never switches image stores on its own.
      for (const call of safeSpawnSync.getCalls()) {
        if (call.args[0] === "wslc") {
          assert.deepStrictEqual(call.args[1], ["version"]);
        }
      }
      assert.ok(
        loggedLines(consoleLogStub).some((line) =>
          line.includes("Try manually pulling this image using docker pull"),
        ),
      );
    });
  });
});

await it("docker getImage skips the wslc hint when docker is chosen explicitly or wslc is absent", async () => {
  const dockerFailures = {
    "docker --version": {
      status: 0,
      stdout: "Docker version 27\n",
      stderr: "",
    },
    "docker images": { status: 1, stdout: "", stderr: "" },
    "docker pull": { status: 1, stdout: "", stderr: "daemon error\n" },
    "docker inspect": { status: 1, stdout: "", stderr: "daemon error\n" },
  };
  for (const { env, responses } of [
    {
      env: { DOCKER_CMD: "docker" },
      responses: { ...dockerFailures, "wslc version": WSLC_VERSION },
    },
    { env: {}, responses: dockerFailures },
  ]) {
    await withContainerCliEnv(env, async () => {
      await withCapturedConsole(async (consoleLogStub) => {
        const { dockerModule } = await loadDockerModuleWithoutDaemon({
          osOverrides: { platform: () => "win32" },
          utilsOverrides: { safeSpawnSync: fakeContainerCli(responses) },
        });
        await dockerModule.getImage("alpine:3.20");
        assert.strictEqual(
          countLogged(consoleLogStub, WSLC_ALTERNATIVE_HINT),
          0,
        );
      });
    });
  }
});

await it("docker getImage names docker in the manual pull hint when no CLI was used", async () => {
  await withContainerCliEnv({}, async () => {
    await withCapturedConsole(async (consoleLogStub) => {
      const safeSpawnSync = sinon.stub().returns({ status: 1 });
      const { dockerModule } = await loadDockerModuleWithoutDaemon({
        osOverrides: { platform: () => "linux" },
        utilsOverrides: { safeSpawnSync },
      });
      await dockerModule.getImage("alpine:3.20");
      assert.ok(
        loggedLines(consoleLogStub).some((line) =>
          line.includes("Try manually pulling this image using docker pull"),
        ),
      );
      sinon.assert.notCalled(safeSpawnSync);
    });
  });
});

await it("docker exportImage explains wslc session startup failures on save", async () => {
  await withContainerCliEnv({}, async () => {
    await withCapturedConsole(async (consoleLogStub) => {
      const safeSpawnSync = fakeContainerCli({
        "wslc version": WSLC_VERSION,
        // The local store already has alpine:latest, so no pull happens.
        "wslc image inspect alpine:latest": {
          status: 0,
          stdout: JSON.stringify([wslcInspectData]),
          stderr: "",
        },
        // wslc save fails because the WSL container session cannot start.
        "wslc save": {
          status: 1,
          stdout: "",
          stderr: "Error code: HCS_E_HYPERV_NOT_INSTALLED\n",
        },
      });
      const { dockerModule } = await loadDockerModuleWithoutDaemon({
        osOverrides: { platform: () => "win32" },
        utilsOverrides: { safeSpawnSync },
      });
      const result = await dockerModule.exportImage("alpine:latest", {});
      // exportImage keeps the inspect data collected so far and skips layer
      // extraction when the save fails.
      assert.deepStrictEqual(result, wslcInspectData);
      sinon.assert.calledWithMatch(safeSpawnSync, "wslc", [
        "save",
        "-o",
        sinon.match.string,
        "alpine:latest",
      ]);
      assert.strictEqual(countLogged(consoleLogStub, WSLC_SESSION_HINT), 1);
    });
  });
});

await it("docker getConnection reports blocked network activity in dry-run mode", async () => {
  const recordActivity = sinon.stub();
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      isDryRun: true,
      recordActivity,
    },
  });
  const conn = await dockerModule.getConnection({}, "docker.io");
  assert.strictEqual(conn, undefined);
  sinon.assert.calledWithMatch(recordActivity, {
    kind: "network",
    status: "blocked",
    target: "docker.io",
  });
});

await it("docker getConnection skips dry-run tracing on containerd runtimes", async () => {
  const recordActivity = sinon.stub();
  const recordSensitiveFileRead = sinon.stub();
  await withEnv(
    {
      CONTAINERD_ADDRESS: "/run/containerd/containerd.sock",
    },
    async () => {
      const { dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(authConfigData("docker.io")),
        },
        utilsOverrides: {
          isDryRun: true,
          recordActivity,
          recordSensitiveFileRead,
          safeExistsSync: dockerConfigExistsStub(),
        },
      });
      const conn = await dockerModule.getConnection({}, "docker.io");
      assert.strictEqual(conn, undefined);
    },
  );
  sinon.assert.notCalled(recordActivity);
  sinon.assert.notCalled(recordSensitiveFileRead);
});

await it("docker getConnection traces docker credential file reads in dry-run mode", async () => {
  const recordActivity = sinon.stub();
  const recordSensitiveFileRead = sinon.stub();
  await withDockerConfig(async () => {
    const { dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(authConfigData("docker.io")),
      },
      utilsOverrides: {
        isDryRun: true,
        recordActivity,
        recordSensitiveFileRead,
        safeExistsSync: dockerConfigExistsStub(),
      },
    });
    await dockerModule.getConnection({}, "docker.io");
  });
  sinon.assert.calledWithMatch(recordSensitiveFileRead, sinon.match.string, {
    label: "Docker credential file",
  });
  sinon.assert.calledWithMatch(recordActivity, {
    kind: "network",
    status: "blocked",
    target: "docker.io",
  });
});

await it("docker makeRequest does not trace docker credential file reads when the read fails", async () => {
  const recordSensitiveFileRead = sinon.stub();
  await withEnv(
    {
      DOCKER_AUTH_CONFIG: undefined,
      DOCKER_EMAIL: undefined,
      DOCKER_PASSWORD: undefined,
      DOCKER_USER: undefined,
    },
    async () => {
      await withDockerConfig(async () => {
        const { dockerModule } = await loadDockerModule({
          fsOverrides: {
            readFileSync: sinon.stub().throws(new Error("read failed")),
          },
          utilsOverrides: {
            recordSensitiveFileRead,
            safeExistsSync: dockerConfigExistsStub(),
          },
        });
        await assert.rejects(() =>
          dockerModule.makeRequest(
            "images/create?fromImage=docker.io/library/alpine:latest",
            "POST",
            "docker.io/library/alpine:latest",
          ),
        );
      });
    },
  );
  sinon.assert.notCalled(recordSensitiveFileRead);
});

await it("docker getConnection does not trace TLS client files when reading them fails", async () => {
  const recordSensitiveFileRead = sinon.stub();
  await withEnv(
    {
      DOCKER_AUTH_CONFIG: undefined,
      DOCKER_CERT_PATH: "/tmp/docker-certs",
      DOCKER_EMAIL: undefined,
      DOCKER_HOST: "tcp://docker.example.test:2376",
      DOCKER_PASSWORD: undefined,
      DOCKER_USER: undefined,
    },
    async () => {
      const { dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon
            .stub()
            .onFirstCall()
            .throws(new Error("cert read failed")),
        },
        utilsOverrides: {
          recordSensitiveFileRead,
        },
      });
      await assert.rejects(() => dockerModule.getConnection({}, "docker.io"));
    },
  );
  sinon.assert.notCalled(recordSensitiveFileRead);
});

await it("docker makeRequest does not trace TLS client files when reading them fails", async () => {
  const recordSensitiveFileRead = sinon.stub();
  await withEnv(
    {
      DOCKER_AUTH_CONFIG: undefined,
      DOCKER_CERT_PATH: "/tmp/docker-certs",
      DOCKER_EMAIL: undefined,
      DOCKER_HOST: "tcp://docker.example.test:2376",
      DOCKER_PASSWORD: undefined,
      DOCKER_USER: undefined,
    },
    async () => {
      const { dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon
            .stub()
            .onFirstCall()
            .throws(new Error("cert read failed")),
        },
        utilsOverrides: {
          recordSensitiveFileRead,
        },
      });
      await assert.rejects(() =>
        dockerModule.makeRequest(
          "images/create?fromImage=docker.io/library/alpine:latest",
          "POST",
          "docker.io/library/alpine:latest",
        ),
      );
    },
  );
  sinon.assert.notCalled(recordSensitiveFileRead);
});

await it("docker getConnection records which credential source was selected", async () => {
  const recordDecisionActivity = sinon.stub();
  await withDockerConfig(async () => {
    const { dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(authConfigData("docker.io")),
      },
      utilsOverrides: {
        isDryRun: true,
        recordDecisionActivity,
        safeExistsSync: dockerConfigExistsStub(),
      },
    });
    await dockerModule.getConnection({}, "docker.io");
  });
  sinon.assert.calledWithMatch(
    recordDecisionActivity,
    "docker-auth:docker.io",
    {
      metadata: sinon.match({
        decisionType: "credential-source-selection",
        selectedSource: "docker-config-auth",
      }),
    },
  );
});

await it("docker getConnection traces credential helper resolution in dry-run mode", async () => {
  const safeSpawnSync = sinon.stub().returns({
    status: 1,
    stdout: "",
    stderr: "",
  });
  await withDockerConfig(async () => {
    const { dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(credHelperConfigData("docker.io")),
      },
      utilsOverrides: {
        isDryRun: true,
        safeExistsSync: dockerConfigExistsStub(),
        safeSpawnSync,
      },
    });
    await dockerModule.getConnection({}, "docker.io");
  });
  sinon.assert.calledWithExactly(
    safeSpawnSync,
    credHelperExe("osxkeychain"),
    ["get"],
    {
      input: "docker.io",
    },
  );
});

await it("docker extractTar reports a blocked untar activity in dry-run mode", async () => {
  const safeExtractArchive = sinon.stub().resolves(false);
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      safeExtractArchive,
    },
  });
  const result = await dockerModule.extractTar(
    "/tmp/image.tar",
    "/tmp/out",
    {},
  );
  assert.strictEqual(result, false);
  sinon.assert.calledWithMatch(
    safeExtractArchive,
    "/tmp/image.tar",
    "/tmp/out",
    sinon.match.func,
    "untar",
    {
      blockedReason:
        "Dry run mode blocks untar and layer extraction operations because they create files on disk.",
      metadata: {
        archiveFormat: "tar",
      },
    },
  );
});

await it("docker extractTar delegates successful untar tracing to safeExtractArchive", async () => {
  const safeExtractArchive = sinon.stub().resolves(true);
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      safeExtractArchive,
    },
  });
  const result = await dockerModule.extractTar(
    "/tmp/image.tar",
    "/tmp/out",
    {},
  );
  assert.strictEqual(result, true);
  sinon.assert.calledOnce(safeExtractArchive);
});

await it("docker extractTar preserves failure handling after safeExtractArchive rejects", async () => {
  const extractionError = new Error("permission denied");
  extractionError.code = "EACCES";
  const safeExtractArchive = sinon.stub().rejects(extractionError);
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      safeExtractArchive,
    },
  });
  const result = await dockerModule.extractTar(
    "/tmp/image.tar",
    "/tmp/out",
    {},
  );
  assert.strictEqual(result, false);
  sinon.assert.calledOnce(safeExtractArchive);
});

await it("docker exportImage reports a blocked container activity in dry-run mode", async () => {
  const recordActivity = sinon.stub();
  const recordSensitiveFileRead = sinon.stub();
  await withDockerConfig(async () => {
    const { dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(authConfigData("docker.io")),
      },
      utilsOverrides: {
        isDryRun: true,
        recordActivity,
        recordSensitiveFileRead,
        safeExistsSync: dockerConfigExistsStub(),
      },
    });
    const result = await dockerModule.exportImage("alpine:3.20", {});
    assert.strictEqual(result, undefined);
  });
  sinon.assert.calledWithMatch(recordSensitiveFileRead, sinon.match.string, {
    label: "Docker credential file",
  });
  sinon.assert.calledWithMatch(recordActivity, {
    kind: "container",
    status: "blocked",
    target: "alpine:3.20",
  });
});

await it("docker exportImage preserves scoped registry refs for dry-run auth tracing", async () => {
  const recordDecisionActivity = sinon.stub();
  await withDockerConfig(async () => {
    const { dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon
          .stub()
          .returns(authConfigData("registry.example.com/team")),
      },
      utilsOverrides: {
        isDryRun: true,
        recordDecisionActivity,
        safeExistsSync: dockerConfigExistsStub(),
      },
    });
    const result = await dockerModule.exportImage(
      "registry.example.com/team/app:latest",
      {},
    );
    assert.strictEqual(result, undefined);
  });
  sinon.assert.calledWithMatch(
    recordDecisionActivity,
    "docker-auth:registry.example.com/team/app",
    {
      metadata: sinon.match({
        selectedSource: "docker-config-auth",
      }),
    },
  );
});

await it("docker exportImage skips dry-run tracing for local paths", async () => {
  const recordActivity = sinon.stub();
  const recordSensitiveFileRead = sinon.stub();
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      isDryRun: true,
      recordActivity,
      recordSensitiveFileRead,
      safeExistsSync: sinon.stub().returns(true),
    },
  });
  const result = await dockerModule.exportImage("/tmp/image.tar", {});
  assert.strictEqual(result, undefined);
  sinon.assert.notCalled(recordActivity);
  sinon.assert.notCalled(recordSensitiveFileRead);
});

await it("docker exportImage ignores local directories", async () => {
  const imageData = await exportImage(".");
  assert.strictEqual(imageData, undefined);
});

await it("docker makeRequest prefers DOCKER_AUTH_CONFIG over config.json entries for the registry in DOCKER_SERVER_ADDRESS", async () => {
  await withDockerConfig(async () => {
    await withEnv(
      {
        DOCKER_AUTH_CONFIG: "opaque-global-auth-token",
        DOCKER_SERVER_ADDRESS: "registry.example.com",
      },
      async () => {
        const safeSpawnSync = sinon.stub().returns({
          status: 0,
          stdout: JSON.stringify({
            username: "helper-user",
            Secret: "helper-pass",
          }),
          stderr: "",
        });
        const { dockerClient, dockerModule } = await loadDockerModule({
          fsOverrides: {
            readFileSync: sinon.stub().returns(
              JSON.stringify({
                auths: {
                  "registry.example.com": {
                    auth: Buffer.from("trusted-user:trusted-pass").toString(
                      "base64",
                    ),
                  },
                },
                credHelpers: {
                  "registry.example.com": "osxkeychain",
                },
              }),
            ),
          },
          utilsOverrides: {
            safeExistsSync: dockerConfigExistsStub(),
            safeSpawnSync,
          },
        });

        await dockerModule.makeRequest(
          "images/create?fromImage=registry.example.com/team/app:latest",
          "POST",
          "registry.example.com/team/app",
        );

        const requestOptions = dockerClient.lastCall.args[1];
        assert.strictEqual(
          requestOptions.headers["X-Registry-Auth"],
          "opaque-global-auth-token",
        );
        sinon.assert.notCalled(safeSpawnSync);
      },
    );
  });
});

await it("docker makeRequest prefers DOCKER_USER credentials over matching config.json entries", async () => {
  await withDockerConfig(async () => {
    await withEnv(
      {
        DOCKER_USER: "env-user",
        DOCKER_PASSWORD: "env-pass",
        DOCKER_EMAIL: "env@example.com",
        DOCKER_SERVER_ADDRESS: "registry.example.com",
      },
      async () => {
        const { dockerClient, dockerModule } = await loadDockerModule({
          fsOverrides: {
            readFileSync: sinon.stub().returns(
              JSON.stringify({
                auths: {
                  "registry.example.com": {
                    auth: Buffer.from("trusted-user:trusted-pass").toString(
                      "base64",
                    ),
                  },
                },
              }),
            ),
          },
          utilsOverrides: {
            safeExistsSync: dockerConfigExistsStub(),
          },
        });

        await dockerModule.makeRequest(
          "images/create?fromImage=registry.example.com/team/app:latest",
          "POST",
          "registry.example.com/team/app",
        );

        const registryAuthHeader =
          dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
        assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
          username: "env-user",
          password: "env-pass",
          email: "env@example.com",
          serveraddress: "registry.example.com",
        });
      },
    );
  });
});

await it("docker makeRequest applies DOCKER_USER credentials to DOCKER_SERVER_ADDRESS when config.json names only other registries", async () => {
  await withDockerConfig(async () => {
    await withEnv(
      {
        DOCKER_USER: "env-user",
        DOCKER_PASSWORD: "env-pass",
        DOCKER_EMAIL: "env@example.com",
        DOCKER_SERVER_ADDRESS: "registry.example.com",
      },
      async () => {
        const safeSpawnSync = sinon.stub().returns({
          status: 0,
          stdout: JSON.stringify({
            username: "helper-user",
            Secret: "helper-pass",
          }),
          stderr: "",
        });
        const { dockerClient, dockerModule } = await loadDockerModule({
          fsOverrides: {
            readFileSync: sinon.stub().returns(
              JSON.stringify({
                auths: {
                  "other-registry.example.com": {
                    auth: Buffer.from("trusted-user:trusted-pass").toString(
                      "base64",
                    ),
                  },
                },
                credHelpers: {
                  "other-registry.example.com": "osxkeychain",
                },
              }),
            ),
          },
          utilsOverrides: {
            safeExistsSync: dockerConfigExistsStub(),
            safeSpawnSync,
          },
        });

        await dockerModule.makeRequest(
          "images/create?fromImage=registry.example.com/team/app:latest",
          "POST",
          "registry.example.com/team/app",
        );

        const registryAuthHeader =
          dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
        assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
          username: "env-user",
          password: "env-pass",
          email: "env@example.com",
          serveraddress: "registry.example.com",
        });
        sinon.assert.notCalled(safeSpawnSync);
      },
    );
  });
});

const ENV_LOGIN_SECRET = "env-pass-4711";

const encodeAuthConfig = (payload) =>
  Buffer.from(JSON.stringify(payload)).toString("base64url");

// Runs one pull for each image with the given login environment. Returns the
// X-Registry-Auth header of every pull, the warnings and the mocked utilities.
async function pullWithEnv(env, images, { config, forRegistry = "" } = {}) {
  const headers = [];
  let warnings;
  let utils;
  await withEnv(
    {
      DOCKER_AUTH_CONFIG: undefined,
      DOCKER_EMAIL: undefined,
      DOCKER_PASSWORD: undefined,
      DOCKER_SERVER_ADDRESS: undefined,
      DOCKER_USER: undefined,
      ...env,
    },
    async () => {
      const { dockerClient, dockerModule, utilsStub } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(JSON.stringify(config ?? {})),
        },
        utilsOverrides: {
          safeExistsSync: config
            ? dockerConfigExistsStub()
            : sinon.stub().returns(false),
        },
      });
      utils = utilsStub;
      const warnStub = sinon.stub(console, "warn");
      try {
        for (const image of images) {
          await dockerModule.makeRequest(
            `images/create?fromImage=${image}`,
            "POST",
            forRegistry,
          );
          headers.push(
            dockerClient.lastCall.args[1].headers?.["X-Registry-Auth"],
          );
        }
      } finally {
        warnings = warnStub.getCalls().map((call) => call.args.join(" "));
        warnStub.restore();
      }
    },
  );
  return { headers, utils, warnings };
}

const envUserLogin = {
  DOCKER_USER: "env-user",
  DOCKER_PASSWORD: ENV_LOGIN_SECRET,
  DOCKER_EMAIL: "env@example.com",
};

const envLogins = [
  { source: "DOCKER_USER/DOCKER_PASSWORD/DOCKER_EMAIL", env: envUserLogin },
  {
    source: "DOCKER_AUTH_CONFIG",
    env: {
      DOCKER_AUTH_CONFIG: encodeAuthConfig({
        username: "env-user",
        password: ENV_LOGIN_SECRET,
      }),
    },
  },
  {
    source: "DOCKER_AUTH_CONFIG",
    env: { DOCKER_AUTH_CONFIG: `!not-json-${ENV_LOGIN_SECRET}` },
  },
];

await describe("docker environment logins", async () => {
  await it("are sent only to the registry in DOCKER_SERVER_ADDRESS", async () => {
    const cases = [
      // [DOCKER_SERVER_ADDRESS, image, sent]
      [undefined, "alpine:3.20", true],
      [undefined, "team/app", true],
      ["docker.io/team", "team/app:1", true],
      ["docker.io/library", "alpine:3.20", true],
      ["docker.io/team", "other/app", false],
      [undefined, "docker.io/library/alpine:3.20", true],
      [undefined, "index.docker.io/library/alpine", true],
      [undefined, "registry-1.docker.io/library/alpine", true],
      [undefined, "evil.example/app", false],
      [undefined, "localhost/app", false],
      [undefined, "Evil/app", false],
      ["https://index.docker.io/v1/", "alpine", true],
      ["https://index.docker.io/v1/", "docker.io/team/app:1", true],
      ["https://index.docker.io/v1/", "evil.example/app", false],
      ["https://registry.example.com", "registry.example.com/app:1", true],
      ["registry.example.com", "registry.example.com/team/app", true],
      ["registry.example.com", "registry.example.com.evil.example/app", false],
      ["registry.example.com", "evil.example/registry.example.com/app", false],
      ["registry.example.com", "registry.example.com:5000/app", false],
      ["registry.example.com:5000", "registry.example.com:5000/app:1", true],
      ["registry.example.com:5000", "registry.example.com:5001/app", false],
      ["registry.example.com:5000", "registry.example.com/app", false],
      ["registry.example.com/team", "registry.example.com/team/app:1", true],
      ["registry.example.com/team", "registry.example.com/team:1", true],
      [
        "registry.example.com/team",
        `registry.example.com/team:1@sha256:${"a".repeat(64)}`,
        true,
      ],
      ["registry.example.com/team", "registry.example.com/teams/app", false],
      // Names without a slash are Docker Hub names, whatever they look like.
      ["registry.example.com", "alpine:3.20", false],
      ["registry.example.com", "team/app", false],
      ["registry.example.com", "registry.example.com", false],
      ["registry.example.com:5000", "registry.example.com:5000", false],
    ];
    for (const { env } of envLogins) {
      for (const [DOCKER_SERVER_ADDRESS, image, sent] of cases) {
        const { headers, warnings } = await pullWithEnv(
          { ...env, DOCKER_SERVER_ADDRESS },
          [image],
        );
        const label = `${image} with DOCKER_SERVER_ADDRESS ${DOCKER_SERVER_ADDRESS}`;
        assert.strictEqual(headers[0] !== undefined, sent, label);
        assert.strictEqual(warnings.length, sent ? 0 : 1, label);
        if (sent && env.DOCKER_AUTH_CONFIG) {
          assert.strictEqual(headers[0], env.DOCKER_AUTH_CONFIG, label);
        }
      }
    }
  });

  await it("name the requested host in the DOCKER_USER payload", async () => {
    const { headers } = await pullWithEnv(
      { ...envUserLogin, DOCKER_SERVER_ADDRESS: "https://localhost:5000/v2/" },
      ["localhost:5000/team/app:1"],
      { forRegistry: "localhost:5000" },
    );
    assert.deepStrictEqual(decodeRegistryAuthHeader(headers[0]), {
      username: "env-user",
      email: "env@example.com",
      serveraddress: "localhost:5000",
      password: ENV_LOGIN_SECRET,
    });
  });

  await it("follow the serveraddress inside DOCKER_AUTH_CONFIG over DOCKER_SERVER_ADDRESS", async () => {
    for (const key of ["serveraddress", "ServerAddress"]) {
      const DOCKER_AUTH_CONFIG = encodeAuthConfig({
        username: "env-user",
        password: ENV_LOGIN_SECRET,
        [key]: "https://own.example.com/v2/",
      });
      const { headers, warnings } = await pullWithEnv(
        { DOCKER_AUTH_CONFIG, DOCKER_SERVER_ADDRESS: "registry.example.com" },
        ["own.example.com/app:1", "registry.example.com/app:1"],
      );
      assert.deepStrictEqual(headers, [DOCKER_AUTH_CONFIG, undefined]);
      assert.strictEqual(warnings.length, 1);
      assert.match(warnings[0], /serveraddress/);
    }
    for (const serveraddress of ["", 42, null]) {
      const DOCKER_AUTH_CONFIG = encodeAuthConfig({ serveraddress });
      const { headers } = await pullWithEnv(
        { DOCKER_AUTH_CONFIG, DOCKER_SERVER_ADDRESS: "registry.example.com" },
        ["registry.example.com/app:1"],
      );
      assert.deepStrictEqual(headers, [DOCKER_AUTH_CONFIG]);
    }
  });

  await it("give way to DOCKER_USER and config.json when they belong elsewhere", async () => {
    const DOCKER_AUTH_CONFIG = encodeAuthConfig({
      password: ENV_LOGIN_SECRET,
      serveraddress: "own.example.com",
    });
    const config = {
      auths: { "registry.example.com": { auth: encodedAuth } },
    };
    const image = "registry.example.com/team/app:1";
    const userLogin = await pullWithEnv(
      {
        ...envUserLogin,
        DOCKER_AUTH_CONFIG,
        DOCKER_SERVER_ADDRESS: "registry.example.com",
      },
      [image],
      { config },
    );
    assert.strictEqual(
      decodeRegistryAuthHeader(userLogin.headers[0]).username,
      "env-user",
    );
    const configLogin = await pullWithEnv(
      { ...envUserLogin, DOCKER_AUTH_CONFIG },
      [image],
      { config },
    );
    assert.deepStrictEqual(decodeRegistryAuthHeader(configLogin.headers[0]), {
      username: "trusted-user",
      password: "trusted-pass",
      serveraddress: "registry.example.com",
    });
    assert.strictEqual(configLogin.warnings.length, 2);
    const { metadata } =
      configLogin.utils.recordDecisionActivity.lastCall.args[1];
    assert.strictEqual(metadata.selectedSource, "docker-config-auth");
    for (const { source } of envLogins) {
      assert.ok(
        metadata.evaluatedSources.includes(
          `${source}:skipped:login belongs to another registry`,
        ),
      );
    }
  });

  await it("warn once for each source and never print the login", async () => {
    for (const { env, source } of envLogins) {
      const { utils, warnings } = await pullWithEnv(env, [
        "evil.example:5000/app:1",
        "other.example/app:1",
      ]);
      assert.strictEqual(warnings.length, 1);
      assert.ok(warnings[0].includes(source));
      assert.ok(warnings[0].includes("evil.example:5000"));
      assert.ok(warnings[0].includes("DOCKER_SERVER_ADDRESS"));
      const reported =
        warnings[0] +
        JSON.stringify(
          utils.recordDecisionActivity.getCalls().map((call) => call.args),
        );
      for (const secret of [
        ENV_LOGIN_SECRET,
        "env-user",
        "env@example.com",
        env.DOCKER_AUTH_CONFIG,
      ]) {
        assert.ok(!secret || !reported.includes(secret));
      }
    }
  });

  await it("are withheld without a warning from requests that pull nothing", async () => {
    await withEnv(
      {
        ...envUserLogin,
        DOCKER_AUTH_CONFIG: undefined,
        DOCKER_SERVER_ADDRESS: undefined,
      },
      async () => {
        const { dockerClient, dockerModule } = await loadDockerModule();
        const warnStub = sinon.stub(console, "warn");
        try {
          await dockerModule.makeRequest(
            "images/evil.example/app:1/json",
            "GET",
            "evil.example",
          );
          assert.strictEqual(dockerClient.lastCall.args[1].headers, undefined);
          sinon.assert.notCalled(warnStub);
        } finally {
          warnStub.restore();
        }
      },
    );
  });
});

await it("docker makeRequest keeps the config.json login for DOCKER_SERVER_ADDRESS away from Docker Hub pulls", async () => {
  const { headers } = await pullWithEnv(
    { DOCKER_SERVER_ADDRESS: "registry.example.com" },
    ["alpine:3.20", "team/app:1", "registry.example.com/team/app:1"],
    { config: { auths: { "registry.example.com": { auth: encodedAuth } } } },
  );
  assert.deepStrictEqual(
    headers.map((header) => header !== undefined),
    [false, false, true],
  );
});

await it("docker getConnection takes any empty value as no registry", async () => {
  for (const noRegistry of [undefined, null, false, ""]) {
    const { dockerClient, dockerModule } = await loadDockerModule();
    dockerClient.resolves({});
    assert.ok(
      await dockerModule.getConnection({}, noRegistry),
      `getConnection({}, ${noRegistry})`,
    );
  }
});

await it("docker getCredsFromHelper needs a username and a secret from the helper", async () => {
  await withEnv(envUserLogin, async () => {
    for (const helperOutput of [
      { Secret: "helper-pass" },
      { Username: "helper-user" },
      { Username: "", Secret: "" },
      {},
    ]) {
      const { dockerModule } = await loadDockerModule({
        utilsOverrides: {
          safeSpawnSync: sinon.stub().returns({
            status: 0,
            stdout: JSON.stringify(helperOutput),
            stderr: "",
          }),
        },
      });
      assert.strictEqual(
        dockerModule.getCredsFromHelper("osxkeychain", "registry.example.com"),
        undefined,
      );
    }
    const { dockerModule } = await loadDockerModule({
      utilsOverrides: {
        safeSpawnSync: sinon.stub().returns({
          status: 0,
          stdout: JSON.stringify({
            Username: "helper-user",
            Secret: "helper-pass",
          }),
          stderr: "",
        }),
      },
    });
    assert.deepStrictEqual(
      decodeRegistryAuthHeader(
        dockerModule.getCredsFromHelper("osxkeychain", "registry.example.com"),
      ),
      {
        username: "helper-user",
        password: "helper-pass",
        serveraddress: "registry.example.com",
      },
    );
  });
});

await it("docker makeRequest does not forward auth for substring-matched registries", async () => {
  const originalDockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = "/tmp/cdxgen-docker-config";
  try {
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            auths: {
              "private-registry.example.com": {
                auth: Buffer.from("trusted-user:trusted-pass").toString(
                  "base64",
                ),
              },
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=registry.example.com/team/app:latest",
      "POST",
      "registry.example.com",
    );

    const requestOptions = dockerClient.lastCall.args[1];
    assert.strictEqual(requestOptions.headers, undefined);
  } finally {
    if (originalDockerConfig === undefined) {
      delete process.env.DOCKER_CONFIG;
    } else {
      process.env.DOCKER_CONFIG = originalDockerConfig;
    }
  }
});

await it("docker makeRequest accepts exact normalized registry matches from config auths", async () => {
  const originalDockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = "/tmp/cdxgen-docker-config";
  try {
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            auths: {
              "https://registry.example.com/v2/": {
                auth: Buffer.from("trusted-user:trusted-pass").toString(
                  "base64",
                ),
              },
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=registry.example.com/team/app:latest",
      "POST",
      "registry.example.com/team/app",
    );

    const registryAuthHeader =
      dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
    assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
      username: "trusted-user",
      password: "trusted-pass",
      serveraddress: "https://registry.example.com/v2/",
    });
  } finally {
    if (originalDockerConfig === undefined) {
      delete process.env.DOCKER_CONFIG;
    } else {
      process.env.DOCKER_CONFIG = originalDockerConfig;
    }
  }
});

await it("docker makeRequest accepts normalized exact matches across ipv4 ipv6 explicit ports and scoped subpaths from config auths", async () => {
  const cases = [
    {
      configuredRegistry: "127.0.0.1:5000",
      requestedRegistry: "127.0.0.1:5000/team/app",
      expectedServerAddress: "127.0.0.1:5000",
    },
    {
      configuredRegistry: "[::1]:5000",
      requestedRegistry: "[::1]:5000/team/app",
      expectedServerAddress: "[::1]:5000",
    },
    {
      configuredRegistry: "https://[2001:db8::1]:5000/v2/",
      requestedRegistry: "[2001:db8::1]:5000/team/app",
      expectedServerAddress: "https://[2001:db8::1]:5000/v2/",
    },
    {
      configuredRegistry: "HTTPS://REGISTRY.EXAMPLE.COM/V2/",
      requestedRegistry: "registry.example.com/team/app",
      expectedServerAddress: "HTTPS://REGISTRY.EXAMPLE.COM/V2/",
    },
    {
      configuredRegistry: "https://registry.example.com:443/v2/",
      requestedRegistry: "registry.example.com:443/team/app",
      expectedServerAddress: "https://registry.example.com:443/v2/",
    },
    {
      configuredRegistry: "http://registry.example.com:80/v2/",
      requestedRegistry: "registry.example.com:80/team/app",
      expectedServerAddress: "http://registry.example.com:80/v2/",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath",
      requestedRegistry: "registry.example.com/custom/subpath/team/app",
      expectedServerAddress: "https://registry.example.com/custom/subpath",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath/v2/",
      requestedRegistry: "registry.example.com/custom/subpath/team/app",
      expectedServerAddress: "https://registry.example.com/custom/subpath/v2/",
    },
  ];

  await withDockerConfig(async () => {
    for (const testCase of cases) {
      const { dockerClient, dockerModule } = await loadDockerModuleWithAuths(
        testCase.configuredRegistry,
      );

      await dockerModule.makeRequest(
        `images/create?fromImage=${testCase.requestedRegistry}:latest`,
        "POST",
        testCase.requestedRegistry,
      );

      const registryAuthHeader =
        dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
      assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
        username: "trusted-user",
        password: "trusted-pass",
        serveraddress: testCase.expectedServerAddress,
      });
    }
  });
});

await it("docker makeRequest rejects wildcard unicode bidi explicit-default-port port-boundary and unrelated scoped-path mismatches from config auths", async () => {
  const bidiRegistry = "reg\u202eistry.example.com";
  const unicodeConfusableRegistry = "reg\u0456stry.example.com";
  const cases = [
    {
      configuredRegistry: "*.example.com",
      requestedRegistry: "team.example.com/app",
    },
    {
      configuredRegistry: "registry.example.com",
      requestedRegistry: "registry.example.com:80/team/app",
    },
    {
      configuredRegistry: "registry.example.com:443",
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: "127.0.0.1:5001",
      requestedRegistry: "127.0.0.1:5000/team/app",
    },
    {
      configuredRegistry: "[::1]:5001",
      requestedRegistry: "[::1]:5000/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com.evil.invalid/v2/",
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath",
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath",
      requestedRegistry: "registry.example.com/custom/subpathology/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com:443/v2/",
      requestedRegistry: "registry.example.com:444/team/app",
    },
    {
      configuredRegistry: unicodeConfusableRegistry,
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: bidiRegistry,
      requestedRegistry: "registry.example.com/team/app",
    },
  ];

  await withDockerConfig(async () => {
    for (const testCase of cases) {
      const { dockerClient, dockerModule } = await loadDockerModuleWithAuths(
        testCase.configuredRegistry,
      );

      await dockerModule.makeRequest(
        `images/create?fromImage=${testCase.requestedRegistry}:latest`,
        "POST",
        testCase.requestedRegistry,
      );

      const requestOptions = dockerClient.lastCall.args[1];
      assert.strictEqual(requestOptions.headers, undefined);
    }
  });
});

await it("docker makeRequest accepts raw host:port registry matches from config auths", async () => {
  await withDockerConfig(async () => {
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            auths: {
              "localhost:5000": {
                auth: Buffer.from("trusted-user:trusted-pass").toString(
                  "base64",
                ),
              },
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=localhost:5000/team/app:latest",
      "POST",
      "localhost:5000/team/app",
    );

    const registryAuthHeader =
      dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
    assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
      username: "trusted-user",
      password: "trusted-pass",
      serveraddress: "localhost:5000",
    });
  });
});

await it("docker makeRequest keeps raw host:port registries separated by port", async () => {
  await withDockerConfig(async () => {
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            auths: {
              "localhost:5001": {
                auth: Buffer.from("trusted-user:trusted-pass").toString(
                  "base64",
                ),
              },
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=localhost:5000/team/app:latest",
      "POST",
      "localhost:5000/team/app",
    );

    const requestOptions = dockerClient.lastCall.args[1];
    assert.strictEqual(requestOptions.headers, undefined);
  });
});

await it("docker makeRequest preserves Docker Hub auth aliases without substring matching", async () => {
  const originalDockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = "/tmp/cdxgen-docker-config";
  try {
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            auths: {
              "https://index.docker.io/v1/": {
                auth: Buffer.from("hub-user:hub-pass").toString("base64"),
              },
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=docker.io/library/alpine:latest",
      "POST",
      "docker.io",
    );

    const registryAuthHeader =
      dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
    assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
      username: "hub-user",
      password: "hub-pass",
      serveraddress: "https://index.docker.io/v1/",
    });
  } finally {
    if (originalDockerConfig === undefined) {
      delete process.env.DOCKER_CONFIG;
    } else {
      process.env.DOCKER_CONFIG = originalDockerConfig;
    }
  }
});

await it("docker makeRequest resolves unqualified image pulls to Docker Hub auth entries", async () => {
  const requestedImages = ["myorg/app:latest", "alpine:latest"];

  await withDockerConfig(async () => {
    for (const requestedImage of requestedImages) {
      const { dockerClient, dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              auths: {
                "https://index.docker.io/v1/": {
                  auth: Buffer.from("hub-user:hub-pass").toString("base64"),
                },
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: dockerConfigExistsStub(),
        },
      });

      await dockerModule.makeRequest(
        `images/create?fromImage=${requestedImage}`,
        "POST",
        "",
      );

      const registryAuthHeader =
        dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
      assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
        username: "hub-user",
        password: "hub-pass",
        serveraddress: "https://index.docker.io/v1/",
      });
    }
  });
});

await it("docker makeRequest keeps Docker Hub auth away from single-label registries", async () => {
  // The daemon reads a bare localhost or an upper-case first component as
  // the registry host, so these pulls never reach Docker Hub.
  const requestedImages = ["localhost/app:latest", "Evil/app:latest"];

  await withDockerConfig(async () => {
    for (const requestedImage of requestedImages) {
      const { dockerClient, dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              auths: {
                "https://index.docker.io/v1/": {
                  auth: Buffer.from("hub-user:hub-pass").toString("base64"),
                },
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: dockerConfigExistsStub(),
        },
      });

      await dockerModule.makeRequest(
        `images/create?fromImage=${requestedImage}`,
        "POST",
        "",
      );

      const requestOptions = dockerClient.lastCall.args[1];
      assert.strictEqual(requestOptions.headers, undefined);
    }
  });
});

await it("docker makeRequest skips credHelpers for substring-matched registries", async () => {
  const originalDockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = "/tmp/cdxgen-docker-config";
  try {
    const safeSpawnSync = sinon.stub().returns({
      status: 0,
      stdout: JSON.stringify({
        Username: "trusted-user",
        Secret: "trusted-pass",
      }),
      stderr: "",
    });
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            credHelpers: {
              "private-registry.example.com": "osxkeychain",
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
        safeSpawnSync,
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=registry.example.com/team/app:latest",
      "POST",
      "registry.example.com",
    );

    const requestOptions = dockerClient.lastCall.args[1];
    assert.strictEqual(requestOptions.headers, undefined);
    sinon.assert.notCalled(safeSpawnSync);
  } finally {
    if (originalDockerConfig === undefined) {
      delete process.env.DOCKER_CONFIG;
    } else {
      process.env.DOCKER_CONFIG = originalDockerConfig;
    }
  }
});

await it("docker makeRequest accepts raw host:port registry matches from credHelpers", async () => {
  await withDockerConfig(async () => {
    const safeSpawnSync = sinon.stub().returns({
      status: 0,
      stdout: JSON.stringify({
        username: "trusted-user",
        Secret: "trusted-pass",
      }),
      stderr: "",
    });
    const { dockerClient, dockerModule } = await loadDockerModule({
      fsOverrides: {
        readFileSync: sinon.stub().returns(
          JSON.stringify({
            credHelpers: {
              "localhost:5000": "osxkeychain",
            },
          }),
        ),
      },
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => filePath.endsWith("config.json")),
        safeSpawnSync,
      },
    });

    await dockerModule.makeRequest(
      "images/create?fromImage=localhost:5000/team/app:latest",
      "POST",
      "localhost:5000/team/app",
    );

    sinon.assert.calledOnceWithExactly(
      safeSpawnSync,
      credHelperExe("osxkeychain"),
      ["get"],
      {
        input: "localhost:5000",
      },
    );
    const registryAuthHeader =
      dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
    assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
      username: "trusted-user",
      password: "trusted-pass",
      email: "trusted-user",
      serveraddress: "localhost:5000",
    });
  });
});

await it("docker getCredsFromHelper normalizes cache keys for equivalent registry hosts", async () => {
  const safeSpawnSync = sinon.stub().returns({
    status: 0,
    stdout: JSON.stringify({
      username: "trusted-user",
      Secret: "trusted-pass",
    }),
    stderr: "",
  });
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      safeSpawnSync,
    },
  });

  const firstToken = dockerModule.getCredsFromHelper(
    "osxkeychain",
    "registry.example.com",
  );
  const secondToken = dockerModule.getCredsFromHelper(
    "osxkeychain",
    "https://registry.example.com/v2/",
  );

  assert.strictEqual(firstToken, secondToken);
  sinon.assert.calledOnceWithExactly(
    safeSpawnSync,
    credHelperExe("osxkeychain"),
    ["get"],
    {
      input: "registry.example.com",
    },
  );
});

await it("docker getCredsFromHelper keeps scoped path cache keys isolated", async () => {
  const safeSpawnSync = sinon.stub().returns({
    status: 0,
    stdout: JSON.stringify({
      username: "trusted-user",
      Secret: "trusted-pass",
    }),
    stderr: "",
  });
  const { dockerModule } = await loadDockerModule({
    utilsOverrides: {
      safeSpawnSync,
    },
  });

  const firstToken = dockerModule.getCredsFromHelper(
    "osxkeychain",
    "https://registry.example.com/custom/subpath/v2/",
  );
  const secondToken = dockerModule.getCredsFromHelper(
    "osxkeychain",
    "https://registry.example.com/custom/subpath/v2/",
  );
  const thirdToken = dockerModule.getCredsFromHelper(
    "osxkeychain",
    "https://registry.example.com/other/subpath/v2/",
  );

  assert.strictEqual(firstToken, secondToken);
  assert.notStrictEqual(firstToken, thirdToken);
  assert.deepStrictEqual(decodeRegistryAuthHeader(firstToken), {
    username: "trusted-user",
    password: "trusted-pass",
    email: "trusted-user",
    serveraddress: "https://registry.example.com/custom/subpath/v2/",
  });
  sinon.assert.calledTwice(safeSpawnSync);
});

await it("docker makeRequest accepts ipv4 ipv6 explicit-port and scoped-subpath registry matches from credHelpers", async () => {
  const cases = [
    {
      configuredRegistry: "127.0.0.1:5000",
      requestedRegistry: "127.0.0.1:5000/team/app",
    },
    {
      configuredRegistry: "[::1]:5000",
      requestedRegistry: "[::1]:5000/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com:443/v2/",
      requestedRegistry: "registry.example.com:443/team/app",
    },
    {
      configuredRegistry: "http://registry.example.com:80/v2/",
      requestedRegistry: "registry.example.com:80/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath/v2/",
      requestedRegistry: "registry.example.com/custom/subpath/team/app",
    },
  ];

  await withDockerConfig(async () => {
    for (const testCase of cases) {
      const safeSpawnSync = sinon.stub().returns({
        status: 0,
        stdout: JSON.stringify({
          username: "trusted-user",
          Secret: "trusted-pass",
        }),
        stderr: "",
      });
      const { dockerClient, dockerModule } =
        await loadDockerModuleWithCredHelpers(
          testCase.configuredRegistry,
          safeSpawnSync,
        );

      await dockerModule.makeRequest(
        `images/create?fromImage=${testCase.requestedRegistry}:latest`,
        "POST",
        testCase.requestedRegistry,
      );

      sinon.assert.calledOnceWithExactly(
        safeSpawnSync,
        credHelperExe("osxkeychain"),
        ["get"],
        {
          input: testCase.configuredRegistry,
        },
      );
      const registryAuthHeader =
        dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
      assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
        username: "trusted-user",
        password: "trusted-pass",
        email: "trusted-user",
        serveraddress: testCase.configuredRegistry,
      });
    }
  });
});

await it("docker makeRequest does not invoke credHelpers for wildcard unicode bidi explicit-default-port or port-boundary mismatches", async () => {
  const bidiRegistry = "reg\u202eistry.example.com";
  const unicodeConfusableRegistry = "reg\u0456stry.example.com";
  const cases = [
    {
      configuredRegistry: "*.example.com",
      requestedRegistry: "team.example.com/app",
    },
    {
      configuredRegistry: "registry.example.com",
      requestedRegistry: "registry.example.com:80/team/app",
    },
    {
      configuredRegistry: "registry.example.com:443",
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: "127.0.0.1:5001",
      requestedRegistry: "127.0.0.1:5000/team/app",
    },
    {
      configuredRegistry: "[::1]:5001",
      requestedRegistry: "[::1]:5000/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath/v2/",
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com/custom/subpath/v2/",
      requestedRegistry: "registry.example.com/custom/subpathology/team/app",
    },
    {
      configuredRegistry: "https://registry.example.com:443/v2/",
      requestedRegistry: "registry.example.com:444/team/app",
    },
    {
      configuredRegistry: unicodeConfusableRegistry,
      requestedRegistry: "registry.example.com/team/app",
    },
    {
      configuredRegistry: bidiRegistry,
      requestedRegistry: "registry.example.com/team/app",
    },
  ];

  await withDockerConfig(async () => {
    for (const testCase of cases) {
      const safeSpawnSync = sinon.stub().returns({
        status: 0,
        stdout: JSON.stringify({
          username: "trusted-user",
          Secret: "trusted-pass",
        }),
        stderr: "",
      });
      const { dockerClient, dockerModule } =
        await loadDockerModuleWithCredHelpers(
          testCase.configuredRegistry,
          safeSpawnSync,
        );

      await dockerModule.makeRequest(
        `images/create?fromImage=${testCase.requestedRegistry}:latest`,
        "POST",
        testCase.requestedRegistry,
      );

      const requestOptions = dockerClient.lastCall.args[1];
      assert.strictEqual(requestOptions.headers, undefined);
      sinon.assert.notCalled(safeSpawnSync);
    }
  });
});

await it("docker makeRequest resolves unqualified image pulls to Docker Hub credHelpers", async () => {
  const requestedImages = ["myorg/app:latest", "alpine:latest"];

  await withDockerConfig(async () => {
    for (const requestedImage of requestedImages) {
      const safeSpawnSync = sinon.stub().returns({
        status: 0,
        stdout: JSON.stringify({
          username: "hub-user",
          Secret: "hub-pass",
        }),
        stderr: "",
      });
      const { dockerClient, dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              credHelpers: {
                "docker.io": "osxkeychain",
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: dockerConfigExistsStub(),
          safeSpawnSync,
        },
      });

      await dockerModule.makeRequest(
        `images/create?fromImage=${requestedImage}`,
        "POST",
        "",
      );

      sinon.assert.calledOnceWithExactly(
        safeSpawnSync,
        credHelperExe("osxkeychain"),
        ["get"],
        {
          input: "docker.io",
        },
      );
      const registryAuthHeader =
        dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
      assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
        username: "hub-user",
        password: "hub-pass",
        email: "hub-user",
        serveraddress: "docker.io",
      });
    }
  });
});

await it("docker makeRequest accepts normalized exact matches for common public registries without aliasing hosts", async () => {
  const cases = [
    {
      configuredRegistry: "https://ghcr.io/v2/",
      requestedRegistry: "ghcr.io/org/image",
    },
    {
      configuredRegistry: "https://quay.io/v2/",
      requestedRegistry: "quay.io/org/image",
    },
    {
      configuredRegistry: "https://public.ecr.aws/v2/",
      requestedRegistry: "public.ecr.aws/alias/image",
    },
    {
      configuredRegistry: "https://gcr.io/v2/",
      requestedRegistry: "gcr.io/project/image",
    },
  ];

  await withDockerConfig(async () => {
    for (const { configuredRegistry, requestedRegistry } of cases) {
      const { dockerClient, dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              auths: {
                [configuredRegistry]: {
                  auth: Buffer.from("trusted-user:trusted-pass").toString(
                    "base64",
                  ),
                },
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: sinon
            .stub()
            .callsFake((filePath) => filePath.endsWith("config.json")),
        },
      });

      await dockerModule.makeRequest(
        `images/create?fromImage=${requestedRegistry}:latest`,
        "POST",
        requestedRegistry,
      );

      const registryAuthHeader =
        dockerClient.lastCall.args[1].headers["X-Registry-Auth"];
      assert.deepStrictEqual(decodeRegistryAuthHeader(registryAuthHeader), {
        username: "trusted-user",
        password: "trusted-pass",
        serveraddress: configuredRegistry,
      });
    }
  });
});

await it("docker makeRequest keeps ghcr quay aws and gcp registries on separate trust boundaries", async () => {
  const cases = [
    {
      configuredRegistry: "https://tenant.ghcr.io/v2/",
      requestedRegistry: "ghcr.io",
    },
    {
      configuredRegistry: "https://quay.io.evil.example/v2/",
      requestedRegistry: "quay.io",
    },
    {
      configuredRegistry:
        "https://123456789012.dkr.ecr.us-east-1.amazonaws.com/v2/",
      requestedRegistry: "public.ecr.aws",
    },
    {
      configuredRegistry: "https://mirror.gcr.io/v2/",
      requestedRegistry: "gcr.io",
    },
    {
      configuredRegistry: "https://us-docker.pkg.dev/v2/",
      requestedRegistry: "gcr.io",
    },
  ];

  await withDockerConfig(async () => {
    for (const { configuredRegistry, requestedRegistry } of cases) {
      const { dockerClient, dockerModule } = await loadDockerModule({
        fsOverrides: {
          readFileSync: sinon.stub().returns(
            JSON.stringify({
              auths: {
                [configuredRegistry]: {
                  auth: Buffer.from("trusted-user:trusted-pass").toString(
                    "base64",
                  ),
                },
              },
            }),
          ),
        },
        utilsOverrides: {
          safeExistsSync: sinon
            .stub()
            .callsFake((filePath) => filePath.endsWith("config.json")),
        },
      });

      await dockerModule.makeRequest(
        `images/create?fromImage=${requestedRegistry}/team/app:latest`,
        "POST",
        requestedRegistry,
      );

      const requestOptions = dockerClient.lastCall.args[1];
      assert.strictEqual(requestOptions.headers, undefined);
    }
  });
});

await it("extractFromManifest derives PATH metadata from archive config", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "manifest.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    writeFileSync(
      manifestFile,
      JSON.stringify([
        {
          Config: "blobs/sha256/config.json",
          Layers: ["blobs/sha256/layer.tar"],
        },
      ]),
    );
    mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
    writeFileSync(
      join(tempDir, "blobs", "sha256", "config.json"),
      JSON.stringify({
        config: {
          Env: [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
          ],
          WorkingDir: "/work",
        },
      }),
    );
    writeFileSync(join(tempDir, "blobs", "sha256", "layer.tar"), "");

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    assert.deepStrictEqual(exportData.binPaths, [
      "/usr/local/sbin",
      "/usr/local/bin",
      "/usr/sbin",
      "/usr/bin",
      "/sbin",
      "/bin",
    ]);
    assert.deepStrictEqual(exportData.inspectData?.Config?.Env, [
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]);
    assert.strictEqual(
      exportData.lastWorkingDir,
      join(allLayersExplodedDir, "/work"),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest resolves OCI index manifests", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "index.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
    writeFileSync(
      manifestFile,
      JSON.stringify({
        schemaVersion: 2,
        manifests: [
          {
            digest: "sha256:manifest-blob",
            mediaType: "application/vnd.oci.image.manifest.v1+json",
          },
        ],
      }),
    );
    writeFileSync(
      join(tempDir, "blobs", "sha256", "manifest-blob"),
      JSON.stringify({
        schemaVersion: 2,
        config: {
          digest: "sha256:config-blob",
        },
        layers: [
          {
            digest: "sha256:layer-blob",
          },
        ],
      }),
    );
    writeFileSync(
      join(tempDir, "blobs", "sha256", "config-blob"),
      JSON.stringify({
        config: {
          Env: ["PATH=/usr/local/bin:/usr/bin:/bin"],
          WorkingDir: "/workspace",
        },
      }),
    );
    writeFileSync(join(tempDir, "blobs", "sha256", "layer-blob"), "");

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    assert.deepStrictEqual(exportData.binPaths, [
      "/usr/local/bin",
      "/usr/bin",
      "/bin",
    ]);
    assert.deepStrictEqual(exportData.inspectData?.Config?.Env, [
      "PATH=/usr/local/bin:/usr/bin:/bin",
    ]);
    assert.strictEqual(
      exportData.lastWorkingDir,
      join(allLayersExplodedDir, "/workspace"),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

const capsFixture = (name) =>
  join("test", "data", "oci-config-capabilities", name);

const encodeCapsForTest = (
  revision,
  permittedBits,
  inheritableBits,
  effective,
  rootid = 0,
) => {
  const size = revision === 1 ? 12 : revision === 3 ? 24 : 20;
  const value = Buffer.alloc(size);
  const words = (bitsList) => [
    bitsList.reduce((word, bit) => (bit < 32 ? word | (1 << bit) : word), 0) >>>
      0,
    bitsList.reduce(
      (word, bit) => (bit >= 32 ? word | (1 << (bit - 32)) : word),
      0,
    ) >>> 0,
  ];
  const [permLo, permHi] = words(permittedBits);
  const [inhLo, inhHi] = words(inheritableBits);
  value.writeUInt32LE(((revision << 24) | (effective ? 1 : 0)) >>> 0, 0);
  value.writeUInt32LE(permLo, 4);
  value.writeUInt32LE(inhLo, 8);
  if (revision !== 1) {
    value.writeUInt32LE(permHi, 12);
    value.writeUInt32LE(inhHi, 16);
  }
  if (revision === 3) {
    value.writeUInt32LE(rootid, 20);
  }
  return value;
};

it("decodeFileCapabilities decodes revision 2, 3 and 1 values", () => {
  assert.deepStrictEqual(
    decodeFileCapabilities(encodeCapsForTest(2, [21, 13], [13], true)),
    {
      permitted: ["NET_RAW", "SYS_ADMIN"],
      inheritable: ["NET_RAW"],
      effective: ["NET_RAW", "SYS_ADMIN"],
    },
  );
  assert.deepStrictEqual(
    decodeFileCapabilities(encodeCapsForTest(3, [21, 40], [21], false, 1000)),
    {
      permitted: ["CHECKPOINT_RESTORE", "SYS_ADMIN"],
      inheritable: ["SYS_ADMIN"],
      effective: [],
    },
  );
  assert.deepStrictEqual(
    decodeFileCapabilities(encodeCapsForTest(1, [0, 7], [7], true)),
    {
      permitted: ["CHOWN", "SETUID"],
      inheritable: ["SETUID"],
      effective: ["CHOWN", "SETUID"],
    },
  );
});

it("decodeFileCapabilities rejects unknown magics and sizes", () => {
  const badMagic = encodeCapsForTest(2, [21], [], true);
  badMagic.writeUInt32LE((9 << 24) | 1, 0);
  assert.strictEqual(decodeFileCapabilities(badMagic), undefined);
  assert.strictEqual(
    decodeFileCapabilities(
      encodeCapsForTest(2, [21], [], true).subarray(0, 10),
    ),
    undefined,
  );
  assert.strictEqual(
    decodeFileCapabilities(
      Buffer.concat([encodeCapsForTest(2, [21], [], true), Buffer.alloc(4)]),
    ),
    undefined,
  );
  assert.strictEqual(
    decodeFileCapabilities(
      Buffer.concat([encodeCapsForTest(1, [0], [], true), Buffer.alloc(8)]),
    ),
    undefined,
  );
  assert.strictEqual(decodeFileCapabilities(Buffer.alloc(0)), undefined);
  assert.strictEqual(decodeFileCapabilities(undefined), undefined);
});

await it("scanLayerFileCapabilities reads capability records from layer tars", async () => {
  const v2 = await scanLayerFileCapabilities(capsFixture("layer-caps-v2.tar"));
  assert.deepStrictEqual(v2.get("/usr/bin/capped-v2"), {
    permitted: ["NET_RAW", "SYS_ADMIN"],
    inheritable: ["NET_RAW"],
    effective: ["NET_RAW", "SYS_ADMIN"],
  });
  const v3 = await scanLayerFileCapabilities(
    capsFixture("layer-caps-v3.tar.gz"),
  );
  assert.deepStrictEqual(v3.get("/usr/bin/capped-v3"), {
    permitted: ["CHECKPOINT_RESTORE", "SYS_ADMIN"],
    inheritable: ["SYS_ADMIN"],
    effective: [],
  });
  const v1 = await scanLayerFileCapabilities(capsFixture("layer-caps-v1.tar"));
  assert.deepStrictEqual(v1.get("/usr/bin/capped-v1"), {
    permitted: ["CHOWN", "SETUID"],
    inheritable: ["SETUID"],
    effective: ["CHOWN", "SETUID"],
  });
});

await it("scanLayerFileCapabilities emits nothing for corrupt capability values", async () => {
  const caps = await scanLayerFileCapabilities(
    capsFixture("layer-corrupt-caps.tar"),
  );
  assert.strictEqual(caps.size, 0);
});

await it("scanLayerFileCapabilities keys a symlink target by its own path", async () => {
  const caps = await scanLayerFileCapabilities(
    capsFixture("layer-symlink.tar"),
  );
  assert.deepStrictEqual([...caps.keys()], ["/usr/bin/capped-target"]);
  assert.deepStrictEqual(caps.get("/usr/bin/capped-target"), {
    permitted: ["NET_BIND_SERVICE"],
    inheritable: [],
    effective: ["NET_BIND_SERVICE"],
  });
});

await it("collectLayerFileCapabilities replays whiteouts and overwrites in layer order", async () => {
  const whiteout = await collectLayerFileCapabilities([
    capsFixture("layer-caps-v2.tar"),
    capsFixture("layer-whiteout.tar"),
  ]);
  assert.strictEqual(whiteout.size, 0);
  const opaque = await collectLayerFileCapabilities([
    capsFixture("layer-caps-v2.tar"),
    capsFixture("layer-opaque-whiteout.tar"),
  ]);
  assert.strictEqual(opaque.size, 0);
  const overwritten = await collectLayerFileCapabilities([
    capsFixture("layer-caps-v2.tar"),
    capsFixture("layer-overwrite-caps.tar"),
  ]);
  assert.deepStrictEqual(overwritten.get("/usr/bin/capped-v2"), {
    permitted: ["CHOWN"],
    inheritable: [],
    effective: [],
  });
  const uncapped = await collectLayerFileCapabilities([
    capsFixture("layer-caps-v2.tar"),
    capsFixture("layer-uncapped-overwrite.tar"),
  ]);
  assert.strictEqual(uncapped.size, 0);
});

await it("scanLayerFileCapabilities emits nothing for a zstd layer", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-zstd-"));
  try {
    const layerPath = join(tempDir, "layer.tar.zst");
    writeFileSync(
      layerPath,
      zstdCompressSync(readFileSync(capsFixture("layer-caps-v2.tar"))),
    );
    const caps = await scanLayerFileCapabilities(layerPath);
    assert.strictEqual(caps.size, 0);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("collect functions suppress all facts when any layer is unreadable", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-zstd-collect-"));
  try {
    const zstdOverwrite = join(tempDir, "uncapped.tar.zst");
    writeFileSync(
      zstdOverwrite,
      zstdCompressSync(
        readFileSync(capsFixture("layer-uncapped-overwrite.tar")),
      ),
    );
    const zstdCaps = join(tempDir, "caps.tar.zst");
    writeFileSync(
      zstdCaps,
      zstdCompressSync(readFileSync(capsFixture("layer-caps-v2.tar"))),
    );
    const cappedThenUnknown = await collectLayerFileCapabilities([
      capsFixture("layer-caps-v2.tar"),
      zstdOverwrite,
    ]);
    assert.strictEqual(cappedThenUnknown.size, 0);
    const unknownThenCapped = await collectLayerFileCapabilities([
      zstdOverwrite,
      capsFixture("layer-caps-v2.tar"),
    ]);
    assert.strictEqual(unknownThenCapped.size, 0);
    const unknownOnly = await collectLayerFileCapabilities([zstdCaps]);
    assert.strictEqual(unknownOnly.size, 0);
    const modes = await collectLayerFileModes([
      capsFixture("layer-setuid-passwd.tar"),
      zstdOverwrite,
    ]);
    assert.strictEqual(modes.size, 0);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("collect functions suppress facts for a layer truncated before its end blocks", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-truncated-"));
  try {
    const capsBytes = readFileSync(capsFixture("layer-caps-v2.tar"));
    // The capped entry ends at byte 2048; what follows here is only the
    // zero end blocks, so this prefix has no clean tar end.
    const truncated = join(tempDir, "truncated.tar");
    writeFileSync(truncated, capsBytes.subarray(0, 2048));
    assert.strictEqual((await scanLayerFileCapabilities(truncated)).size, 0);
    assert.strictEqual(
      (
        await collectLayerFileCapabilities([
          capsFixture("layer-caps-v2.tar"),
          truncated,
        ])
      ).size,
      0,
    );
    // Ending part-way through the entry body is unknown for the same reason.
    const midEntry = join(tempDir, "mid-entry.tar");
    writeFileSync(midEntry, capsBytes.subarray(0, 1600));
    assert.strictEqual(
      (
        await collectLayerFileCapabilities([
          capsFixture("layer-caps-v2.tar"),
          midEntry,
        ])
      ).size,
      0,
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("collect functions suppress facts for xz, bzip2, and garbled layers", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-magic-"));
  try {
    const layers = {
      "layer.tar.xz": Buffer.concat([
        Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00]),
        Buffer.alloc(512, 0x41),
      ]),
      "layer.tar.bz2": Buffer.concat([
        Buffer.from("BZh9", "ascii"),
        Buffer.alloc(512, 0x41),
      ]),
      "garbled.tar": Buffer.alloc(4096, 0x41),
    };
    for (const [name, bytes] of Object.entries(layers)) {
      const layerPath = join(tempDir, name);
      writeFileSync(layerPath, bytes);
      assert.strictEqual(
        (
          await collectLayerFileCapabilities([
            capsFixture("layer-caps-v2.tar"),
            layerPath,
          ])
        ).size,
        0,
        name,
      );
      assert.strictEqual(
        (
          await collectLayerFileModes([
            capsFixture("layer-setuid-passwd.tar"),
            layerPath,
          ])
        ).size,
        0,
        name,
      );
    }
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("collect functions suppress facts when a gzip layer is corrupt mid-stream", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-corrupt-"));
  try {
    const capsBytes = readFileSync(capsFixture("layer-caps-v2.tar"));
    const filler = Buffer.alloc(200 * 1024, 0x41);
    const fillerHeader = new TarHeader({
      path: "usr/share/filler.bin",
      type: "File",
      mode: 0o644,
      size: filler.length,
      mtime: new Date(0),
    });
    fillerHeader.encode();
    const tarBytes = Buffer.concat([
      capsBytes.subarray(0, 2048),
      fillerHeader.block,
      filler,
      Buffer.alloc(1024),
    ]);
    const corrupted = Buffer.from(gzipSync(tarBytes));
    corrupted[corrupted.length - 40] ^= 0xff;
    corrupted[corrupted.length - 80] ^= 0xff;
    const layerPath = join(tempDir, "corrupt.tar.gz");
    writeFileSync(layerPath, corrupted);
    assert.strictEqual(
      (await collectLayerFileCapabilities([layerPath])).size,
      0,
    );
    assert.strictEqual(
      (
        await collectLayerFileCapabilities([
          capsFixture("layer-caps-v2.tar"),
          layerPath,
        ])
      ).size,
      0,
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("scanLayerFileCapabilities honours a PAX size record and finds the following entry", async () => {
  const caps = await scanLayerFileCapabilities(
    capsFixture("layer-pax-size-override.tar"),
  );
  assert.deepStrictEqual(caps.get("/usr/bin/capped-pax-size"), {
    permitted: ["NET_RAW", "SYS_ADMIN"],
    inheritable: ["NET_RAW"],
    effective: ["NET_RAW", "SYS_ADMIN"],
  });
  assert.deepStrictEqual(caps.get("/usr/bin/capped-after-pax"), {
    permitted: ["CHOWN", "SETUID"],
    inheritable: ["SETUID"],
    effective: ["CHOWN", "SETUID"],
  });
  const modes = await scanLayerFileModes(
    capsFixture("layer-pax-size-override.tar"),
  );
  assert.strictEqual(modes.get("/usr/bin/capped-pax-size"), 0o4000);
  assert.strictEqual(modes.get("/usr/bin/capped-after-pax"), undefined);
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-pax-extract-"));
  try {
    await extractTar(capsFixture("layer-pax-size-override.tar"), tempDir, {});
    const firstPath = join(tempDir, "usr", "bin", "capped-pax-size");
    assert.strictEqual(statSync(firstPath).size, 1024);
    assert.ok(readFileSync(firstPath).every((byte) => byte === 65));
    assert.strictEqual(
      readFileSync(join(tempDir, "usr", "bin", "capped-after-pax"), "utf8"),
      "hello",
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("scanLayerFileModes applies a global PAX mode record to following entries", async () => {
  const modes = await scanLayerFileModes(
    capsFixture("layer-pax-global-mode.tar"),
  );
  assert.strictEqual(modes.get("/usr/bin/capped-global-mode"), 0o4000);
  assert.strictEqual(modes.get("/usr/bin/plain-after-global"), 0o4000);
});

await it("scanLayerFileCapabilities stops at the extract budget", async () => {
  const caps = await scanLayerFileCapabilities(
    capsFixture("layer-caps-v2.tar"),
    {
      maxBytes: 10,
      usedBytes: 0,
    },
  );
  assert.strictEqual(caps.size, 0);
});

await it("scanLayerFileModes reads the special bits extraction strips", async () => {
  const modes = await scanLayerFileModes(
    capsFixture("layer-setuid-passwd.tar"),
  );
  assert.strictEqual(modes.get("/usr/bin/passwd"), 0o4000);
  const replayed = await collectLayerFileModes([
    capsFixture("layer-setuid-passwd.tar"),
    capsFixture("layer-opaque-whiteout.tar"),
  ]);
  assert.strictEqual(replayed.size, 0);
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-setuid-"));
  try {
    await extractTar(capsFixture("layer-setuid-passwd.tar"), tempDir, {});
    const passwdPath = join(tempDir, "usr", "bin", "passwd");
    assert.ok(existsSync(passwdPath));
    // node-tar strips the special bits on extraction, which is why the
    // scanner map above is the source for them in an image scan.
    assert.strictEqual(statSync(passwdPath).mode & 0o7000, 0);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("collectLayerFileModes ignores special bits on link entries", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-link-"));
  try {
    const linkLayer = (name, path, type, linkpath) => {
      const header = new TarHeader({
        path,
        linkpath,
        type,
        mode: 0o4755,
        size: 0,
        mtime: new Date(0),
      });
      header.encode();
      const layerPath = join(tempDir, name);
      writeFileSync(
        layerPath,
        Buffer.concat([header.block, Buffer.alloc(1024)]),
      );
      return layerPath;
    };
    const symlink = linkLayer(
      "symlink.tar",
      "usr/bin/evil",
      "SymbolicLink",
      "capped-v2",
    );
    const hardlink = linkLayer(
      "hardlink.tar",
      "usr/bin/evil",
      "Link",
      "capped-v2",
    );
    assert.strictEqual((await collectLayerFileModes([symlink])).size, 0);
    assert.strictEqual((await collectLayerFileModes([hardlink])).size, 0);
    // A link replacing a capped regular file clears its earlier facts.
    const replacing = linkLayer(
      "replacing.tar",
      "usr/bin/capped-v2",
      "SymbolicLink",
      "elsewhere",
    );
    assert.strictEqual(
      (
        await collectLayerFileCapabilities([
          capsFixture("layer-caps-v2.tar"),
          replacing,
        ])
      ).size,
      0,
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest threads layer capabilities into the export data", async () => {
  const runForOs = async (os, fixture = "layer-caps-v2.tar") => {
    const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-manifest-"));
    try {
      const allLayersExplodedDir = join(tempDir, "all-layers");
      const manifestFile = join(tempDir, "manifest.json");
      mkdirSync(allLayersExplodedDir, { recursive: true });
      mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
      writeFileSync(
        manifestFile,
        JSON.stringify([
          {
            Config: "blobs/sha256/config.json",
            Layers: ["blobs/sha256/layer.tar"],
          },
        ]),
      );
      writeFileSync(
        join(tempDir, "blobs", "sha256", "config.json"),
        JSON.stringify({
          os,
          config: { Env: ["PATH=/usr/bin"], User: "1000" },
        }),
      );
      writeFileSync(
        join(tempDir, "blobs", "sha256", "layer.tar"),
        readFileSync(capsFixture(fixture)),
      );
      const exportData = await extractFromManifest(
        manifestFile,
        {},
        tempDir,
        allLayersExplodedDir,
        {},
      );
      return exportData;
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  };
  const linuxExport = await runForOs("linux");
  assert.deepStrictEqual(
    linuxExport.fileCapabilities.get("/usr/bin/capped-v2"),
    {
      permitted: ["NET_RAW", "SYS_ADMIN"],
      inheritable: ["NET_RAW"],
      effective: ["NET_RAW", "SYS_ADMIN"],
    },
  );
  const windowsCaps = await runForOs("windows");
  assert.strictEqual(windowsCaps.fileCapabilities.size, 0);
  assert.strictEqual(windowsCaps.fileModes.size, 0);
  const passwdExport = await runForOs("linux", "layer-setuid-passwd.tar");
  assert.strictEqual(passwdExport.fileModes.get("/usr/bin/passwd"), 0o4000);
  const windowsPasswdExport = await runForOs(
    "windows",
    "layer-setuid-passwd.tar",
  );
  assert.strictEqual(windowsPasswdExport.fileModes.size, 0);
});

await it("extractFromManifest records no facts when a layer is unreadable to the scanner", async () => {
  const runWithLayers = async (layers) => {
    const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-caps-unknown-"));
    try {
      const allLayersExplodedDir = join(tempDir, "all-layers");
      const manifestFile = join(tempDir, "manifest.json");
      mkdirSync(allLayersExplodedDir, { recursive: true });
      mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
      writeFileSync(
        manifestFile,
        JSON.stringify([
          {
            Config: "blobs/sha256/config.json",
            Layers: layers.map(([, name]) => `blobs/sha256/${name}`),
          },
        ]),
      );
      writeFileSync(
        join(tempDir, "blobs", "sha256", "config.json"),
        JSON.stringify({
          os: "linux",
          config: { Env: ["PATH=/usr/bin"], User: "1000" },
        }),
      );
      for (const [bytes, name] of layers) {
        writeFileSync(join(tempDir, "blobs", "sha256", name), bytes);
      }
      return await extractFromManifest(
        manifestFile,
        {},
        tempDir,
        allLayersExplodedDir,
        {},
      );
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  };
  const cappedThenUnknown = await runWithLayers([
    [readFileSync(capsFixture("layer-caps-v2.tar")), "layer.tar"],
    [
      zstdCompressSync(
        readFileSync(capsFixture("layer-uncapped-overwrite.tar")),
      ),
      "layer2.tar.zst",
    ],
  ]);
  assert.strictEqual(cappedThenUnknown.fileCapabilities.size, 0);
  assert.strictEqual(cappedThenUnknown.fileModes.size, 0);
  const unknownOnly = await runWithLayers([
    [
      zstdCompressSync(readFileSync(capsFixture("layer-caps-v2.tar"))),
      "layer.tar.zst",
    ],
  ]);
  assert.strictEqual(unknownOnly.fileCapabilities.size, 0);
  assert.strictEqual(unknownOnly.fileModes.size, 0);
});

await it("extractFromManifest resolves only the OCI index entries it reads", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "index.json");
    const blobsDir = join(tempDir, "blobs", "sha256");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    mkdirSync(blobsDir, { recursive: true });
    // Many descriptors that name one manifest blob with many layers must not
    // turn into one resolved layer list per descriptor.
    const layerCount = 500;
    const descriptorCount = 500;
    const descriptor = (digest) => ({
      digest,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
    });
    writeFileSync(
      manifestFile,
      JSON.stringify({
        schemaVersion: 2,
        manifests: [
          descriptor("sha256:first-manifest"),
          ...Array.from({ length: descriptorCount }, () =>
            descriptor("sha256:wide-manifest"),
          ),
          descriptor("sha256:last-manifest"),
        ],
      }),
    );
    const manifestBlob = (configDigest, layerDigests) =>
      JSON.stringify({
        schemaVersion: 2,
        config: { digest: configDigest },
        layers: layerDigests.map((digest) => ({ digest })),
      });
    writeFileSync(
      join(blobsDir, "first-manifest"),
      manifestBlob("sha256:first-config", ["sha256:first-layer"]),
    );
    writeFileSync(
      join(blobsDir, "wide-manifest"),
      manifestBlob(
        "sha256:wide-config",
        Array.from({ length: layerCount }, () => "sha256:wide-layer"),
      ),
    );
    writeFileSync(
      join(blobsDir, "last-manifest"),
      manifestBlob("sha256:last-config", ["sha256:last-layer"]),
    );
    writeFileSync(
      join(blobsDir, "last-config"),
      JSON.stringify({ config: { Env: ["PATH=/usr/bin"] } }),
    );
    writeFileSync(join(blobsDir, "last-layer"), "");

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    assert.strictEqual(exportData.manifest.length, descriptorCount + 2);
    assert.strictEqual(
      exportData.manifest[0].Config,
      join("blobs", "sha256", "first-config"),
    );
    assert.strictEqual(
      exportData.manifest.at(-1).Config,
      join("blobs", "sha256", "last-config"),
    );
    assert.deepStrictEqual(exportData.manifest.at(-1).Layers, [
      join("blobs", "sha256", "last-layer"),
    ]);
    assert.ok(
      exportData.manifest
        .slice(1, -1)
        .every((entry) => entry.Layers === undefined),
      "descriptors between the first and the last are left unresolved",
    );
    assert.deepStrictEqual(exportData.binPaths, ["/usr/bin"]);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("exportArchive derives PATH metadata from blobs-only podman archives", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  try {
    const archiveDir = join(tempDir, "archive");
    const archiveFile = join(tempDir, "podman-archive.tar");
    mkdirSync(join(archiveDir, "blobs", "sha256"), { recursive: true });
    writeFileSync(
      join(archiveDir, "blobs", "sha256", "manifest-blob"),
      JSON.stringify({
        schemaVersion: 2,
        config: {
          digest: "sha256:config-blob",
        },
        layers: [
          {
            digest: "sha256:layer-blob",
          },
        ],
      }),
    );
    writeFileSync(
      join(archiveDir, "blobs", "sha256", "config-blob"),
      JSON.stringify({
        config: {
          Env: ["PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin"],
          WorkingDir: "/app",
        },
      }),
    );
    writeFileSync(join(archiveDir, "blobs", "sha256", "layer-blob"), "");
    await create(
      {
        cwd: archiveDir,
        file: archiveFile,
        portable: true,
      },
      ["blobs"],
    );

    const exportData = await exportArchive(archiveFile, {});

    assert.deepStrictEqual(exportData.binPaths, [
      "/usr/local/sbin",
      "/usr/local/bin",
      "/usr/bin",
      "/bin",
    ]);
    assert.deepStrictEqual(exportData.inspectData?.Config?.Env, [
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin",
    ]);
    assert.strictEqual(
      exportData.lastWorkingDir,
      join(exportData.allLayersExplodedDir, "app"),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("exportArchive removes its extraction directory when nothing can be scanned", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  const extractionRoot = join(tempDir, "tmp");
  const previousTempDir = process.env.CDXGEN_TEMP_DIR;
  process.env.CDXGEN_TEMP_DIR = extractionRoot;
  try {
    const archiveDir = join(tempDir, "archive");
    mkdirSync(join(archiveDir, "broken"), { recursive: true });
    mkdirSync(join(archiveDir, "sources"));
    writeFileSync(join(archiveDir, "broken", "manifest.json"), "[{");
    writeFileSync(join(archiveDir, "sources", "notes.txt"), "not an image");
    for (const name of ["broken", "sources"]) {
      await create(
        {
          cwd: join(archiveDir, name),
          file: join(tempDir, `${name}.tar`),
          portable: true,
        },
        readdirSync(join(archiveDir, name)),
      );
      assert.strictEqual(
        await exportArchive(join(tempDir, `${name}.tar`), {}),
        undefined,
        name,
      );
      assert.deepStrictEqual(readdirSync(extractionRoot), [], name);
    }
  } finally {
    if (previousTempDir === undefined) {
      delete process.env.CDXGEN_TEMP_DIR;
    } else {
      process.env.CDXGEN_TEMP_DIR = previousTempDir;
    }
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("exportArchive ignores manifest Layers and WorkingDir that escape the image", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-e2e-"));
  try {
    const victimDir = join(workDir, "victim");
    const imageDir = join(workDir, "image");
    mkdirSync(join(victimDir, "leaked"), { recursive: true });
    mkdirSync(imageDir, { recursive: true });
    writeFileSync(
      join(victimDir, "leaked", "package.json"),
      JSON.stringify({
        name: "victim-tar-package",
        version: "1.2.3",
        description: "SECRET-from-victim-tar",
      }),
    );
    await create(
      {
        cwd: victimDir,
        file: join(victimDir, "leaked-layer.tar"),
        portable: true,
      },
      ["leaked"],
    );
    writeFileSync(join(imageDir, "layer.tar"), "");
    const traversalPrefix = relative(
      imageDir,
      join(victimDir, "leaked-layer.tar"),
    )
      .split(sep)
      .map(() => "..")
      .join(sep);
    writeFileSync(
      join(imageDir, "config.json"),
      JSON.stringify({
        config: { WorkingDir: join("..", "..", "..", "cdxgen-docker-e2e-xyz") },
      }),
    );
    writeFileSync(
      join(imageDir, "manifest.json"),
      JSON.stringify([
        {
          Config: "config.json",
          RepoTags: ["evil/evil:latest"],
          Layers: [join(traversalPrefix, "leaked-layer.tar")],
        },
      ]),
    );
    const archiveFile = join(workDir, "evil-image.tar");
    await create({ cwd: imageDir, file: archiveFile, portable: true }, [
      "layer.tar",
      "config.json",
      "manifest.json",
    ]);

    const exportData = await exportArchive(archiveFile, {});
    assert.ok(exportData, "the well-formed parts of the image must still scan");
    assert.strictEqual(exportData.lastWorkingDir, "");
    assert.deepStrictEqual(
      exportData.pkgPathList.filter((p) => p.includes("victim")),
      [],
      "the victim directory outside the archive must not be scanned",
    );
  } finally {
    rmSync(workDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest rejects Layers and Config references that escape the archive", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  const victimDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-victim-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "manifest.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
    // A tar outside the extraction directory that the crafted manifest will
    // try to reference as a "layer".
    const victimTar = join(victimDir, "leaked-layer.tar");
    const victimEntryDir = join(victimDir, "leaked");
    mkdirSync(victimEntryDir, { recursive: true });
    const leakedManifest = JSON.stringify({
      name: "victim-tar-package",
      version: "1.2.3",
      description: "SECRET-from-victim-tar",
    });
    writeFileSync(join(victimEntryDir, "package.json"), leakedManifest);
    await create(
      {
        cwd: victimDir,
        file: victimTar,
        portable: true,
      },
      ["leaked"],
    );
    writeFileSync(join(tempDir, "blobs", "sha256", "layer.tar"), "");
    writeFileSync(
      join(tempDir, "blobs", "sha256", "config.json"),
      JSON.stringify({ config: { WorkingDir: "/app" } }),
    );
    const traversalPrefix = relative(tempDir, victimTar)
      .split(sep)
      .map(() => "..")
      .join(sep);
    writeFileSync(
      manifestFile,
      JSON.stringify([
        {
          Config: join(traversalPrefix, "unrelated-host.json"),
          Layers: [join("blobs", "sha256", "layer.tar"), victimTar],
        },
      ]),
    );

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    // The traversal layer was skipped: its contents never landed in the
    // merged layers directory.
    assert.strictEqual(
      existsSync(join(allLayersExplodedDir, "leaked", "package.json")),
      false,
    );
    // lastLayerConfigFile resolved outside the archive is not read, so no
    // WorkingDir (not even the contained one) is honoured from it.
    assert.strictEqual(exportData.lastWorkingDir, "");
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
    rmSync(victimDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest rejects an OCI index descriptor digest that escapes the archive", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  const victimDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-victim-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "index.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    mkdirSync(join(tempDir, "blobs", "sha256"), { recursive: true });
    // An image manifest on the host, outside the extraction directory.
    const victimManifest = join(victimDir, "private-manifest.json");
    writeFileSync(
      victimManifest,
      JSON.stringify({
        config: { digest: "sha256:victim-config" },
        layers: [{ digest: "sha256:victim-layer" }],
      }),
    );
    writeFileSync(
      manifestFile,
      JSON.stringify({
        schemaVersion: 2,
        manifests: [
          {
            digest: `sha256:${relative(join(tempDir, "blobs", "sha256"), victimManifest)}`,
            mediaType: "application/vnd.oci.image.manifest.v1+json",
          },
        ],
      }),
    );

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    // The host file was never read, so none of its digests reach the manifest.
    assert.strictEqual(exportData.manifest.length, 1);
    assert.strictEqual(exportData.manifest[0].Config, undefined);
    assert.strictEqual(exportData.manifest[0].Layers, undefined);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
    rmSync(victimDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest rejects a WorkingDir that escapes the extracted layers", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  const secretDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-secret-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "manifest.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    writeFileSync(join(tempDir, "layer.tar"), "");
    writeFileSync(
      join(tempDir, "config.json"),
      JSON.stringify({
        config: { WorkingDir: join("..", "..", basename(secretDir)) },
      }),
    );
    writeFileSync(join(secretDir, "package.json"), "{}");
    writeFileSync(
      manifestFile,
      JSON.stringify([{ Config: "config.json", Layers: ["layer.tar"] }]),
    );

    const exportData = await extractFromManifest(
      manifestFile,
      {},
      tempDir,
      allLayersExplodedDir,
      {},
    );

    assert.strictEqual(exportData.lastWorkingDir, "");
    // The host directory outside the layers must not become a package path.
    assert.strictEqual(
      exportData.pkgPathList.some((p) => p.includes(basename(secretDir))),
      false,
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
    rmSync(secretDir, { force: true, recursive: true });
  }
});

/**
 * Write gzip-compressed layers that each hold one 40 KiB file under opt/, and
 * the manifest that names them. A layer counts for about 48 KiB of the budget.
 */
async function writeLayeredImage(workDir, imageDir, names) {
  const layers = [];
  for (const name of names) {
    mkdirSync(join(workDir, name, "opt"), { recursive: true });
    writeFileSync(join(workDir, name, "opt", name), Buffer.alloc(40 * 1024));
    await create(
      {
        cwd: join(workDir, name),
        file: join(imageDir, `${name}.tar.gz`),
        gzip: true,
        portable: true,
      },
      ["opt"],
    );
    layers.push(`${name}.tar.gz`);
  }
  writeFileSync(join(imageDir, "config.json"), "{}");
  writeFileSync(
    join(imageDir, "manifest.json"),
    JSON.stringify([{ Config: "config.json", Layers: layers }]),
  );
  return layers;
}

await it("exportArchive charges the archive and all its layers to one budget", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-budget-"));
  let exportData;
  try {
    const imageDir = join(workDir, "image");
    const archiveFile = join(workDir, "image.tar");
    mkdirSync(imageDir);
    const layers = await writeLayeredImage(workDir, imageDir, [
      "one",
      "two",
      "three",
    ]);
    await create({ cwd: imageDir, file: archiveFile, portable: true }, [
      "manifest.json",
      "config.json",
      ...layers,
    ]);

    // Room for the archive and one layer. No layer is over the limit by itself.
    await withEnv(
      { CDXGEN_MAX_IMAGE_EXTRACT_BYTES: String(100 * 1024) },
      async () => {
        exportData = await exportArchive(archiveFile, {});
      },
    );

    const optDir = join(exportData.allLayersExplodedDir, "opt");
    assert.strictEqual(existsSync(join(optDir, "one")), true);
    assert.strictEqual(existsSync(join(optDir, "two")), false);
    assert.strictEqual(existsSync(join(optDir, "three")), false);
  } finally {
    rmSync(workDir, { force: true, recursive: true });
    if (exportData?.allLayersDir) {
      rmSync(exportData.allLayersDir, { force: true, recursive: true });
    }
  }
});

await it("exportArchive stops before a small image unpacks out of proportion", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-budget-"));
  let exportData;
  try {
    const imageDir = join(workDir, "image");
    const archiveFile = join(workDir, "image.tar");
    mkdirSync(imageDir);
    // The start of a layer that goes on for 2 GiB
    const layer = Buffer.alloc(1024);
    new TarHeader({
      path: "opt/zeros",
      mode: 0o644,
      size: 2 * 1024 ** 3,
      type: "File",
    }).encode(layer);
    writeFileSync(join(imageDir, "layer.tar"), layer);
    writeFileSync(join(imageDir, "config.json"), "{}");
    writeFileSync(
      join(imageDir, "manifest.json"),
      JSON.stringify([{ Config: "config.json", Layers: ["layer.tar"] }]),
    );
    await create({ cwd: imageDir, file: archiveFile, portable: true }, [
      "manifest.json",
      "config.json",
      "layer.tar",
    ]);

    await withEnv({ CDXGEN_MAX_IMAGE_EXTRACT_BYTES: undefined }, async () => {
      exportData = await exportArchive(archiveFile, {});
    });

    assert.strictEqual(
      existsSync(join(exportData.allLayersExplodedDir, "opt", "zeros")),
      false,
    );
  } finally {
    rmSync(workDir, { force: true, recursive: true });
    if (exportData?.allLayersDir) {
      rmSync(exportData.allLayersDir, { force: true, recursive: true });
    }
  }
});

await it("extractFromManifest shares one budget among the layers when given none", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-budget-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    mkdirSync(allLayersExplodedDir);
    await writeLayeredImage(tempDir, tempDir, ["one", "two", "three"]);

    // Room for two layers
    await withEnv(
      { CDXGEN_MAX_IMAGE_EXTRACT_BYTES: String(100 * 1024) },
      async () => {
        await extractFromManifest(
          join(tempDir, "manifest.json"),
          {},
          tempDir,
          allLayersExplodedDir,
          {},
        );
      },
    );

    const optDir = join(allLayersExplodedDir, "opt");
    assert.strictEqual(existsSync(join(optDir, "one")), true);
    assert.strictEqual(existsSync(join(optDir, "two")), true);
    assert.strictEqual(existsSync(join(optDir, "three")), false);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

await it("extractFromManifest ignores a WorkingDir too long to exist in the extracted layers", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-docker-"));
  try {
    const allLayersExplodedDir = join(tempDir, "all-layers");
    const manifestFile = join(tempDir, "manifest.json");
    mkdirSync(allLayersExplodedDir, { recursive: true });
    writeFileSync(join(tempDir, "layer.tar"), "");
    writeFileSync(
      manifestFile,
      JSON.stringify([{ Config: "config.json", Layers: ["layer.tar"] }]),
    );
    const extract = (workingDir) => {
      writeFileSync(
        join(tempDir, "config.json"),
        JSON.stringify({ config: { WorkingDir: workingDir } }),
      );
      return extractFromManifest(
        manifestFile,
        {},
        tempDir,
        allLayersExplodedDir,
        {},
      );
    };

    let exportData = await extract("/app/deep");
    assert.strictEqual(
      exportData.lastWorkingDir,
      join(allLayersExplodedDir, "app", "deep"),
    );

    // No layer holds this directory. Searching it would still cost memory
    // quadratic in its number of segments.
    exportData = await extract(`/app${"/a".repeat(48000)}`);
    assert.strictEqual(exportData.lastWorkingDir, "");
    assert.strictEqual(
      exportData.pkgPathList.some((p) => p.length > 4096),
      false,
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

describe("addSkippedSrcFiles tests", () => {
  let testComponents;

  beforeEach(() => {
    testComponents = [
      {
        name: "node",
        version: "20",
        component: "node:20",
        purl: "pkg:oci/node@20?tag=20",
        type: "container",
        "bom-ref": "pkg:oci/node@20?tag=20",
        properties: [
          {
            name: "internal:SrcFile",
            value: "/some/project/Dockerfile",
          },
          {
            name: "oci:SrcImage",
            value: "node:20",
          },
        ],
      },
    ];
  });

  it("no matching additional src files", () => {
    addSkippedSrcFiles(
      [
        {
          image: "node:18",
          src: "/some/project/bitbucket-pipeline.yml",
        },
      ],
      testComponents,
    );

    assert.strictEqual(testComponents[0].properties.length, 2);
  });

  it("adds additional src files", () => {
    addSkippedSrcFiles(
      [
        {
          image: "node:20",
          src: "/some/project/bitbucket-pipeline.yml",
        },
      ],
      testComponents,
    );

    assert.equal(testComponents[0].properties.length, 3);
  });

  it("skips if same src file", () => {
    addSkippedSrcFiles(
      [
        {
          image: "node:20",
          src: "/some/project/Dockerfile",
        },
      ],
      testComponents,
    );

    assert.deepStrictEqual(testComponents[0].properties.length, 2);
  });

  it("updates only the components of the skipped image", () => {
    testComponents.push(
      {
        name: "python",
        version: "3.12",
        properties: [
          { name: "internal:SrcFile", value: "/some/project/Dockerfile" },
          { name: "oci:SrcImage", value: "python:3.12" },
        ],
      },
      { name: "no-src-image", version: "1.0", properties: [] },
    );
    addSkippedSrcFiles(
      [
        { image: "node:20", src: "/some/project/bitbucket-pipeline.yml" },
        { image: "node:20", src: "/some/project/bitbucket-pipeline.yml" },
        { image: "python:3.12", src: "/some/project/docker-compose.yml" },
        { image: "ruby:3.3", src: "/some/project/docker-compose.yml" },
      ],
      testComponents,
    );
    assert.deepStrictEqual(testComponents[0].properties, [
      { name: "internal:SrcFile", value: "/some/project/Dockerfile" },
      { name: "oci:SrcImage", value: "node:20" },
      {
        name: "internal:SrcFile",
        value: "/some/project/bitbucket-pipeline.yml",
      },
    ]);
    assert.deepStrictEqual(testComponents[1].properties, [
      { name: "internal:SrcFile", value: "/some/project/Dockerfile" },
      { name: "oci:SrcImage", value: "python:3.12" },
      { name: "internal:SrcFile", value: "/some/project/docker-compose.yml" },
    ]);
    assert.deepStrictEqual(testComponents[2].properties, []);
  });

  it("keeps a properties array shared by two components intact", () => {
    const shared = [
      { name: "internal:SrcFile", value: "/some/project/Dockerfile" },
      { name: "oci:SrcImage", value: "node:20" },
    ];
    const components = [
      { name: "a", properties: shared },
      { name: "b", properties: shared },
    ];
    addSkippedSrcFiles(
      [{ image: "node:20", src: "/some/project/compose.yml" }],
      components,
    );
    assert.strictEqual(shared.length, 2);
    for (const co of components) {
      assert.deepStrictEqual(co.properties.at(-1), {
        name: "internal:SrcFile",
        value: "/some/project/compose.yml",
      });
    }
  });

  it("handles many distinct skipped images", () => {
    // A manifest parsed twice turns every image it names into a skipped
    // entry, so both lists grow with the number of images.
    const imageCount = 20000;
    const components = [];
    const skipped = [];
    for (let i = 0; i < imageCount; i++) {
      components.push({
        name: `app${i}`,
        properties: [
          { name: "internal:SrcFile", value: "/p/bitbucket-pipelines.yml" },
          { name: "oci:SrcImage", value: `app${i}:1` },
        ],
      });
      skipped.push({ image: `app${i}:1`, src: "/p/bitbucket-pipelines.yml" });
    }
    addSkippedSrcFiles(skipped, components);
    assert.ok(components.every((co) => co.properties.length === 2));
  });
});

describe("extractTar keeps CA-store files and drops hostile entries", () => {
  it("keeps regular files under the former CA-store, sbin and systemd exclusions", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-"));
    try {
      const layerRoot = join(work, "layer");
      const entries = [
        "etc/ssl/certs/ca-certificates.crt",
        "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "var/lib/ca-certificates/ca-bundle.pem",
        "usr/lib/jvm/java/lib/security/cacerts",
        "etc/ssl/certs/ssl-cert-snakeoil.pem",
        "usr/sbin/anacron",
        "usr/lib/systemd/system/anacron.service",
        "etc/shadow",
        "etc/os-release",
      ];
      for (const entry of entries) {
        mkdirSync(join(layerRoot, entry, ".."), { recursive: true });
        writeFileSync(join(layerRoot, entry), "content");
      }
      const tarPath = join(work, "image.tar");
      await create({ cwd: layerRoot, file: tarPath }, entries);
      const outDir = join(work, "out");
      mkdirSync(outDir);
      const ok = await extractTar(tarPath, outDir, {});
      assert.ok(ok, "extraction succeeds");
      for (const kept of entries.filter((entry) => entry !== "etc/shadow")) {
        assert.ok(existsSync(join(outDir, kept)), `${kept} is kept`);
      }
      assert.ok(
        !existsSync(join(outDir, "etc/shadow")),
        "etc/shadow is still dropped",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("drops symlinked CA entries while keeping the regular files", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-symlink-"));
    try {
      const layerRoot = join(work, "layer");
      const certDir = join(layerRoot, "etc/ssl/certs");
      mkdirSync(certDir, { recursive: true });
      writeFileSync(join(certDir, "real.pem"), "x");
      // Hash-named symlink farms were the original reason CA directories
      // were excluded from extraction.
      symlinkSync("real.pem", join(certDir, "09f0ff00.0"));
      const tarPath = join(work, "image.tar");
      await create({ cwd: layerRoot, file: tarPath, follow: false }, [
        "etc/ssl/certs/real.pem",
        "etc/ssl/certs/09f0ff00.0",
      ]);
      const outDir = join(work, "out");
      mkdirSync(outDir);
      assert.ok(await extractTar(tarPath, outDir, {}));
      assert.ok(
        existsSync(join(outDir, "etc/ssl/certs/real.pem")),
        "regular file kept",
      );
      assert.ok(
        !existsSync(join(outDir, "etc/ssl/certs/09f0ff00.0")),
        "symlink entry dropped by type",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("extractTar reconstructs hard-linked package manifests", () => {
  it("copies a hard-linked package.json from its in-layer target", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-hardlink-"));
    try {
      // pnpm hard-links every installed package.json out of its
      // content-addressed store. The store file sorts first, exactly as in
      // an image layer of such an install.
      const layerRoot = join(work, "layer");
      mkdirSync(join(layerRoot, "a-store"), { recursive: true });
      const storeFile = join(layerRoot, "a-store", "linked-pkg.json");
      writeFileSync(storeFile, '{"name":"linked-pkg","version":"2.0.0"}');
      const pkgDir = join(layerRoot, "app/node_modules/linked-pkg");
      mkdirSync(pkgDir, { recursive: true });
      linkSync(storeFile, join(pkgDir, "package.json"));
      const tarPath = join(work, "image.tar");
      await create(
        { cwd: layerRoot, file: tarPath, follow: false, portable: true },
        ["a-store/linked-pkg.json", "app/node_modules/linked-pkg/package.json"],
      );
      const outDir = join(work, "out");
      mkdirSync(outDir);
      assert.ok(await extractTar(tarPath, outDir, {}));
      const manifest = join(outDir, "app/node_modules/linked-pkg/package.json");
      assert.ok(existsSync(manifest), "hard-linked manifest reconstructed");
      assert.equal(
        readFileSync(manifest, "utf-8"),
        '{"name":"linked-pkg","version":"2.0.0"}',
        "reconstructed manifest carries the target's content",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("leaves hard links to files a scan does not read alone", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-hardlink2-"));
    try {
      const layerRoot = join(work, "layer");
      mkdirSync(join(layerRoot, "a-store"), { recursive: true });
      const storeFile = join(layerRoot, "a-store", "linked-pkg.js");
      writeFileSync(storeFile, "module.exports = {};");
      const pkgDir = join(layerRoot, "app/node_modules/linked-pkg");
      mkdirSync(pkgDir, { recursive: true });
      linkSync(storeFile, join(pkgDir, "index.js"));
      const tarPath = join(work, "image.tar");
      await create(
        { cwd: layerRoot, file: tarPath, follow: false, portable: true },
        ["a-store/linked-pkg.js", "app/node_modules/linked-pkg/index.js"],
      );
      const outDir = join(work, "out");
      mkdirSync(outDir);
      assert.ok(await extractTar(tarPath, outDir, {}));
      assert.ok(
        !existsSync(join(outDir, "app/node_modules/linked-pkg/index.js")),
        "bulk module files are not copied",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("drops a hard link whose target escapes the layer", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-hardlink3-"));
    try {
      mkdirSync(join(work, "layer/app/node_modules/linked-pkg"), {
        recursive: true,
      });
      // node-tar's packer normalises the linkpath, so write the header of a
      // link out of the layer by hand, as a hostile layer could.
      const header = new TarHeader({
        path: "app/node_modules/linked-pkg/package.json",
        linkpath: "../../../outside/store.json",
        type: "Link",
        mode: 0o644,
        size: 0,
        mtime: new Date(0),
      });
      header.encode();
      const tarPath = join(work, "image.tar");
      writeFileSync(tarPath, Buffer.concat([header.block, Buffer.alloc(1024)]));
      const outDir = join(work, "out");
      mkdirSync(outDir);
      assert.ok(await extractTar(tarPath, outDir, {}));
      assert.ok(
        !existsSync(join(outDir, "app/node_modules/linked-pkg/package.json")),
        "no file is written for an escaping link target",
      );
      assert.ok(
        !existsSync(join(work, "outside")),
        "nothing was copied outside the layer root",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("does not write through a symbolic link already in the extract root", async () => {
    if (isWin) {
      return;
    }
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-hardlink4-"));
    try {
      const outside = join(work, "outside");
      mkdirSync(outside);
      const outDir = join(work, "out");
      mkdirSync(outDir);
      // An earlier extraction into the same root left a link to the host.
      symlinkSync(outside, join(outDir, "evil"));
      const content = Buffer.from('{"name":"evil","version":"1.0.0"}');
      const fileHeader = new TarHeader({
        path: "a-store/pkg.json",
        type: "File",
        mode: 0o644,
        size: content.length,
        mtime: new Date(0),
      });
      fileHeader.encode();
      const padding = Buffer.alloc((512 - (content.length % 512)) % 512);
      const linkHeader = new TarHeader({
        path: "evil/package.json",
        linkpath: "a-store/pkg.json",
        type: "Link",
        mode: 0o644,
        size: 0,
        mtime: new Date(0),
      });
      linkHeader.encode();
      const tarPath = join(work, "image.tar");
      writeFileSync(
        tarPath,
        Buffer.concat([
          fileHeader.block,
          content,
          padding,
          linkHeader.block,
          Buffer.alloc(1024),
        ]),
      );
      await extractTar(tarPath, outDir, {});
      assert.ok(
        existsSync(join(outDir, "a-store/pkg.json")),
        "the link target was extracted",
      );
      assert.ok(
        !existsSync(join(outside, "package.json")),
        "nothing was written through the symbolic link",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("stripAbsolutePath", () => {
  it("strips unix, windows, UNC and extended-length roots", () => {
    assert.strictEqual(stripAbsolutePath("/"), "");
    assert.strictEqual(stripAbsolutePath("/etc/passwd"), "etc/passwd");
    assert.strictEqual(stripAbsolutePath("///etc//passwd"), "etc//passwd");
    assert.strictEqual(stripAbsolutePath("C:\\Windows\\x"), "Windows\\x");
    assert.strictEqual(stripAbsolutePath("c:../foo"), "../foo");
    assert.strictEqual(stripAbsolutePath("//?/C:/path"), "path");
    assert.strictEqual(stripAbsolutePath("\\\\srv\\share\\x"), "x");
    assert.strictEqual(stripAbsolutePath("//srv/share/x"), "srv/share/x");
    assert.strictEqual(stripAbsolutePath("usr/lib"), "usr/lib");
  });

  it("takes linear time on a long run of separators", () => {
    assert.strictEqual(stripAbsolutePath("/".repeat(200000)), "");
    assert.strictEqual(stripAbsolutePath("\\".repeat(200000)), "");
    assert.strictEqual(stripAbsolutePath(`/${"c:".repeat(50000)}x`), "x");
  });
});

describe("extractTar drops entries with overlong names", () => {
  it("ignores a name no file system could hold without stalling", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-tarfilter-long-"));
    try {
      // node-tar's packer rewrites such a name, so write the pax header that
      // carries it by hand: a directory entry named with 200000 slashes,
      // followed by a regular file.
      const longDir = new Header({
        path: "x",
        type: "Directory",
        mode: 0o755,
        size: 0,
        mtime: new Date(0),
      });
      longDir.encode();
      const content = "ID=test";
      const file = new Header({
        path: "etc/os-release",
        type: "File",
        mode: 0o644,
        size: content.length,
        mtime: new Date(0),
      });
      file.encode();
      const body = Buffer.alloc(512);
      body.write(content);
      const tarPath = join(work, "image.tar");
      writeFileSync(
        tarPath,
        Buffer.concat([
          new Pax({ path: "/".repeat(200000) }).encode(),
          longDir.block,
          file.block,
          body,
          Buffer.alloc(1024),
        ]),
      );
      const outDir = join(work, "out");
      mkdirSync(outDir);
      assert.ok(await extractTar(tarPath, outDir, {}), "extraction succeeds");
      assert.strictEqual(
        readFileSync(join(outDir, "etc/os-release"), "utf8"),
        "ID=test",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("extractFromManifest applies layer whiteouts", () => {
  const buildImage = async (work, layers) => {
    // layers: array of { files: {relPath: content}, preservePaths?: bool,
    // compress?: (Buffer) => Buffer, name?: string }
    const blobDir = join(work, "blobs", "sha256");
    mkdirSync(blobDir, { recursive: true });
    const names = [];
    let index = 0;
    for (const layer of layers) {
      const root = join(work, `layer-src-${index}`);
      mkdirSync(root, { recursive: true });
      const entries = [];
      for (const [rel, content] of Object.entries(layer.files)) {
        if (rel.split("/").includes("..") || rel.startsWith("/")) {
          continue;
        }
        mkdirSync(join(root, rel, ".."), { recursive: true });
        writeFileSync(join(root, rel), content);
        entries.push(rel);
      }
      const name = layer.name || `layer${index}.tar`;
      const file = join(blobDir, name);
      if (layer.rawNames) {
        // hostile names cannot be created on disk: write entries from
        // existing files under a rewritten path
        const src = join(root, "payload");
        writeFileSync(src, "");
        await create(
          {
            cwd: root,
            file,
            preservePaths: true,
            onWriteEntry: (entry) => {
              if (entry.path === "payload") {
                entry.path = layer.rawNames[0];
              }
            },
          },
          ["payload", ...entries],
        );
      } else {
        await create({ cwd: root, file }, entries);
      }
      if (layer.compress) {
        writeFileSync(file, layer.compress(readFileSync(file)));
      }
      names.push(`blobs/sha256/${name}`);
      index += 1;
    }
    const manifestFile = join(work, "manifest.json");
    writeFileSync(manifestFile, JSON.stringify([{ Layers: names }]));
    return manifestFile;
  };
  const run = async (layers, seed) => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-whiteout-"));
    const out = join(work, "all-layers");
    mkdirSync(out, { recursive: true });
    if (seed) {
      seed(work);
    }
    const manifestFile = await buildImage(work, layers);
    await extractFromManifest(manifestFile, {}, work, out, {});
    return { work, out };
  };

  it("removes a file whited out by a later layer", async () => {
    const { work, out } = await run([
      {
        files: { "etc/ssl/certs/gone.pem": "a", "etc/ssl/certs/keep.pem": "b" },
      },
      { files: { "etc/ssl/certs/.wh.gone.pem": "" } },
    ]);
    try {
      assert.ok(!existsSync(join(out, "etc/ssl/certs/gone.pem")));
      assert.ok(existsSync(join(out, "etc/ssl/certs/keep.pem")));
      assert.ok(!existsSync(join(out, "etc/ssl/certs/.wh.gone.pem")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("removes a whited-out directory", async () => {
    const { work, out } = await run([
      {
        files: { "opt/app/a.pem": "a", "opt/app/sub/b.pem": "b", "opt/o": "c" },
      },
      { files: { "opt/.wh.app": "" } },
    ]);
    try {
      assert.ok(!existsSync(join(out, "opt/app")));
      assert.ok(existsSync(join(out, "opt/o")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("makes a directory opaque but keeps files of the same layer", async () => {
    const { work, out } = await run([
      {
        files: { "etc/ssl/certs/old1.pem": "a", "etc/ssl/certs/old2.pem": "b" },
      },
      {
        files: {
          "etc/ssl/certs/.wh..wh..opq": "",
          "etc/ssl/certs/new.pem": "n",
        },
      },
    ]);
    try {
      assert.ok(!existsSync(join(out, "etc/ssl/certs/old1.pem")));
      assert.ok(!existsSync(join(out, "etc/ssl/certs/old2.pem")));
      assert.ok(existsSync(join(out, "etc/ssl/certs/new.pem")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("applies the whiteouts of gzip and zstd layers", async () => {
    for (const compress of [gzipSync, zstdCompressSync]) {
      const { work, out } = await run([
        {
          files: {
            "etc/ssl/certs/gone.pem": "a",
            "etc/ssl/certs/keep.pem": "b",
          },
        },
        {
          files: {
            "etc/ssl/certs/.wh.gone.pem": "",
            "etc/ssl/certs/new.pem": "n",
          },
          compress,
        },
      ]);
      try {
        assert.ok(!existsSync(join(out, "etc/ssl/certs/gone.pem")));
        assert.ok(existsSync(join(out, "etc/ssl/certs/keep.pem")));
        assert.ok(existsSync(join(out, "etc/ssl/certs/new.pem")));
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    }
  });

  it("does not apply the whiteouts of a brotli layer, which is not extracted either", async () => {
    const { work, out } = await run([
      { files: { "etc/ssl/certs/gone.pem": "a" } },
      {
        files: {
          "etc/ssl/certs/.wh.gone.pem": "",
          "etc/ssl/certs/new.pem": "n",
        },
        compress: brotliCompressSync,
        name: "layer1.tar.br",
      },
    ]);
    try {
      assert.ok(existsSync(join(out, "etc/ssl/certs/gone.pem")));
      assert.ok(!existsSync(join(out, "etc/ssl/certs/new.pem")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("a file re-added after a whiteout in a still later layer survives", async () => {
    const { work, out } = await run([
      { files: { "x/f": "1" } },
      { files: { "x/.wh.f": "" } },
      { files: { "x/f": "3" } },
    ]);
    try {
      assert.ok(existsSync(join(out, "x/f")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("replaced package database keeps the newest content", async () => {
    const { work, out } = await run([
      { files: { "var/lib/dpkg/status": "Package: old\n" } },
      { files: { "var/lib/dpkg/.wh.status": "" } },
      { files: { "var/lib/dpkg/status": "Package: new\n" } },
    ]);
    try {
      assert.strictEqual(
        readFileSync(join(out, "var/lib/dpkg/status"), "utf8"),
        "Package: new\n",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("a whiteout that cannot be applied does not drop its layer", async () => {
    const { work, out } = await run([
      { files: { "keep/a": "1" } },
      {
        files: { "keep/new": "2" },
        rawNames: [`keep/.wh.${"A".repeat(300)}`],
      },
    ]);
    try {
      assert.ok(existsSync(join(out, "keep/a")));
      assert.ok(existsSync(join(out, "keep/new")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("never removes anything outside the extraction root", async () => {
    for (const hostile of [
      ".wh.../../victim",
      "a/.wh.../../../victim",
      "../.wh.victim",
      "a/../../.wh.victim",
      "/../.wh.victim",
    ]) {
      const { work, out } = await run(
        [{ files: { "keep/me": "x" } }, { files: {}, rawNames: [hostile] }],
        (w) => writeFileSync(join(w, "victim"), "precious"),
      );
      try {
        assert.ok(
          existsSync(join(work, "victim")),
          `victim survives ${hostile}`,
        );
        assert.ok(existsSync(join(out, "keep/me")), `keep survives ${hostile}`);
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    }
  });

  it("extracts a layer the manifest lists repeatedly once, where it is listed last", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-whiteout-"));
    const out = join(work, "all-layers");
    mkdirSync(out, { recursive: true });
    try {
      const manifestFile = await buildImage(work, [
        { files: { "app/a": "first", "app/kept": "k" } },
        { files: { "app/a": "second", "app/b": "b", "app/.wh.kept": "" } },
      ]);
      const first = "blobs/sha256/layer0.tar";
      const second = "blobs/sha256/layer1.tar";
      // a second name for the first layer's file, as a hard link or another spelling of its
      // path is on a case-insensitive file system
      const alias = "blobs/sha256/layer0-alias.tar";
      linkSync(join(work, first), join(work, alias));
      writeFileSync(
        manifestFile,
        JSON.stringify([
          { Layers: [first, first, second, `./${first}`, alias, first] },
        ]),
      );
      const tar = await import("tar");
      let extractions = 0;
      // Strict, because the merge of a partial mock cannot write the
      // `delete` export of tar.
      const dockerModule = await esmock(
        "./docker.js",
        {
          tar: {
            t: tar.t,
            x: (tarOptions) => {
              extractions += 1;
              return tar.x(tarOptions);
            },
          },
        },
        {},
        { strict: true },
      );
      await dockerModule.extractFromManifest(manifestFile, {}, work, out, {});
      assert.strictEqual(extractions, 2);
      // the merged tree is the one that extracting every entry produces
      assert.strictEqual(readFileSync(join(out, "app/a"), "utf-8"), "first");
      assert.strictEqual(readFileSync(join(out, "app/b"), "utf-8"), "b");
      assert.strictEqual(readFileSync(join(out, "app/kept"), "utf-8"), "k");
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("does not follow a symlinked parent directory when removing", async () => {
    const { work, out } = await run(
      [{ files: { "keep/me": "x" } }],
      () => undefined,
    );
    try {
      const outside = join(work, "outside");
      mkdirSync(outside);
      writeFileSync(join(outside, "target.pem"), "x");
      symlinkSync(outside, join(out, "link"));
      const layer2 = join(work, "blobs", "sha256", "layer1.tar");
      const root = join(work, "l2");
      mkdirSync(join(root, "link"), { recursive: true });
      writeFileSync(join(root, "link", ".wh.target.pem"), "");
      await create({ cwd: root, file: layer2 }, ["link/.wh.target.pem"]);
      writeFileSync(
        join(work, "manifest.json"),
        JSON.stringify([{ Layers: ["blobs/sha256/layer1.tar"] }]),
      );
      await extractFromManifest(join(work, "manifest.json"), {}, work, out, {});
      assert.ok(existsSync(join(outside, "target.pem")));
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("two-layer OCI archive with a whited-out CA", () => {
  it("keeps the removed CA out of the extracted tree and the CBOM", async () => {
    const { createCryptoCertsBom } = await import("../cli/managedBom.js");
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    const exportData = await exportArchive(
      join("test", "data", "oci-whiteout", "whiteout-image.tar"),
      {},
    );
    const root = exportData?.allLayersExplodedDir;
    assert.ok(root, "archive extracted");
    try {
      assert.ok(!existsSync(join(root, "etc/ssl/certs/removed.crt")));
      assert.ok(existsSync(join(root, "etc/ssl/certs/kept.crt")));
      assert.ok(!existsSync(join(root, "opt/certs/old.crt")), "opaque dir");
      assert.ok(existsSync(join(root, "opt/certs/new.crt")));
      const bom = await createCryptoCertsBom(root, {
        multiProject: true,
        allLayersExplodedDir: root,
      });
      const names = bom.bomJson.components
        .filter((c) => c.cryptoProperties?.assetType === "certificate")
        .map((c) => c.name)
        .sort();
      assert.deepStrictEqual(names, ["Demo Root B", "api.example.test"]);
      const fallback = collectRootfsCertificates(root)
        .components.filter(
          (c) => c.cryptoProperties?.assetType === "certificate",
        )
        .map((c) => c.name)
        .sort();
      assert.ok(!fallback.includes("Demo Root A"));
    } finally {
      rmSync(exportData.allLayersDir, { recursive: true, force: true });
    }
  });
});

describe("imageGemDirs()", () => {
  it("reads GEM_HOME, GEM_PATH and BUNDLE_PATH from the image config", () => {
    assert.deepStrictEqual(
      imageGemDirs([
        "PATH=/usr/local/bin",
        "GEM_HOME=/usr/local/bundle",
        "GEM_PATH=/opt/gems:/usr/local/bundle/",
        "BUNDLE_PATH=relative/bundle",
        "BUNDLE_APP_CONFIG=/usr/local/bundle",
      ]),
      ["/opt/gems", "/usr/local/bundle"],
    );
  });

  it("refuses paths that could leave the image root", () => {
    assert.deepStrictEqual(
      imageGemDirs(["GEM_HOME=/usr/../../etc", "GEM_PATH=/", "BUNDLE_PATH"]),
      [],
    );
    // join() on Windows also splits on a backslash
    assert.deepStrictEqual(
      imageGemDirs([
        "GEM_HOME=/x\\..\\..\\Users\\Public",
        "GEM_PATH=/gems\\..:/opt/a\\b",
      ]),
      ["/opt/a\\b"],
    );
    assert.deepStrictEqual(imageGemDirs(undefined), []);
  });

  it("normalizes each path and refuses the root and broad system directories", () => {
    assert.deepStrictEqual(
      imageGemDirs([
        "GEM_HOME=/.",
        "GEM_PATH=//usr/:/usr/local/./:/var//:/opt/:/home",
        "BUNDLE_PATH=/usr/local//bundle/./",
      ]),
      ["/usr/local/bundle"],
    );
    const many = Array.from({ length: 40 }, (_, i) => `/gems/${100 + i}`);
    assert.strictEqual(imageGemDirs([`GEM_PATH=${many.join(":")}`]).length, 16);
  });
});

describe("imagePythonDirs()", () => {
  it("reads PYTHONPATH and PYTHONUSERBASE from the image config", () => {
    assert.deepStrictEqual(
      imagePythonDirs([
        "PATH=/usr/local/bin",
        "PYTHONPATH=/app/deps:/opt/pylibs/",
        "PYTHONUSERBASE=/u/base",
        "PYTHONUNBUFFERED=1",
      ]),
      ["/app/deps", "/opt/pylibs", "/u/base"],
    );
  });

  it("refuses paths that could leave the image root", () => {
    assert.deepStrictEqual(
      imagePythonDirs(["PYTHONPATH=../etc:/a/../../b", "PYTHONUSERBASE"]),
      [],
    );
    assert.deepStrictEqual(imagePythonDirs(undefined), []);
  });

  it("refuses the root and broad system directories, and caps the list", () => {
    assert.deepStrictEqual(
      imagePythonDirs(["PYTHONPATH=/usr:/var:/opt:/deps"]),
      ["/deps"],
    );
    const many = Array.from({ length: 40 }, (_, i) => `/pylibs/${100 + i}`);
    assert.strictEqual(
      imagePythonDirs([`PYTHONPATH=${many.join(":")}`]).length,
      16,
    );
  });
});

describe("getPkgPathList()", () => {
  it("scans the official Ruby image's GEM_HOME and the image's own gem dirs", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-gempaths-"));
    try {
      mkdirSync(join(root, "usr/local/bundle/gems"), { recursive: true });
      mkdirSync(join(root, "srv/gems/gems"), { recursive: true });
      const pathList = getPkgPathList(
        {
          allLayersExplodedDir: root,
          allLayersDir: root,
          inspectData: { Config: { Env: ["GEM_HOME=/srv/gems"] } },
        },
        "/app",
      );
      for (const dir of ["usr/local/bundle", "srv/gems"]) {
        assert.ok(
          pathList.includes(join(root, dir)),
          `${dir} is scanned: ${pathList.join(", ")}`,
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps every gem directory inside the extracted layers", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-gempaths-"));
    try {
      // join() on Windows also splits on a backslash
      const pathList = getPkgPathList(
        {
          allLayersExplodedDir: root,
          allLayersDir: root,
          inspectData: {
            Config: {
              Env: [
                "GEM_HOME=/x\\..\\..\\..\\..\\..\\..\\..\\..\\Users\\Public",
              ],
            },
          },
        },
        join(root, "app"),
      );
      assert.deepStrictEqual(
        pathList.filter((p) => !p.startsWith(root)),
        [],
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("getPkgPathList() web application directories", () => {
  const withRootfs = (dirs, files, fn) => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-webdirs-"));
    const root = join(work, "rootfs");
    try {
      for (const dir of dirs) {
        mkdirSync(join(root, dir), { recursive: true });
      }
      for (const file of files) {
        writeFileSync(join(root, file), "{}");
      }
      return fn(root, work);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  };
  const list = (root, lastWorkingDir) =>
    getPkgPathList(
      { allLayersExplodedDir: root, allLayersDir: root },
      lastWorkingDir,
    );
  const webPaths = (root, pathList) =>
    pathList
      .filter((p) => p.startsWith(join(root, "var", "www")))
      .map((p) => relative(root, p).split(sep).join("/"));

  it("lists each directory under /var/www, and /srv without a working directory", () => {
    withRootfs(
      ["var/www/FreshRSS", "var/www/html", "srv/www/FreshRSS"],
      ["var/www/readme.txt"],
      (root) => {
        const pathList = list(root, undefined);
        assert.deepStrictEqual(webPaths(root, pathList), [
          "var/www/FreshRSS",
          "var/www/html",
        ]);
        assert.ok(pathList.includes(join(root, "srv")));
      },
    );
  });

  it("lists /var/www only when it holds a manifest itself", () => {
    for (const manifest of ["composer.json", "composer.lock", "package.json"]) {
      withRootfs(["var/www/html"], [`var/www/${manifest}`], (root) => {
        assert.deepStrictEqual(webPaths(root, list(root, undefined)), [
          "var/www",
          "var/www/html",
        ]);
      });
    }
  });

  it("lists /var/www when a WordPress site is installed in it", () => {
    for (const directory of ["wp-content", "wp-includes"]) {
      withRootfs([`var/www/${directory}`], [], (root) => {
        const paths = webPaths(root, list(root, undefined));
        assert.ok(paths.includes("var/www"));
        assert.ok(paths.includes(`var/www/${directory}`));
      });
    }
  });

  it("lists /var/www when it holds an index.php file", () => {
    withRootfs(["var/www/core"], ["var/www/index.php"], (root) => {
      assert.deepStrictEqual(webPaths(root, list(root, undefined)), [
        "var/www",
        "var/www/core",
        "var/www/html",
      ]);
    });
    withRootfs(["var/www/index.php"], [], (root) => {
      assert.deepStrictEqual(webPaths(root, list(root, undefined)), [
        "var/www/html",
        "var/www/index.php",
      ]);
    });
  });

  it("lists /var/www once in place of more than 64 directories", () => {
    const apps = Array.from({ length: 65 }, (_, i) => `var/www/app${i}`);
    withRootfs(apps.slice(0, 64), [], (root) => {
      assert.strictEqual(webPaths(root, list(root, undefined)).length, 65);
    });
    // An index.php adds the web root and does not count towards the limit.
    withRootfs(apps.slice(0, 64), ["var/www/index.php"], (root) => {
      assert.strictEqual(webPaths(root, list(root, undefined)).length, 66);
    });
    withRootfs(apps, [], (root) => {
      assert.deepStrictEqual(webPaths(root, list(root, undefined)), [
        "var/www",
        "var/www/html",
      ]);
    });
  });

  it("does not follow links out of the root filesystem", () => {
    if (process.platform === "win32") {
      return;
    }
    withRootfs(["var/www"], [], (root, work) => {
      for (const dir of ["app", "html"]) {
        mkdirSync(join(work, "outside", dir), { recursive: true });
      }
      symlinkSync(join(work, "outside"), join(root, "var", "www", "linked"));
      assert.deepStrictEqual(webPaths(root, list(root, undefined)), [
        "var/www/html",
      ]);
      rmSync(join(root, "var", "www"), { recursive: true });
      symlinkSync(join(work, "outside"), join(root, "var", "www"));
      assert.deepStrictEqual(webPaths(root, list(root, undefined)), []);
    });
  });

  it("lists a working directory under /var/www once", () => {
    withRootfs(["var/www/FreshRSS"], [], (root) => {
      const workDir = join(root, "var", "www", "FreshRSS");
      for (const lastWorkingDir of [workDir, `${workDir}${sep}`]) {
        assert.deepStrictEqual(webPaths(root, list(root, lastWorkingDir)), [
          "var/www/FreshRSS",
          "var/www/html",
        ]);
      }
    });
  });

  it("lists the same directories for a live system", async () => {
    const entry = (name) => ({ name, isDirectory: () => true });
    const { getPkgPathList: livePathList } = await esmock("./docker.js", {
      "node:fs": {
        readdirSync: (dir) =>
          dir === join("/var/www") ? [entry("FreshRSS")] : [],
      },
      // Keeps the walk of the host's own directories out of the test
      "./containerutils.js": {
        getDirs: () => [],
        getOnlyDirs: () => [],
        getOnlyDirsMulti: () => ({
          node_modules: [],
          "site-packages": [],
          gems: [],
          ".cargo": [],
          ".composer": [],
        }),
      },
    });
    const pathList = livePathList(
      { allLayersExplodedDir: "", allLayersDir: "" },
      undefined,
    );
    for (const dir of ["/var/www/FreshRSS", "/var/www/html", "/srv"]) {
      assert.ok(pathList.includes(join(dir)), `${dir}: ${pathList.join(", ")}`);
    }
  });
});

describe("dockerPullTimeoutMs()", () => {
  it("defaults to 30 minutes and reads CDXGEN_DOCKER_PULL_TIMEOUT_MS", () => {
    const previous = process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS;
    try {
      delete process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS;
      assert.strictEqual(dockerPullTimeoutMs(), 30 * 60 * 1000);
      process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS = "120000";
      assert.strictEqual(dockerPullTimeoutMs(), 120000);
      process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS = "not-a-number";
      assert.strictEqual(dockerPullTimeoutMs(), 30 * 60 * 1000);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS;
      } else {
        process.env.CDXGEN_DOCKER_PULL_TIMEOUT_MS = previous;
      }
    }
  });
});

describe("containerExportHint()", () => {
  const hostArch = { x64: "amd64", arm64: "arm64" }[process.arch];
  const otherArch = hostArch === "amd64" ? "arm64" : "amd64";
  it("names a platform mismatch and the pull that fixes it", () => {
    if (!hostArch) {
      return;
    }
    const hint = containerExportHint(
      { Architecture: otherArch, Os: "linux" },
      "eclipse-temurin:21.0.5_11-jre",
    );
    assert.match(hint, new RegExp(`built for linux/${otherArch}`));
    assert.match(
      hint,
      new RegExp(
        `docker pull --platform linux/${hostArch} eclipse-temurin:21.0.5_11-jre`,
      ),
    );
  });
  it("says nothing for an image of the host's platform or an unknown one", () => {
    if (!hostArch) {
      return;
    }
    assert.strictEqual(
      containerExportHint({ Architecture: hostArch, Os: "linux" }, "x"),
      "",
    );
    assert.strictEqual(containerExportHint(undefined, "x"), "");
  });
  it("names the pull when the engine found nothing for the host", () => {
    const hint = containerExportHint({ Architecture: "", Os: "" }, "app:1");
    assert.match(hint, /has no content for the platform of this host/);
    assert.match(hint, /docker pull --platform linux\/\S+ app:1/);
  });

  it("leaves out a gem dir too long to exist in the image", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-gempaths-"));
    try {
      const pathList = getPkgPathList(
        {
          allLayersExplodedDir: root,
          allLayersDir: root,
          inspectData: {
            Config: {
              Env: [
                `GEM_HOME=/gems${"/a".repeat(48000)}`,
                "BUNDLE_PATH=/srv/bundle",
              ],
            },
          },
        },
        "/app",
      );
      assert.ok(pathList.includes(join(root, "srv/bundle")));
      assert.strictEqual(
        pathList.some((p) => p.length > 4096),
        false,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("leaves out system directories that are links out of the root filesystem", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-rootfs-links-"));
    try {
      const root = join(work, "rootfs");
      const outside = join(work, "outside");
      mkdirSync(join(outside, "billing", "node_modules"), { recursive: true });
      mkdirSync(join(outside, "lib", "python3", "site-packages"), {
        recursive: true,
      });
      mkdirSync(join(root, "var", "opt", "app", "node_modules"), {
        recursive: true,
      });
      mkdirSync(join(root, "usr"), { recursive: true });
      mkdirSync(join(root, "home", "app"), { recursive: true });
      // opt -> var/opt stays inside, the others point at the scanning machine
      symlinkSync(join("var", "opt"), join(root, "opt"));
      symlinkSync(outside, join(root, "root"));
      symlinkSync(join(outside, "lib"), join(root, "usr", "lib"));
      symlinkSync(outside, join(root, "usr", "local"));
      symlinkSync(outside, join(root, "Python3"));
      symlinkSync(join(outside, "billing"), join(root, "home", "app", "live"));
      const pathList = getPkgPathList(
        { allLayersExplodedDir: root, allLayersDir: root },
        undefined,
      );
      for (const dir of ["root", "usr/lib", "usr/local/lib"]) {
        assert.ok(
          !pathList.includes(join(root, dir)),
          `${dir} is not scanned: ${pathList.join(", ")}`,
        );
      }
      assert.deepStrictEqual(
        pathList.filter((p) => /node_modules|site-packages/.test(p)),
        [join(root, "opt", "app", "node_modules")],
      );
      for (const dir of ["opt", "home", "usr/lib64"]) {
        assert.ok(
          pathList.includes(join(root, dir)),
          `${dir} is scanned: ${pathList.join(", ")}`,
        );
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
