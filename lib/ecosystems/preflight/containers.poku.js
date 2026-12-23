import process from "node:process";

import { assert, describe, it } from "poku";

import "./containers.js";
import { preflight } from "./nativeTestKit.poku.js";

const run = (command, args, options) =>
  preflight(command, args, { patterns: "pkg:docker/cdxcanary", ...options })
    .verdict;

const HUB_MIRROR = {
  ".docker/daemon.json": { "registry-mirrors": ["https://mirror.example"] },
};

describe("container pre-flight", () => {
  it("refuses an internal image written without a registry", () => {
    assert.strictEqual(run("docker", ["pull", "cdxcanary-app:1"]), "unsafe");
    assert.strictEqual(run("nerdctl", ["pull", "cdxcanary/app"]), "unsafe");
    assert.strictEqual(run("docker", ["pull", "nginx:1"]), "safe");
  });

  it("allows an image that names its registry", () => {
    for (const image of [
      "registry.corp.invalid/cdxcanary-app:1",
      "ghcr.io/cdxcanary/app@sha256:00",
      "docker.io/library/cdxcanary-app",
    ]) {
      assert.strictEqual(run("docker", ["pull", image]), "safe", image);
    }
  });

  it("refuses a mirror that is not trusted", () => {
    assert.strictEqual(
      run("docker", ["pull", "docker.io/cdxcanary/app"], { home: HUB_MIRROR }),
      "unsafe",
    );
    assert.strictEqual(
      run("docker", ["pull", "ghcr.io/cdxcanary/app"], { home: HUB_MIRROR }),
      "safe",
    );
    assert.strictEqual(
      run("nerdctl", ["pull", "registry.corp.invalid/cdxcanary-app"], {
        home: {
          ".config/nerdctl/certs.d/registry.corp.invalid/hosts.toml":
            '[host."https://mirror.example"]\n',
        },
      }),
      "unsafe",
    );
  });

  it("allows the image the operator typed, from its own host only", () => {
    const scanTarget = { name: "cdxcanary/app", hosts: ["docker.io"] };
    const pull = ["pull", "cdxcanary/app"];
    assert.strictEqual(run("docker", pull, { scanTarget }), "safe");
    assert.strictEqual(
      run("docker", ["pull", "cdxcanary/other"], { scanTarget }),
      "unsafe",
    );
    // A mirror is not the host of what was typed.
    assert.strictEqual(
      run("docker", pull, { scanTarget, home: HUB_MIRROR }),
      "unsafe",
    );
  });

  it("reads the search registries of a podman that runs here", () => {
    const home = {
      "registries.conf":
        'unqualified-search-registries = ["registry.corp.invalid"]\n',
    };
    const at = preflight("podman", ["info"], { home }).home;
    const env = { CONTAINERS_REGISTRIES_CONF: `${at}/registries.conf` };
    // podman elsewhere reads the configuration of its virtual machine.
    assert.strictEqual(
      run("podman", ["pull", "cdxcanary-app"], { env }),
      process.platform === "linux" ? "safe" : "unsafe",
    );
    assert.strictEqual(
      run("podman", ["--remote", "pull", "cdxcanary-app"], { env }),
      "unsafe",
    );
  });

  it("reads the image of run through its flags", () => {
    const args = [
      "run",
      "--rm",
      "-v",
      "a:b",
      "-e",
      "X=1",
      "-it",
      "cdxcanary-app",
      "sh",
    ];
    assert.strictEqual(run("docker", args), "unsafe");
    assert.strictEqual(
      run("docker", ["run", "--pull=never", "cdxcanary-app"]),
      "safe",
    );
    assert.strictEqual(
      run("docker", ["run", "--unknown", "x", "nginx"]),
      "unsafe",
    );
  });

  it("refuses what it cannot tell", () => {
    for (const args of [
      ["build", "."],
      ["compose", "up"],
      ["search", "cdxcanary"],
    ]) {
      assert.strictEqual(run("docker", args), "unsafe");
    }
  });

  it("does not check a package tool run in a container as safe", () => {
    const args = ["run", "docker.io/ruby:3", "bash", "-c", "bundle", "install"];
    assert.strictEqual(
      preflight("docker", args, { patterns: "cdxcanary" }).verdict,
      "unsafe",
    );
  });

  it("reads --pull among the flags of the tool only", () => {
    assert.strictEqual(
      run("docker", ["run", "--pull=never", "cdxcanary-app"]),
      "safe",
    );
    assert.strictEqual(
      run("docker", ["run", "cdxcanary-app", "x", "--pull=never"]),
      "unsafe",
    );
    assert.strictEqual(
      run("docker", ["run", "--pull", "always", "cdxcanary-app"]),
      "unsafe",
    );
  });

  it("applies a wildcard registry prefix to subdomains", () => {
    assert.strictEqual(
      run("podman", ["pull", "a.corp.invalid/cdxcanary-app"], {
        home: {
          ".config/containers/registries.conf":
            '[[registry]]\nprefix = "*.corp.invalid"\nlocation = "mirror.example"\n',
        },
      }),
      "unsafe",
    );
  });

  it("refuses a registry configuration given on the command line", () => {
    assert.strictEqual(
      run("skopeo", [
        "--registries-conf=x",
        "inspect",
        "docker://registry.corp.invalid/cdxcanary-app",
      ]),
      "unsafe",
    );
  });
});
