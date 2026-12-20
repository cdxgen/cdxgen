// The shared decision between a local path and something to fetch. The
// command line, the library entry point and the builders all ask it, so
// each remote form has one test here.

import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  checkLocalInput,
  checkLocalInputList,
  getDirectHuggingFaceSource,
  getImageHint,
  isContainerImageInput,
  isRemoteReference,
  resolveScanRoot,
} from "./inputReference.js";

describe("isRemoteReference()", () => {
  const remote = [
    ["a package URL", "pkg:npm/lodash@4.17.21", {}],
    ["an https URL", "https://github.com/cdxgen/cdxgen.git", {}],
    ["an ssh URL", "ssh://git@github.com/cdxgen/cdxgen.git", {}],
    ["a git@ address", "git@github.com:cdxgen/cdxgen.git", {}],
    [
      "a Hugging Face purl",
      "pkg:huggingface/microsoft/phi-2",
      { projectType: ["js"] },
    ],
    [
      "a Hugging Face URL",
      "https://huggingface.co/microsoft/phi-2",
      { projectType: ["js"] },
    ],
    [
      "a bare Hugging Face owner/repo with the ai type",
      "microsoft/phi-2",
      { projectType: ["ai"] },
    ],
    ["an image on a well-known registry", "ghcr.io/cdxgen/cdxgen", {}],
    ["an image with a digest", "alpine@sha256:abcdef", {}],
    ["an image tagged latest", "nginx:latest", {}],
    [
      "an image name with a container type",
      "postgres:15-alpine",
      { projectType: ["docker"] },
    ],
    ["an image named in a manifest", "opt/app", { manifestImage: true }, true],
  ];
  for (const [label, input, options, isManifestImage] of remote) {
    it(`treats ${label} as remote`, () => {
      assert.strictEqual(
        isRemoteReference(input, options, isManifestImage),
        true,
      );
    });
  }

  const local = [
    ["a relative directory", "src/app", {}],
    ["a bare owner/repo without the ai type", "microsoft/phi-2", {}],
    [
      "a bare owner/repo with another type",
      "microsoft/phi-2",
      { projectType: ["go"] },
    ],
    ["an image-looking name without a container type", "postgres:15", {}],
    ["a Windows drive path", "C:\\work\\app", {}],
  ];
  for (const [label, input, options] of local) {
    it(`treats ${label} as a local path`, () => {
      assert.strictEqual(isRemoteReference(input, options), false);
    });
  }

  it("keeps an existing owner/repo directory a path under the ai type", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-inputref-"));
    const previous = process.cwd();
    try {
      mkdirSync(join(dir, "owner", "repo"), { recursive: true });
      process.chdir(dir);
      assert.strictEqual(
        getDirectHuggingFaceSource("owner/repo", { projectType: ["ai"] }),
        undefined,
      );
      assert.strictEqual(
        isRemoteReference("owner/repo", { projectType: ["ai"] }),
        false,
      );
    } finally {
      process.chdir(previous);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("isContainerImageInput() registries", () => {
  const images = [
    "docker.io/library/alpine:3",
    "DOCKER.IO/library/alpine:3",
    "Quay.IO/org/image",
    "GHCR.io/owner/image:1",
    "gcr.io/project/image",
    "eu.gcr.io/project/image",
    "registry.k8s.io/pause",
    "public.ecr.aws/nginx/nginx",
    "123456789012.dkr.ecr.us-east-1.amazonaws.com/app",
    "europe-docker.pkg.dev/project/repo/image",
    "myregistry.azurecr.io/app",
    "registry.gitlab.com/group/project/image",
    "nvcr.io/nvidia/cuda",
  ];
  for (const image of images) {
    it(`takes ${image} for an image`, () => {
      assert.strictEqual(isContainerImageInput(image, {}), true);
    });
  }

  it("does not take other amazonaws.com hosts or a bare host name for an image", () => {
    assert.strictEqual(
      isContainerImageInput("bucket.s3.amazonaws.com/app", {}),
      false,
    );
    assert.strictEqual(isContainerImageInput("gcr.io", {}), false);
  });

  it("takes a directory that exists for a path even when it is named like an image", () => {
    // Windows does not allow a colon in a file name.
    if (process.platform === "win32") {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-imgdir-"));
    const previous = process.cwd();
    try {
      mkdirSync(join(dir, "app:latest"));
      process.chdir(dir);
      assert.strictEqual(isContainerImageInput("app:latest", {}), false);
      assert.strictEqual(isContainerImageInput("other:latest", {}), true);
    } finally {
      process.chdir(previous);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("getImageHint()", () => {
  it("suggests the docker type for an image reference with a tag or digest when no type is given", () => {
    for (const input of [
      "ubuntu:22.04",
      "localhost:5000/img:1",
      "org/app:2",
      "name@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ]) {
      assert.match(getImageHint(input, {}), /pass -t docker/, input);
    }
    assert.match(
      getImageHint("ubuntu:22.04", { projectType: ["universal"] }),
      /pass -t docker/,
    );
  });

  it("says nothing for a bare word, a path, a type other than universal or a container type", () => {
    assert.strictEqual(getImageHint("ubuntu", {}), undefined);
    assert.strictEqual(getImageHint("src", {}), undefined);
    assert.strictEqual(getImageHint("nope/x", {}), undefined);
    assert.strictEqual(getImageHint("./local/dir", {}), undefined);
    assert.strictEqual(getImageHint("/abs/path", {}), undefined);
    for (const projectType of [["go"], ["js"], ["docker"], ["go", "py"]]) {
      assert.strictEqual(
        getImageHint("ubuntu:22.04", { projectType }),
        undefined,
        projectType.join(),
      );
    }
  });
});

describe("resolveScanRoot()", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-scanroot-"));
  process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, "real", "proj"), { recursive: true });
  writeFileSync(join(dir, "real", "file.tar"), "x");
  // A directory junction needs no privilege on Windows; a link to a file does.
  const supported = process.platform !== "win32";
  symlinkSync(
    join(dir, "real", "proj"),
    join(dir, "plink"),
    supported ? "dir" : "junction",
  );
  if (supported) {
    symlinkSync(join(dir, "real", "file.tar"), join(dir, "x.bin"));
    symlinkSync(join(dir, "real", "file.tar"), join(dir, "y.tar"));
  }
  const target = realpathSync(join(dir, "real", "proj"));

  const suffixes = ["", "/", "//", "/.", "/./", "/././"];
  if (!supported) {
    suffixes.push("\\", "\\.", "\\\\", "\\.\\");
  }
  for (const suffix of suffixes) {
    it(`resolves a link to a directory written as plink${suffix}`, () => {
      assert.strictEqual(resolveScanRoot(join(dir, "plink") + suffix), target);
    });
  }

  it("treats a backslash as part of the name on systems where it is not a separator", () => {
    // bun's realpathSync cannot resolve a name that ends in a backslash.
    if (process.platform === "win32" || process.versions.bun) {
      return;
    }
    symlinkSync(join(dir, "real", "proj"), join(dir, "back\\"));
    assert.strictEqual(resolveScanRoot(join(dir, "back\\")), target);
    // plink exists, "plink\\" does not: it is another name.
    assert.strictEqual(
      resolveScanRoot(`${join(dir, "plink")}\\`),
      `${join(dir, "plink")}\\`,
    );
  });

  it("leaves a link to a file, a plain directory and other inputs as given", () => {
    if (!supported) {
      // Only a link to a file needs a privilege; a plain directory is checked.
      assert.strictEqual(
        resolveScanRoot(join(dir, "real", "proj")),
        join(dir, "real", "proj"),
      );
      return;
    }
    assert.strictEqual(resolveScanRoot(join(dir, "x.bin")), join(dir, "x.bin"));
    assert.strictEqual(resolveScanRoot(join(dir, "y.tar")), join(dir, "y.tar"));
    assert.strictEqual(
      resolveScanRoot(join(dir, "real", "proj")),
      join(dir, "real", "proj"),
    );
    assert.strictEqual(resolveScanRoot("/"), "/");
    assert.strictEqual(resolveScanRoot("no/such/thing/"), "no/such/thing/");
    assert.strictEqual(resolveScanRoot("pkg:npm/x@1"), "pkg:npm/x@1");
  });
});

describe("checkLocalInput()", () => {
  it("says the path cannot be read when a parent directory cannot be entered", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-noperm-"));
    try {
      mkdirSync(join(dir, "locked"));
      chmodSync(join(dir, "locked"), 0o000);
      const failure = checkLocalInput(
        join(dir, "locked", "inner"),
        {},
        ["go"],
        { localOnly: true },
      );
      assert.match(failure, /cannot be read \(EACCES\)/);
      assert.doesNotMatch(failure, /does not exist/);
    } finally {
      chmodSync(join(dir, "locked"), 0o755);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not take an entry of a list for an image", () => {
    assert.match(
      checkLocalInput("nope:latest", {}, ["go"], { localOnly: true }),
      /does not exist/,
    );
    assert.strictEqual(checkLocalInput("nope:latest", {}, ["go"]), undefined);
    assert.match(
      checkLocalInputList(["nope:latest"], {}, ["go"]),
      /nope:latest does not exist/,
    );
  });
});
