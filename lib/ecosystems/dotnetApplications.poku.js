/**
 * Self-hosted .NET applications in images (issue #5265).
 */

import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { isWin } from "../core/paths.js";
import {
  createDotnetApplicationComponent,
  DOTNET_APPLICATIONS,
  dotnetApplicationDependencies,
  dotnetApplicationVersion,
  findBundledDotnetApplication,
  findDotnetApplications,
} from "./dotnetApplications.js";

function withTree(files, test) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnetapp-"));
  try {
    for (const file of files) {
      const target = join(root, ...file.split("/"));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, "");
    }
    test(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const locations = (root, owned) =>
  findDotnetApplications(root, owned).map((found) => found.location);
const known = (assembly) =>
  DOTNET_APPLICATIONS.find((app) => app.assembly === assembly);

describe("findDotnetApplications()", () => {
  it("finds a known main assembly beside its runtime configuration", () =>
    withTree(
      [
        "app/sonarr/bin/Sonarr.dll",
        "app/sonarr/bin/Sonarr.runtimeconfig.json",
        // A library of the same name, and a configuration without assembly
        "lib/jellyfin.dll",
        "plugins/Nop.Web.runtimeconfig.json",
        "other/Unknown.dll",
        "other/Unknown.runtimeconfig.json",
      ],
      (root) => {
        assert.deepStrictEqual(locations(root), ["/app/sonarr/bin/Sonarr.dll"]);
        assert.deepStrictEqual(findDotnetApplications(undefined), []);
      },
    ));

  it("leaves an application to the package that owns it", () =>
    withTree(
      [
        "usr/lib/jellyfin/jellyfin.dll",
        "usr/lib/jellyfin/jellyfin.runtimeconfig.json",
      ],
      (root) =>
        assert.deepStrictEqual(
          locations(root, ["/usr/lib/jellyfin/jellyfin.dll"]),
          [],
        ),
    ));

  it("does not follow an assembly out of the root filesystem", () => {
    if (isWin) {
      return;
    }
    withTree(
      ["host/jellyfin.dll", "image/jellyfin.runtimeconfig.json"],
      (dir) => {
        symlinkSync(
          join(dir, "host", "jellyfin.dll"),
          join(dir, "image", "jellyfin.dll"),
        );
        assert.deepStrictEqual(locations(join(dir, "image")), []);
      },
    );
  });
});

describe("findBundledDotnetApplication()", () => {
  const filesOf = (...paths) => paths.map((path) => ({ path, offset: 1 }));

  it("knows an application by the main assembly inside the executable", () => {
    const files = filesOf("Sonarr.dll", "Sonarr.runtimeconfig.json");
    const root = join(tmpdir(), "rootfs");
    const find = (file, paths) =>
      findBundledDotnetApplication(root, { file, files: paths });
    assert.deepStrictEqual(find("app/renamed", files), {
      app: known("Sonarr"),
      assemblyPath: join(root, "app/renamed"),
      location: "/app/renamed",
      bundledAssembly: files[0],
    });
    // A library of the same name, and one in a folder of the bundle
    assert.strictEqual(find("app/tool", filesOf("jellyfin.dll")), undefined);
    assert.strictEqual(
      find("app/other", filesOf("x/Sonarr.dll", "x/Sonarr.runtimeconfig.json")),
      undefined,
    );
  });
});

describe("dotnetApplicationVersion()", () => {
  it("keeps as many parts as the releases of the application have", () => {
    for (const [assembly, fileVersion, expected] of [
      ["jellyfin", "10.11.6.0", "10.11.6"],
      ["Sonarr", "4.0.20.3014", "4.0.20.3014"],
      ["EmbyServer", "4.10.3.0", "4.10.3.0"],
      ["DnsServerApp", "15.6.2.0", "15.6.2"],
    ]) {
      assert.strictEqual(
        dotnetApplicationVersion(known(assembly), fileVersion),
        expected,
      );
    }
  });

  it("rejects a missing version and anything that is not one", () => {
    for (const value of ["0.0.0.0", "1.2.3", "1.2.3.4-x", "", undefined, 1]) {
      assert.strictEqual(
        dotnetApplicationVersion(known("Sonarr"), value),
        undefined,
      );
    }
  });
});

describe("createDotnetApplicationComponent()", () => {
  const application = {
    app: known("jellyfin"),
    assemblyPath: "/tmp/rootfs/jellyfin/jellyfin.dll",
    location: "/jellyfin/jellyfin.dll",
  };

  it("names the application by its repository", () => {
    const component = createDotnetApplicationComponent(
      application,
      "10.11.6.0",
    );
    assert.strictEqual(component.type, "application");
    assert.strictEqual(component.purl, "pkg:github/jellyfin/jellyfin@10.11.6");
    assert.deepStrictEqual(component.properties, [
      { name: "cdx:dotnet:appVersionSource", value: "/jellyfin/jellyfin.dll" },
    ]);
    assert.strictEqual(
      createDotnetApplicationComponent(application, "0.0.0.0"),
      undefined,
    );
  });

  it("depends on the packages listed in its own directory only", () => {
    const listedIn = (ref, location) => ({
      "bom-ref": ref,
      evidence: { occurrences: [{ location }] },
    });
    assert.deepStrictEqual(
      dotnetApplicationDependencies(application, [
        listedIn("b", "/jellyfin/jellyfin.deps.json"),
        listedIn("a", "/jellyfin/jellyfin.deps.json"),
        listedIn("c", "/other/other.deps.json"),
      ]),
      ["a", "b"],
    );
  });
  it("does not depend on what another program in its directory ships", () => {
    const listedIn = (ref, location) => ({
      "bom-ref": ref,
      evidence: { occurrences: [{ location }] },
    });
    const components = [
      listedIn("own", "/jellyfin/jellyfin.deps.json"),
      listedIn("tool", "/jellyfin/tool"),
    ];
    assert.deepStrictEqual(
      dotnetApplicationDependencies(application, components),
      ["own"],
    );
    const bundled = {
      ...application,
      location: "/jellyfin/tool",
      bundledAssembly: { path: "jellyfin.dll" },
    };
    assert.deepStrictEqual(dotnetApplicationDependencies(bundled, components), [
      "tool",
    ]);
  });
});
