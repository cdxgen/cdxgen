/**
 * End-to-end checks over BOMs cdxgen generates from the
 * post-quantum-readiness fixtures under test/data/crypto-pq-readiness/
 * (issue #5083): the facts a consumer reads, on BOMs the CLI actually
 * writes, offline and with the crypto collectors enabled.
 */

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { pqcMigrationGroups } from "./pqcView.js";

const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..");
const FIXTURE_DIR = join("test", "data", "crypto-pq-readiness");
const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-pq-readiness-"));
process.on("exit", () => {
  rmSync(tmpDir, { recursive: true, force: true });
});

// The image fixtures need the trivy helper the container scan drives; the
// image tests follow the binary e2e convention and stay out when it is
// absent from the machine.
const trivyBinary =
  process.env.TRIVY_CMD ||
  [
    join(
      repoRoot,
      "node_modules",
      `@cdxgen/cdxgen-plugins-bin-${process.platform}-${process.arch}`,
      "plugins",
      "trivy",
      `trivy-cdxgen-${process.platform === "win32" ? "windows" : process.platform}-${process.arch}${process.platform === "win32" ? ".exe" : ""}`,
    ),
  ].find((path) => existsSync(path));

const propertyValues = (component, name) =>
  (component?.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

/**
 * Generates one BOM with the CLI, the way the readiness readers consume it.
 *
 * @param {string} fixture Fixture directory under test/data/crypto-pq-readiness
 * @param {string[]} projectTypes The -t values of the scan
 * @returns {Object} The parsed bomJson
 */
const generateBom = (fixture, projectTypes) => {
  const output = join(tmpDir, `${fixture}-${projectTypes.join("_")}.json`);
  const args = [
    join(repoRoot, "bin", "cdxgen.js"),
    ...projectTypes.flatMap((type) => ["-t", type]),
    "--include-crypto",
    "--offline",
    "-o",
    output,
    join(repoRoot, FIXTURE_DIR, fixture),
  ];
  const result = spawnSync("node", args, {
    cwd: tmpDir,
    encoding: "utf-8",
    timeout: 120000,
  });
  assert.equal(
    result.status,
    0,
    `cdxgen ${projectTypes.join(",")} on ${fixture} exits cleanly: ${result.stderr?.slice(-400)}`,
  );
  return JSON.parse(readFileSync(output, "utf-8"));
};

// A container image scan runs in the directory the fixture's build script
// packed the docker-save archive in. The container scan reads the archive
// itself; the trivy helper is used when this machine has one.
const generateImageBom = (imageDir, tarName) => {
  const output = join(tmpDir, `${tarName}-oci.json`);
  const result = spawnSync(
    "node",
    [
      join(repoRoot, "bin", "cdxgen.js"),
      "-t",
      "oci",
      "--include-crypto",
      "--offline",
      "-o",
      output,
      `./${tarName}`,
    ],
    {
      cwd: imageDir,
      encoding: "utf-8",
      timeout: 300000,
      env: trivyBinary
        ? { ...process.env, TRIVY_CMD: trivyBinary }
        : process.env,
    },
  );
  assert.equal(
    result.status,
    0,
    `cdxgen oci on ${tarName} exits cleanly: ${result.stderr?.slice(-400)}`,
  );
  return JSON.parse(readFileSync(output, "utf-8"));
};

const componentByPurl = (bomJson, purlPrefix) =>
  (bomJson?.components || []).find(
    (component) =>
      String(component?.purl || "").startsWith(purlPrefix) ||
      String(component?.["bom-ref"] || "").startsWith(purlPrefix),
  );

const protocolComponents = (bomJson, type) =>
  (bomJson?.components || []).filter(
    (component) =>
      component?.cryptoProperties?.assetType === "protocol" &&
      component?.cryptoProperties?.protocolProperties?.type === type,
  );

// The Go TLS protocol asset comes from golem, which loads the module's
// packages with the go toolchain. Where no go is installed (the alternate
// runtime jobs) the scan falls back to parsing go.mod, writes the TLS
// default but no TLS asset, so the tests about what the module provides
// need a go command to mean anything.
const goAvailable =
  spawnSync("go", ["version"], { encoding: "utf-8", timeout: 30000 }).status ===
  0;

describe("crypto-pq-readiness fixtures (#5083)", () => {
  it("a PyPI openssh-server gains no SSH implementation defaults", () => {
    const bomJson = generateBom("openssh-pypi", ["python"]);
    const component = componentByPurl(bomJson, "pkg:pypi/openssh-server@");
    assert.ok(component, "the requirements.txt names one openssh-server");
    for (const name of [
      "cdx:crypto:ssh:defaultKeyExchange",
      "cdx:crypto:ssh:defaultHybridPq",
      "cdx:crypto:ssh:defaultSource",
    ]) {
      assert.deepEqual(
        propertyValues(component, name),
        [],
        `${name} stays off a PyPI package`,
      );
    }
  });

  // #5083: a lone sshd_config invents no implementation component, and its
  // effective key exchange is either the configured list or an unknown
  // default that says why.
  it("a configured sshd_config resolves to the configured class", () => {
    const bomJson = generateBom("openssh", ["universal"]);
    const [ssh] = protocolComponents(bomJson, "ssh");
    assert.ok(ssh, "the fixture's sshd_config is one ssh protocol asset");
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveKeyExchange"),
      ["classical"],
    );
    assert.deepEqual(propertyValues(ssh, "cdx:crypto:ssh:effectiveSource"), [
      "configured",
    ]);
    assert.deepEqual(propertyValues(ssh, "cdx:crypto:ssh:defaultUnknown"), []);
    assert.equal(
      (bomJson.components || []).filter(
        (component) => component?.name === "openssh-server",
      ).length,
      0,
      "no implementation component is invented",
    );
  });

  it("a bare sshd_config names why its default is unknown", () => {
    const bomJson = generateBom("openssh-defaults", ["universal"]);
    const [ssh] = protocolComponents(bomJson, "ssh");
    assert.ok(ssh);
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveKeyExchange"),
      [],
      "the unknown default is never written as a value",
    );
    assert.match(
      propertyValues(ssh, "cdx:crypto:ssh:defaultUnknown")[0] || "",
      /states no KexAlgorithms/,
    );
    assert.equal(
      (bomJson.components || []).filter(
        (component) => component?.name === "openssh-server",
      ).length,
      0,
      "no implementation component is invented",
    );
  });

  // #5083: the classical TLS default lives on the metadata component, and
  // the migration view reads it there.
  const actionNames = (bomJson, actionId) => {
    const group = pqcMigrationGroups(bomJson).find(
      (group) => group.id === actionId,
    );
    return (group?.items || []).map((item) => item.name);
  };

  it("the migration view lists a Go 1.22 module under tls", () => {
    const bomJson = generateBom("go-1.22", ["go"]);
    assert.ok(actionNames(bomJson, "tls").includes("example.com/x"));
  });

  it("the migration view keeps a Go 1.24 module out of tls", () => {
    const bomJson = generateBom("go-1.24", ["go"]);
    assert.deepEqual(actionNames(bomJson, "tls"), []);
  });

  // A document may list the subject again as a component. Whichever copy
  // carries the TLS default, the view reads one component with it.
  it("the migration view merges a listed copy of the subject instead of dropping it", () => {
    const bomJson = generateBom("go-1.22", ["go"]);
    const subject = bomJson.metadata.component;
    const listedCopy = { ...subject, components: undefined };
    // The subject copy lacks every property; the listed copy has them all.
    bomJson.metadata.component = { ...subject, properties: [] };
    bomJson.components = [...bomJson.components, listedCopy];
    assert.ok(actionNames(bomJson, "tls").includes("example.com/x"));
    // The default on the subject, the listed copy bare: listed once.
    bomJson.metadata.component = subject;
    bomJson.components = [
      ...bomJson.components.filter((component) => component !== listedCopy),
      { ...listedCopy, properties: [] },
    ];
    assert.equal(
      actionNames(bomJson, "tls").filter((name) => name === "example.com/x")
        .length,
      1,
    );
  });

  // #5083: the module's TLS facts may not reach the sshd_config asset the
  // same tree carries, and every protocol asset's facts match its protocol.
  // The two reader facts are the documented exception: every configuration
  // reader names itself in cdx:crypto:tls:configSource and locates the line
  // in cdx:crypto:sourceLocation whatever the protocol is.
  const READER_FACTS = new Set([
    "cdx:crypto:tls:configSource",
    "cdx:crypto:sourceLocation",
  ]);
  const protocolFactsMatchProtocol = (bomJson) => {
    const offenders = [];
    for (const component of protocolComponents(bomJson, "ssh")) {
      for (const property of component.properties || []) {
        if (
          property.name.startsWith("cdx:crypto:tls:") &&
          !READER_FACTS.has(property.name)
        ) {
          offenders.push(`${component.name} carries ${property.name}`);
        }
      }
    }
    for (const component of protocolComponents(bomJson, "tls")) {
      for (const property of component.properties || []) {
        if (
          property.name.startsWith("cdx:crypto:ssh:") &&
          !READER_FACTS.has(property.name)
        ) {
          offenders.push(`${component.name} carries ${property.name}`);
        }
      }
    }
    return offenders;
  };

  // The refs the subject's dependency rows provide, with the asset each ref
  // names.
  const subjectProvided = (bomJson) => {
    const subjectRef = bomJson?.metadata?.component?.["bom-ref"];
    const byRef = new Map(
      (bomJson?.components || []).map((component) => [
        component["bom-ref"],
        component,
      ]),
    );
    return (bomJson?.dependencies || [])
      .filter((row) => row.ref === subjectRef)
      .flatMap((row) => row.provides || [])
      .map((ref) => byRef.get(ref))
      .filter(Boolean);
  };

  for (const projectTypes of [["go"], ["go", "universal"]]) {
    it(`a Go module provides its TLS asset and not the sshd_config beside it (-t ${projectTypes.join(" -t ")})`, () => {
      if (!goAvailable) {
        return;
      }
      const bomJson = generateBom("go-ssh", projectTypes);
      const subject = bomJson?.metadata?.component;
      assert.ok(subject, "the go-ssh scan has a subject");
      assert.ok(
        propertyValues(subject, "cdx:crypto:tls:defaultKeyExchange").length,
        "the module carries its TLS default",
      );
      const provided = subjectProvided(bomJson);
      const providedProtocols = provided
        .filter(
          (component) => component.cryptoProperties?.assetType === "protocol",
        )
        .map((component) => component.cryptoProperties.protocolProperties.type);
      assert.deepEqual(
        providedProtocols,
        ["tls"],
        "the module provides its TLS protocol asset and no other protocol",
      );
      const sshAssets = protocolComponents(bomJson, "ssh");
      assert.ok(sshAssets.length, "the fixture's sshd_config is inventoried");
      // The algorithms the sshd_config names are SSH facts too.
      const sshDerived = (bomJson.components || []).filter(
        (component) =>
          component.cryptoProperties?.assetType === "algorithm" &&
          propertyValues(component, "cdx:crypto:tls:configSource").includes(
            "openssh",
          ),
      );
      assert.ok(sshDerived.length, "the sshd_config names algorithms");
      for (const component of [...sshAssets, ...sshDerived]) {
        assert.ok(
          !provided.includes(component),
          `the module must not provide ${component["bom-ref"]}: its facts are about TLS`,
        );
      }
      assert.deepEqual(
        protocolFactsMatchProtocol(bomJson),
        [],
        "every protocol asset's properties match its protocol",
      );
    });
  }

  it("a Go module's TLS asset is provided without a go-ssh configuration too", () => {
    if (!goAvailable) {
      return;
    }
    const provided = subjectProvided(generateBom("go-1.22", ["go"]));
    assert.deepEqual(
      provided.map((component) => component["bom-ref"]),
      ["crypto/protocol/TLS@tls"],
    );
  });

  it("an nginx.conf under a JavaScript tree stays provided by the project", () => {
    const bomJson = generateBom("js-nginx", ["js"]);
    const tls = protocolComponents(bomJson, "tls");
    assert.ok(tls.length, "the nginx.conf TLS configuration is inventoried");
    const provided = subjectProvided(bomJson);
    for (const component of tls) {
      assert.ok(
        provided.includes(component),
        `${component["bom-ref"]} is provided by ${bomJson.metadata.component["bom-ref"]}`,
      );
    }
  });

  // #5083: the stdlib's readiness follows the stdlib component's own
  // version, which the module's declared toolchain decides, and never the
  // scanner host's Go: whatever Go runs the scan, a given module reads the
  // same.
  const stdlibReadiness = (bomJson) => {
    const stdlib = componentByPurl(bomJson, "pkg:golang/stdlib@");
    assert.ok(stdlib, "the go scan carries the stdlib component");
    const has = (name) =>
      (stdlib.properties || []).find((property) => property.name === name)
        ?.value;
    return {
      version: stdlib.version,
      hasPqApi: has("cdx:crypto:pqc:libraryHasPqApi"),
      source: has("cdx:crypto:pqc:libraryVersionSource"),
      declaredSource: propertyValues(
        bomJson.metadata.component,
        "cdx:go:stdlibVersionSource",
      )[0],
    };
  };

  it("a go 1.22 module with a go1.24.0 toolchain directive is ready", () => {
    const readiness = stdlibReadiness(generateBom("go-toolchain", ["go"]));
    assert.equal(readiness.version, "v1.24.0");
    assert.equal(readiness.hasPqApi, "true");
    assert.equal(readiness.source, "toolchain-directive");
  });

  it("a go 1.22 module is not ready, whatever Go the scanner runs", () => {
    const bomJson = generateBom("go-1.22", ["go"]);
    const readiness = stdlibReadiness(bomJson);
    // The scanning machine's Go may be newer and is recorded for the
    // dependency data, but it does not make the module's stdlib ready.
    assert.equal(readiness.version, "v1.22.0");
    assert.equal(readiness.hasPqApi, "false");
    assert.equal(readiness.source, "go-directive");
    assert.equal(readiness.source, readiness.declaredSource);
  });

  it("the go.work that applies decides the stdlib readiness over go.mod", () => {
    const readiness = stdlibReadiness(generateBom("go-work", ["go"]));
    assert.equal(readiness.version, "v1.24.0");
    assert.equal(readiness.hasPqApi, "true");
    assert.equal(readiness.source, readiness.declaredSource);
  });

  it("the go.work go line decides the module's TLS default, as it does the stdlib", () => {
    const subject = generateBom("go-work", ["go"])?.metadata?.component;
    assert.ok(subject, "the go-work scan has a subject");
    // go.mod says go 1.22 (classical); the go.work beside it says go 1.24,
    // which the go command uses for the GODEBUG defaults in a workspace.
    assert.deepEqual(
      propertyValues(subject, "cdx:crypto:tls:defaultKeyExchange"),
      ["hybrid-pq"],
    );
    // With go installed the resolved toolchain is known and the go.work
    // line is named as the reason the newer groups are off; without it the
    // default holds across every toolchain the go.work line allows, which
    // the go.mod line (1.22) would not give. Either way go.mod is not the
    // reason.
    const override = propertyValues(subject, "cdx:crypto:tls:defaultOverride");
    if (goAvailable) {
      assert.deepEqual(override, ["go-work-directive:go1.24"]);
    } else {
      assert.ok(
        !override.some((value) => value.startsWith("go-directive:")),
        `the go.mod line is not the reason: ${override}`,
      );
    }
  });

  // #5083: the discontinued Bouncy Castle artifact names its successor in
  // the BOM, and the jdk18on one names none.
  it("bcprov-jdk15on carries its successor purl and jdk18on none", () => {
    const jdk15on = generateBom("bouncycastle-jdk15on", ["java"]);
    const discontinued = componentByPurl(
      jdk15on,
      "pkg:maven/org.bouncycastle/bcprov-jdk15on@",
    );
    assert.ok(discontinued, "the pom's bcprov-jdk15on is inventoried");
    assert.deepEqual(
      propertyValues(discontinued, "cdx:crypto:pqc:librarySuccessorPurl"),
      ["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar"],
    );
    assert.deepEqual(
      propertyValues(discontinued, "cdx:crypto:pqc:libraryReadyFrom"),
      ["1.79"],
    );

    const jdk18on = generateBom("bouncycastle", ["java"]);
    const current = componentByPurl(
      jdk18on,
      "pkg:maven/org.bouncycastle/bcprov-jdk18on@",
    );
    assert.ok(current, "the pom's bcprov-jdk18on is inventoried");
    assert.deepEqual(
      propertyValues(current, "cdx:crypto:pqc:librarySuccessorPurl"),
      [],
      "an already-jdk18on package names no successor",
    );
  });

  // #5083, image fixtures: the fixture's build script packs a docker-save
  // archive in a copy of its directory, and the scan reads that archive, so
  // these run wherever python3 does.
  describe("container image fixtures", () => {
    const buildTar = (fixture, script) => {
      const imageDir = join(tmpDir, `image-${fixture}`);
      cpSync(join(repoRoot, FIXTURE_DIR, fixture), imageDir, {
        recursive: true,
      });
      const result = spawnSync("python3", [script], {
        cwd: imageDir,
        encoding: "utf-8",
        timeout: 60000,
      });
      if (result.error) {
        return undefined;
      }
      assert.equal(
        result.status,
        0,
        `the fixture image builds: ${result.stderr?.slice(-300)}`,
      );
      return imageDir;
    };

    it("an image on OpenSSL 3.0 names the image reference in every tls step", () => {
      const imageDir = buildTar("openssl-image", "build-image.py");
      if (!imageDir) {
        return;
      }
      const bomJson = generateImageBom(imageDir, "openssl-3.0.tar");
      assert.deepEqual(
        propertyValues(
          { properties: bomJson.metadata.properties },
          "oci:image:RepoTag",
        ),
        ["openssl-fixture:3.0"],
      );
      const steps = pqcMigrationGroups(bomJson)
        .find((group) => group.id === "tls")
        .items.map((item) => item.step);
      assert.ok(steps.length >= 4, "the image's TLS stacks are placed");
      assert.deepEqual(
        [...new Set(steps)],
        [
          "move the base image openssl-fixture:3.0 to one that ships openssl 3.5.0 or later",
        ],
      );
    });

    it("an OpenSSH 8.9 image carries the hybrid-from fact and an upgrade step", () => {
      const imageDir = buildTar("openssh-image", "build-image.py");
      if (!imageDir) {
        return;
      }
      const bomJson = generateImageBom(imageDir, "sshd-8.9.tar");
      const server = componentByPurl(bomJson, "pkg:deb/ubuntu/openssh-server@");
      assert.ok(server, "the image's openssh-server is inventoried");
      assert.deepEqual(
        propertyValues(server, "cdx:crypto:ssh:defaultKeyExchange"),
        ["curve25519-sha256"],
        "OpenSSH 8.9 puts curve25519-sha256 first",
      );
      assert.deepEqual(propertyValues(server, "cdx:crypto:ssh:hybridPqFrom"), [
        "9.0",
      ]);
      assert.deepEqual(
        propertyValues(server, "cdx:crypto:ssh:hybridPqSource"),
        ["openssh@>=9.0,<9.9"],
      );
      const steps = pqcMigrationGroups(bomJson)
        .find((group) => group.id === "update")
        .items.filter((item) => item.name === "openssh-server")
        .map((item) => item.step);
      assert.equal(steps.length, 1);
      // The release notes the row cites follow the version, when the scan
      // recorded them.
      assert.match(
        steps[0],
        /^move the base image sshd-fixture:8\.9 to one that ships openssh-server 9\.0 or later( \(https:\/\/[^ )]+\))?$/,
      );
    });
  });
});
