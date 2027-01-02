import { assert, describe, it } from "poku";

import { createPackagePolicy, PUBLIC_REGISTRY_HOSTS } from "./packagePolicy.js";
import {
  decodeRegistryUrl,
  findInternalRequest,
} from "./registryUrlDecoders.js";

const CASES = [
  // npm
  ["https://registry.npmjs.org/@cdxcanary%2fbilling", "@cdxcanary/billing"],
  [
    "https://registry.npmjs.org/%40cdxcanary%2Fbilling/1.0.0",
    "@cdxcanary/billing",
  ],
  ["https://registry.npmjs.org/@cdxcanary/billing", "@cdxcanary/billing"],
  [
    "https://registry.npmjs.org/@cdxcanary/billing/-/billing-1.0.0.tgz",
    "@cdxcanary/billing",
  ],
  [
    "https://registry.npmjs.org/@types/cdxcanary__billing",
    "@cdxcanary/billing",
  ],
  [
    "https://api.npmjs.org/downloads/point/last-week/cdxcanary-x",
    "cdxcanary-x",
  ],
  [
    "https://cdn.jsdelivr.net/npm/cdxcanary-x@1.0.0/package.json",
    "cdxcanary-x",
  ],
  // JSR
  [
    "https://api.jsr.io/scopes/cdxcanary/packages/billing",
    "@cdxcanary/billing",
  ],
  [
    "https://api.jsr.io/scopes/cdxcanary/packages/billing/versions/1.0.0",
    "@cdxcanary/billing",
  ],
  ["https://jsr.io/@cdxcanary/billing/meta.json", "@cdxcanary/billing"],
  ["https://npm.jsr.io/@jsr/cdxcanary__billing", "@cdxcanary/billing"],
  // PyPI
  ["https://pypi.org/pypi/cdxcanary-lib/json", "cdxcanary-lib"],
  ["https://pypi.org/pypi/cdxcanary_lib/1.0.0/json", "cdxcanary_lib"],
  ["https://pypi.org/simple/cdxcanary-lib/", "cdxcanary-lib"],
  [
    "https://files.pythonhosted.org/packages/aa/bb/cc/cdxcanary_lib-1.0-py3-none-any.whl",
    "cdxcanary_lib",
  ],
  // Maven
  [
    "https://repo1.maven.org/maven2/io/cdxcanary/core/1.0/core-1.0.pom",
    "io.cdxcanary/core",
  ],
  [
    "https://repo.maven.apache.org/maven2/io/cdxcanary/core/maven-metadata.xml",
    "io.cdxcanary/core",
  ],
  [
    "https://maven.google.com/io/cdxcanary/core/1.0/core-1.0.jar.sha1",
    "io.cdxcanary/core",
  ],
  [
    "https://maven-central.storage-download.googleapis.com/maven2/io/cdxcanary/core/1.0/",
    "io.cdxcanary/core",
  ],
  [
    "https://search.maven.org/solrsearch/select?q=g:%22io.cdxcanary%22+AND+a:%22core%22&rows=1",
    "io.cdxcanary/core",
  ],
  [
    "https://central.sonatype.com/solrsearch/select?q=fc:io.cdxcanary.Core",
    "io.cdxcanary/Core",
  ],
  // Go
  [
    "https://proxy.golang.org/git.cdxcanary.invalid/!billing/@v/v1.0.0.info",
    "git.cdxcanary.invalid/Billing",
  ],
  [
    "https://proxy.golang.org/git.cdxcanary.invalid/billing/@latest",
    "git.cdxcanary.invalid/billing",
  ],
  [
    "https://sum.golang.org/lookup/git.cdxcanary.invalid/!billing@v1.0.0",
    "git.cdxcanary.invalid/Billing",
  ],
  [
    "https://pkg.go.dev/github.com/cdxcanary/billing@v1.0.0?tab=licenses",
    "github.com/cdxcanary/billing",
  ],
  // Cargo
  ["https://crates.io/api/v1/crates/cdxcanary_core", "cdxcanary_core"],
  ["https://crates.io/api/v1/crates/cdxcanary_core/owners", "cdxcanary_core"],
  ["https://index.crates.io/cd/xc/cdxcanary_core", "cdxcanary_core"],
  [
    "https://static.crates.io/crates/cdxcanary_core/cdxcanary_core-1.0.0.crate",
    "cdxcanary_core",
  ],
  // NuGet
  [
    "https://api.nuget.org/v3/registration5-gz-semver2/cdxcanary.core/index.json",
    "cdxcanary.core",
  ],
  [
    "https://api.nuget.org/v3-flatcontainer/cdxcanary.core/1.0.0/cdxcanary.core.nuspec",
    "cdxcanary.core",
  ],
  [
    "https://www.nuget.org/api/v2/package/Cdxcanary.Core/1.0.0",
    "Cdxcanary.Core",
  ],
  // RubyGems
  ["https://rubygems.org/api/v1/gems/cdxcanary-gem.json", "cdxcanary-gem"],
  ["https://rubygems.org/api/v1/versions/cdxcanary-gem.json", "cdxcanary-gem"],
  [
    "https://rubygems.org/api/v2/rubygems/cdxcanary-gem/versions/1.0.0.json?platform=java",
    "cdxcanary-gem",
  ],
  ["https://rubygems.org/downloads/cdxcanary-gem-1.0.0.gem", "cdxcanary-gem"],
  // pub, Packagist, Elm
  [
    "https://pub.dev/api/packages/cdxcanary_pub/versions/1.0.0",
    "cdxcanary_pub",
  ],
  ["https://pub.dev/api/packages/cdxcanary_pub/score", "cdxcanary_pub"],
  ["https://repo.packagist.org/p2/cdxcanary/lib~dev.json", "cdxcanary/lib"],
  [
    "https://package.elm-lang.org/packages/cdxcanary/lib/1.0.0/elm.json",
    "cdxcanary/lib",
  ],
  // Terraform and OpenTofu
  [
    "https://registry.terraform.io/v1/providers/cdxcanary/cloud/1.0.0",
    "cdxcanary/cloud",
  ],
  [
    "https://registry.terraform.io/v1/modules/cdxcanary/vpc/aws/1.0.0",
    "cdxcanary/vpc",
  ],
  [
    "https://api.opentofu.org/registry/docs/providers/cdxcanary/cloud/v1.0.0/index.json",
    "cdxcanary/cloud",
  ],
  // CocoaPods
  [
    "https://cdn.cocoapods.org/Specs/a/b/c/CdxcanaryKit/1.0.0/CdxcanaryKit.podspec.json",
    "CdxcanaryKit",
  ],
  ["https://trunk.cocoapods.org/api/v1/pods/CdxcanaryKit", "CdxcanaryKit"],
  [
    "https://raw.githubusercontent.com/CocoaPods/Specs/master/Specs/a/b/c/CdxcanaryKit/1.0.0/CdxcanaryKit.podspec.json",
    "CdxcanaryKit",
  ],
  // Forges
  [
    "https://api.github.com/repos/cdxcanary/billing/license",
    "cdxcanary/billing",
  ],
  [
    "https://raw.githubusercontent.com/cdxcanary/billing/main/LICENSE",
    "cdxcanary/billing",
  ],
  ["https://github.com/cdxcanary/billing.git", "cdxcanary/billing"],
  [
    "https://gitlab.com/api/v4/projects/cdxcanary%2Fbilling/repository/commits/abc/merge_requests",
    "cdxcanary/billing",
  ],
  [
    "https://bitbucket.org/cdxcanary/billing/get/abc.tar.gz",
    "cdxcanary/billing",
  ],
  // Hugging Face
  ["https://huggingface.co/api/models/cdxcanary/model", "cdxcanary/model"],
  [
    "https://huggingface.co/cdxcanary/model/resolve/main/config.json",
    "cdxcanary/model",
  ],
  [
    "https://huggingface.co/api/datasets/cdxcanary/set/revision/main",
    "cdxcanary/set",
  ],
  // OCI
  [
    "https://registry-1.docker.io/v2/cdxcanary/app/manifests/1.0",
    "cdxcanary/app",
  ],
  [
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:cdxcanary/app:pull",
    "cdxcanary/app",
  ],
  ["https://hub.docker.com/v2/repositories/cdxcanary/app/", "cdxcanary/app"],
  [
    "https://ghcr.io/v2/cdxcanary/team/app/blobs/sha256:ab",
    "cdxcanary/team/app",
  ],
];

const NAMELESS = [
  "https://registry.npmjs.org/-/ping",
  "https://api.nuget.org/v3/index.json",
  "https://index.crates.io/config.json",
  "https://sum.golang.org/tile/8/0/001",
  "https://search.maven.org/solrsearch/select?q=1:%22abc%22&rows=20",
  "https://api.deps.dev/v3/query?hash.type=SHA1&hash.value=AAAA%3D",
  "https://registry.terraform.io/.well-known/terraform.json",
  "https://api.github.com/rate_limit",
  "https://ghcr.io/v2/",
];

const fullName = ({ namespace, name }) =>
  namespace ? `${namespace}/${name}` : name;

describe("decodeRegistryUrl()", () => {
  it("reads the names in the URL shapes cdxgen builds", () => {
    for (const [url, expected] of CASES) {
      const decoded = decodeRegistryUrl(url);
      assert.ok(decoded.known && decoded.parsed, url);
      assert.ok(
        decoded.identifiers.map(fullName).includes(expected),
        `${url}: ${JSON.stringify(decoded.identifiers)}`,
      );
    }
  });

  it("knows the URLs that name nothing", () => {
    for (const url of NAMELESS) {
      const decoded = decodeRegistryUrl(url);
      assert.ok(decoded.parsed, url);
      assert.deepStrictEqual(decoded.identifiers, [], url);
    }
  });

  it("marks unknown hosts and shapes", () => {
    assert.strictEqual(
      decodeRegistryUrl("https://npm.corp.invalid/x").known,
      false,
    );
    const odd = decodeRegistryUrl("https://api.nuget.org/odd/x");
    assert.ok(odd.known && !odd.parsed);
    assert.strictEqual(decodeRegistryUrl("not a url").known, false);
  });

  it("has a decoder for every listed host", () => {
    for (const { host } of PUBLIC_REGISTRY_HOSTS) {
      assert.ok(decodeRegistryUrl(`https://${host}/`).parsed, host);
    }
  });
});

describe("findInternalRequest()", () => {
  const policy = (level, extra = {}) =>
    createPackagePolicy({
      options: {
        internalPackagePrefix: ["cdxcanary", "@cdxcanary/", "io.cdxcanary"],
        internalPackagePolicy: level,
        ...extra,
      },
      env: {},
    });

  it("refuses internal names, unless the host is trusted", () => {
    const url = "https://registry.npmjs.org/@cdxcanary%2fx";
    assert.deepStrictEqual(findInternalRequest(policy("safe"), url), {
      host: "registry.npmjs.org",
      ecosystem: "npm",
    });
    assert.strictEqual(
      findInternalRequest(
        policy("safe", { internalRegistry: "registry.npmjs.org" }),
        url,
      ),
      undefined,
    );
    assert.strictEqual(
      findInternalRequest(policy("safe"), "https://registry.npmjs.org/lodash"),
      undefined,
    );
    assert.ok(
      findInternalRequest(
        policy("safe"),
        "https://repo1.maven.org/maven2/io/cdxcanary/a/1/a-1.pom",
      ),
    );
  });

  it("refuses an unread URL only under strict", () => {
    const url = "https://api.nuget.org/odd/x";
    assert.strictEqual(findInternalRequest(policy("safe"), url), undefined);
    assert.ok(findInternalRequest(policy("strict"), url));
  });

  it("reads a host that is not a known registry by the pattern text", () => {
    for (const url of [
      "https://repo.example.org/maven/io/cdxcanary/a/1/a-1.pom",
      "https://npm.example.org/%40cdxcanary%2Fx",
      "https://npm.example.org/find?package=%40cdxcanary%2Fx",
    ]) {
      assert.deepStrictEqual(findInternalRequest(policy("safe"), url), {
        host: new URL(url).hostname,
        ecosystem: "unknown",
      });
      assert.strictEqual(
        findInternalRequest(
          policy("safe", { internalRegistry: new URL(url).hostname }),
          url,
        ),
        undefined,
      );
    }
    assert.strictEqual(
      findInternalRequest(
        policy("safe"),
        "https://repo.example.org/maven/org/example/a/1/a-1.pom",
      ),
      undefined,
    );
  });

  it("does not judge an unknown host by the address of a module or image", () => {
    const addresses = createPackagePolicy({
      options: {
        internalPackagePrefix: [
          "pkg:docker/cdxcanary/",
          "pkg:golang/git.cdxcanary.invalid/",
        ],
      },
      env: {},
    });
    assert.strictEqual(
      findInternalRequest(
        addresses,
        "https://images.example.org/v2/cdxcanary/app/manifests/1",
      ),
      undefined,
    );
  });
});
