/**
 * What the recorder answers. A tool stops at its first failed request, which
 * would hide the names it asks for later, so each registry protocol that
 * cdxgen's package tools speak gets a small and valid answer for any name.
 */

import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

import { tar, tarGz, zip } from "./archives.js";

/** The versions every package appears to have. */
const VERSIONS = [
  "0.1.0",
  "1.0.0",
  "1.2.0",
  "1.3.0",
  "1.8.0",
  "2.0.0",
  "2.31.0",
  "4.13.2",
];

const hash = (algorithm, data, encoding = "hex") =>
  createHash(algorithm).update(data).digest(encoding);

const json = (value, type = "application/json") => ({
  status: 200,
  headers: { "content-type": type },
  content: JSON.stringify(value),
});

const text = (content, type = "text/plain") => ({
  status: 200,
  headers: { "content-type": type },
  content,
});

const bytes = (content) => text(content, "application/octet-stream");

function npm(host, path) {
  if (path.startsWith("/-/")) {
    return undefined;
  }
  const file = /^\/(.+)\/-\/[^/]+-(\d+\.\d+\.\d+)\.tgz$/.exec(path);
  const archive = (name, version) =>
    tarGz({
      "package/package.json": JSON.stringify({ name, version }),
    });
  if (file) {
    return bytes(archive(file[1], file[2]));
  }
  const parts = path.slice(1).split("/");
  const name = parts[0].startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
  const manifest = (version) => {
    const data = archive(name, version);
    return {
      name,
      version,
      dist: {
        tarball: `https://${host}/${name}/-/${name.split("/").at(-1)}-${version}.tgz`,
        shasum: hash("sha1", data),
        integrity: `sha512-${hash("sha512", data, "base64")}`,
      },
    };
  };
  const rest = parts.slice(name.split("/").length).filter(Boolean);
  if (rest.length) {
    return json(manifest(rest[0] === "latest" ? "1.0.0" : rest[0]));
  }
  return json({
    name,
    "dist-tags": { latest: "1.0.0" },
    modified: "2020-01-01T00:00:00.000Z",
    time: Object.fromEntries(
      VERSIONS.map((version) => [version, "2020-01-01T00:00:00.000Z"]),
    ),
    versions: Object.fromEntries(
      VERSIONS.map((version) => [version, manifest(version)]),
    ),
  });
}

const normalized = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");

function wheel(name, version) {
  const module = normalized(name).replaceAll("-", "_");
  const info = `${module}-${version}.dist-info`;
  return zip({
    [`${module}/__init__.py`]: "",
    [`${info}/METADATA`]: `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n`,
    [`${info}/WHEEL`]:
      "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    [`${info}/RECORD`]: "",
  });
}

function wheelFile(host, name, version) {
  const filename = `${normalized(name).replaceAll("-", "_")}-${version}-py3-none-any.whl`;
  const data = wheel(name, version);
  return {
    filename,
    url: `https://${host}/packages/${name}/${version}/${filename}`,
    hashes: { sha256: hash("sha256", data) },
    size: data.length,
  };
}

function pypi(host, path, accept) {
  const download = /^\/packages\/([^/]+)\/([^/]+)\//.exec(path);
  if (download) {
    return bytes(wheel(download[1], download[2]));
  }
  const simple = /\/(?:simple|\+simple)\/([^/]+)\/?$/.exec(path);
  if (simple) {
    const name = simple[1];
    const files = VERSIONS.map((version) => wheelFile(host, name, version));
    if (accept.includes("application/vnd.pypi.simple.v1+json")) {
      return json(
        {
          meta: { "api-version": "1.0" },
          name: normalized(name),
          files,
          versions: VERSIONS,
        },
        "application/vnd.pypi.simple.v1+json",
      );
    }
    return text(
      `<!DOCTYPE html><html><body>${files
        .map(
          (f) =>
            `<a href="${f.url}#sha256=${f.hashes.sha256}">${f.filename}</a>`,
        )
        .join("\n")}</body></html>`,
      "text/html",
    );
  }
  const api = /^\/pypi\/([^/]+)(?:\/([^/]+))?\/json$/.exec(path);
  if (api) {
    const [, name, asked] = api;
    const release = (version) => {
      const file = wheelFile(host, name, version);
      return [
        {
          filename: file.filename,
          url: file.url,
          digests: { sha256: file.hashes.sha256 },
          packagetype: "bdist_wheel",
          size: file.size,
          upload_time_iso_8601: "2020-01-01T00:00:00Z",
          yanked: false,
        },
      ];
    };
    const version = asked || "1.0.0";
    return json({
      info: { name, version, requires_dist: null, requires_python: null },
      urls: release(version),
      releases: Object.fromEntries(VERSIONS.map((v) => [v, release(v)])),
    });
  }
  return undefined;
}

/** A Go module path or version without the `!` escapes of the proxy. */
const unescape = (value) =>
  value.replace(/!([a-z])/g, (_all, letter) => letter.toUpperCase());

/**
 * Tell `go` that a module host serves the module proxy protocol itself, so
 * that a run which goes to the host directly gets on to the next step.
 */
function goImport(host, path) {
  return text(
    `<meta name="go-import" content="${host}${path} mod https://${host}/goproxy">`,
    "text/html",
  );
}

function goProxy(path) {
  const found = /^(?:\/goproxy)?\/(.+?)\/(?:@v\/(.+)|@latest)$/.exec(path);
  if (!found) {
    return undefined;
  }
  const module = unescape(found[1]);
  const major = Number(/\/v(\d+)$/.exec(module)?.[1] || 1);
  const versions = VERSIONS.filter((version) => {
    const own = Number(version.split(".")[0]);
    return major === 1 ? own <= 1 : own === major;
  }).map((version) => `v${version}`);
  const info = (version) =>
    json({ Version: version, Time: "2020-01-01T00:00:00Z" });
  if (!found[2]) {
    return info(versions.at(-1) || "v1.0.0");
  }
  if (found[2] === "list") {
    return text(`${versions.join("\n")}\n`);
  }
  const [, version, kind] = /^(.+)\.(info|mod|zip)$/.exec(found[2]) || [];
  if (!version) {
    return undefined;
  }
  const mod = `module ${module}\n\ngo 1.21\n`;
  if (kind === "info") {
    return info(unescape(version));
  }
  if (kind === "mod") {
    return text(mod);
  }
  const root = `${module}@${unescape(version)}`;
  const name = module
    .replace(/\/v\d+$/, "")
    .split("/")
    .at(-1)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
  return bytes(
    zip({
      [`${root}/go.mod`]: mod,
      [`${root}/lib.go`]: `package ${name}\n\n// Name says which module this is.\nconst Name = "${module}"\n`,
    }),
  );
}

function maven(path) {
  const checksum = /\.(sha1|md5|sha256|sha512)$/.exec(path)?.[1];
  const plain = checksum ? path.slice(0, -checksum.length - 1) : path;
  const found =
    /^\/(?:(?:.*?\/)?(?:maven2|m2|maven|repository\/[^/]+)\/)?(.+)\/([^/]+)$/.exec(
      plain,
    );
  if (!found) {
    return undefined;
  }
  const [, directory, file] = found;
  const parts = directory.split("/");
  // Maven's own plugins come from the image's local repository.
  if (/^org\/(apache\/maven|codehaus|cyclonedx)(\/|$)/.test(directory)) {
    return undefined;
  }
  let content;
  if (file === "maven-metadata.xml") {
    const artifact = parts.at(-1);
    content = `<metadata><groupId>${parts.slice(0, -1).join(".")}</groupId><artifactId>${artifact}</artifactId><versioning><latest>1.0.0</latest><release>1.0.0</release><versions>${VERSIONS.map((v) => `<version>${v}</version>`).join("")}</versions></versioning></metadata>`;
  } else {
    const version = parts.at(-1);
    const artifact = parts.at(-2);
    const group = parts.slice(0, -2).join(".");
    if (!group || !file.startsWith(`${artifact}-`)) {
      return undefined;
    }
    if (file.endsWith(".pom")) {
      const marker = artifact.endsWith(".gradle.plugin");
      const pom =
        marker || /(parent|platform|bom|dependencies)$/.test(artifact);
      // A library can bring a repository of its own that no configuration of
      // the project names.
      const declares = artifact.endsWith("-declares-repository")
        ? `  <repositories><repository><id>undeclared</id><url>https://undeclared.example.com/maven2</url></repository></repositories>
  <dependencies><dependency><groupId>${group}</groupId><artifactId>transitive-lib</artifactId><version>${version}</version></dependency></dependencies>
`
        : "";
      content = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>${group}</groupId>
  <artifactId>${artifact}</artifactId>
  <version>${version}</version>
  <packaging>${pom ? "pom" : "jar"}</packaging>
${!pom && group.endsWith(".internal") ? `  <parent><groupId>${group}</groupId><artifactId>parent</artifactId><version>${version}</version></parent>\n` : ""}${declares}${marker ? `  <dependencies><dependency><groupId>${group}</groupId><artifactId>plugin-impl</artifactId><version>${version}</version></dependency></dependencies>\n` : ""}</project>
`;
    } else if (file.endsWith(".jar")) {
      content = zip({ "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n" });
    } else {
      // Gradle module metadata and classifiers are absent.
      return undefined;
    }
  }
  return checksum ? text(hash(checksum, content)) : bytes(content);
}

function crateFile(name, version) {
  return tarGz({
    [`${name}-${version}/Cargo.toml`]: `[package]\nname = "${name}"\nversion = "${version}"\nedition = "2021"\n\n[lib]\npath = "lib.rs"\n`,
    [`${name}-${version}/lib.rs`]: "",
  });
}

function cargo(host, path) {
  if (path.endsWith("/config.json") || path === "/config.json") {
    return json({
      dl: `https://${host}/api/v1/crates`,
      api: `https://${host}`,
    });
  }
  const download = /\/api\/v1\/crates\/([^/]+)\/([^/]+)\/download$/.exec(path);
  if (download) {
    return bytes(crateFile(download[1], download[2]));
  }
  if (path.startsWith("/api/")) {
    return undefined;
  }
  const name = path.split("/").at(-1);
  return text(
    VERSIONS.map((version) =>
      JSON.stringify({
        name,
        vers: version,
        deps: [],
        cksum: hash("sha256", crateFile(name, version)),
        features: {},
        yanked: false,
      }),
    ).join("\n"),
  );
}

function nupkg(id, version) {
  return zip({
    [`${id}.nuspec`]: `<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>${id}</id><version>${version}</version><authors>test</authors><description>test</description></metadata></package>`,
    "lib/netstandard2.0/_._": "",
  });
}

function nuget(host, path) {
  if (path.endsWith("index.json") && path.split("/").length <= 3) {
    const base = `https://${host}`;
    return json({
      version: "3.0.0",
      resources: [
        { "@id": `${base}/v3-flatcontainer/`, "@type": "PackageBaseAddress/3.0.0" },
        {
          "@id": `${base}/v3/registration/`,
          "@type": "RegistrationsBaseUrl/3.6.0",
        },
      ],
    });
  }
  const flat = /\/v3-flatcontainer\/([^/]+)\/(?:index\.json|([^/]+)\/[^/]+\.nupkg)$/.exec(
    path,
  );
  if (flat) {
    return flat[2]
      ? bytes(nupkg(flat[1], flat[2]))
      : json({ versions: VERSIONS });
  }
  return undefined;
}

function gem(name, version) {
  const specification = `--- !ruby/object:Gem::Specification
name: ${name}
version: !ruby/object:Gem::Version
  version: ${version}
platform: ruby
authors:
- test
summary: test
files: []
require_paths:
- lib
specification_version: 4
`;
  return tar({
    "metadata.gz": gzipSync(specification),
    "data.tar.gz": tarGz({ "lib/empty.rb": "" }),
  });
}

function rubygems(path, names) {
  if (path === "/versions") {
    return text(
      `created_at: 2020-01-01T00:00:00Z\n---\n${names.map((name) => `${name} ${VERSIONS.join(",")} 0`).join("\n")}\n`,
    );
  }
  if (path === "/names") {
    return text(`---\n${names.join("\n")}\n`);
  }
  const info = /\/info\/([^/]+)$/.exec(path);
  if (info) {
    return text(
      `---\n${VERSIONS.map((version) => `${version} |checksum:${hash("sha256", gem(info[1], version))}`).join("\n")}\n`,
    );
  }
  const file = /\/gems\/(.+)-(\d+\.\d+\.\d+)\.gem$/.exec(path);
  return file ? bytes(gem(file[1], file[2])) : undefined;
}

function composer(host, path) {
  if (path.endsWith("/packages.json")) {
    return json({ "metadata-url": "/p2/%package%.json" });
  }
  const meta = /\/p2\/([^/]+\/[^/~]+)(~dev)?\.json$/.exec(path);
  if (meta) {
    const name = meta[1];
    return json({
      packages: {
        [name]: meta[2]
          ? []
          : VERSIONS.map((version) => ({
              name,
              version,
              version_normalized: `${version}.0`,
              dist: {
                type: "zip",
                url: `https://${host}/dist/${name}/${version}.zip`,
              },
            })),
      },
    });
  }
  const dist = /\/dist\/([^/]+\/[^/]+)\/([^/]+)\.zip$/.exec(path);
  return dist
    ? bytes(
        zip({
          "package/composer.json": JSON.stringify({ name: dist[1] }),
        }),
      )
    : undefined;
}

/** The trunk of CocoaPods lists names in files chosen by a hash of the name. */
function cocoapods(host, path, names) {
  if (path.endsWith("CocoaPods-version.yml")) {
    return text("---\nmin: 1.0.0\nlast: 1.17.0\nprefix_lengths:\n- 1\n- 1\n- 1\n");
  }
  const list = /all_pods_versions_(\w)_(\w)_(\w)\.txt$/.exec(path);
  if (list) {
    const prefix = list.slice(1).join("");
    return text(
      names
        .filter((name) => hash("md5", name).startsWith(prefix))
        .map((name) => [name, ...VERSIONS].join("/"))
        .join("\n"),
    );
  }
  const spec = /\/Specs\/.*\/([^/]+)\/([^/]+)\/[^/]+\.podspec\.json$/.exec(path);
  return spec
    ? json({
        name: spec[1],
        version: spec[2],
        source: { http: `https://${host}/pods/${spec[1]}.zip` },
      })
    : undefined;
}

/**
 * @param {Object} input
 * @param {string} input.host Host header without a port
 * @param {import("node:http").IncomingMessage} input.request
 * @param {{names: string[]}} input.catalog Names that registries which publish
 *   a list of everything have to list
 * @returns {{status: number, headers: Object, content: string|Buffer}|undefined}
 *   Undefined for a 404
 */
export function answer({ host, request, catalog }) {
  const path = decodeURIComponent(request.url.split("?")[0]).replace(
    /\/{2,}/g,
    "/",
  );
  const accept = String(request.headers.accept || "");
  const names = catalog?.names || [];
  // Go asks a proxy whether it serves the checksum database, and then the
  // database itself. Neither can be faked, and both requests are recorded.
  if (host === "sum.golang.org" || path.startsWith("/sumdb/")) {
    return undefined;
  }
  if (/(^|\.)cocoapods\.org$/.test(host) || host.startsWith("pods.")) {
    return cocoapods(host, path, names);
  }
  // A private feed that is down.
  if (host.startsWith("down.")) {
    return { status: 503, headers: {}, content: "unavailable\n" };
  }
  if (request.url.includes("go-get=1")) {
    return goImport(host, path);
  }
  if (path.includes("/@v/") || path.endsWith("/@latest")) {
    return goProxy(path);
  }
  if (/(^|\.)(rubygems\.org)$/.test(host) || host.startsWith("gems.")) {
    return rubygems(path, names);
  }
  if (/(^|\.)crates\.io$/.test(host) || host.startsWith("cargo.")) {
    return cargo(host, path);
  }
  if (/(^|\.)nuget\.org$/.test(host) || host.startsWith("nuget.")) {
    return nuget(host, path);
  }
  if (/(^|\.)packagist\.org$/.test(host) || host.startsWith("composer.")) {
    return composer(host, path);
  }
  if (/(^|\.)(pypi\.org|pythonhosted\.org)$/.test(host) || host.startsWith("pypi.")) {
    return pypi(host, path, accept);
  }
  if (
    /(^|\.)(apache\.org|gradle\.org|maven\.org|google\.com|jitpack\.io)$/.test(
      host,
    ) ||
    host.startsWith("maven.") ||
    /\.(pom|jar|module)(\.\w+)?$|maven-metadata\.xml/.test(path)
  ) {
    return maven(path);
  }
  if (/(^|\.)(npmjs\.(org|com)|yarnpkg\.com)$/.test(host) || host.startsWith("npm.")) {
    return npm(host, path);
  }
  return undefined;
}
