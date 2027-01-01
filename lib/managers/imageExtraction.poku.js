import { createHash } from "node:crypto";
import {
  existsSync,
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
import { join } from "node:path";

import { assert, describe, it } from "poku";
import { Header } from "tar";

import { getOSPackages } from "./binary.js";
import { extractFromManifest } from "./docker.js";
import { isSecretImageFile, listUnpackagedSystemFiles } from "./imageFiles.js";

// node-tar's packer cleans up names and links, so the headers of a hostile
// layer are written by hand.
const layerOf = (entries) =>
  Buffer.concat([
    ...entries.flatMap(
      ({ path, content = "", type = "File", linkpath, mode = 0o644 }) => {
        const body = Buffer.from(content);
        const header = new Header({
          path,
          linkpath,
          type,
          mode,
          size: body.length,
          mtime: new Date(0),
        });
        header.encode();
        return [
          header.block,
          body,
          Buffer.alloc((512 - (body.length % 512)) % 512),
        ];
      },
    ),
    Buffer.alloc(1024),
  ]);

const file = (path, content = path) => ({ path, content });
const link = (path, linkpath) => ({ path, linkpath, type: "Link" });
const symlink = (path, linkpath) => ({ path, linkpath, type: "SymbolicLink" });

const withImage = async (layers, check, { budget, prepare } = {}) => {
  const work = mkdtempSync(join(tmpdir(), "cdxgen-image-"));
  try {
    const image = join(work, "image");
    const root = join(image, "all-layers");
    mkdirSync(root, { recursive: true });
    prepare?.(root, work);
    const names = layers.map((_layer, index) => `layer-${index}.tar`);
    for (const [index, name] of names.entries()) {
      writeFileSync(join(image, name), layerOf(layers[index]));
    }
    writeFileSync(join(image, "config.json"), "{}");
    writeFileSync(
      join(image, "manifest.json"),
      JSON.stringify([{ Config: "config.json", Layers: names }]),
    );
    const exportData = await extractFromManifest(
      join(image, "manifest.json"),
      {},
      image,
      root,
      {},
      budget,
    );
    await check({
      exportData,
      root,
      work,
      has: (path) => existsSync(join(root, path)),
      read: (path) => readFileSync(join(root, path), "utf-8"),
    });
  } finally {
    rmSync(work, { force: true, recursive: true });
  }
};

describe("paths left out of an extracted image", () => {
  it("anchors the excluded directories at the root of the image", async () => {
    const kept = [
      "usr/lib/node_modules/foo-dev/package.json",
      "go/pkg/mod/golang.org/x/sys/unix/a.go",
      "srv/app/logs/index.js",
      "srv/proc/main.js",
      "srv/dev/main.js",
      "opt/x/usr/share/man/a.1",
      "usr/share/mandoc/a",
      "opt/passwd-tool.conf.d/a",
      "opt/app/etc/passwd.js",
    ];
    const dropped = [
      "dev/a",
      "proc/a",
      "sys/a",
      "logs/a",
      "./dev/b",
      "/dev/c",
      "usr/share/man/man1/a.1",
      "usr/share/zoneinfo/UTC",
      "usr/share/icons/a",
      "usr/share/i18n/a",
      "root/.gnupg/secring.gpg",
      "root/.dotnet/a",
    ];
    await withImage([[...kept, ...dropped].map((p) => file(p))], ({ has }) => {
      for (const path of kept) {
        assert.ok(has(path), `${path} is extracted`);
      }
      for (const path of dropped) {
        assert.ok(!has(path), `${path} is not extracted`);
      }
    });
  });

  it("never extracts accounts, however the archive spells them", async () => {
    const spellings = [
      "etc/shadow",
      "./etc/shadow",
      "/etc/shadow",
      "etc//shadow-",
      "etc/./gshadow",
      "etc/passwd",
      "etc/machine-id",
      "usr/etc/shadow",
      "srv/rootfs/etc/gshadow-",
      "opt/../etc/shadow",
    ];
    await withImage(
      [[file("etc/hosts"), ...spellings.map((p) => file(p, "secret"))]],
      ({ has, root }) => {
        assert.ok(has("etc/hosts"));
        assert.deepStrictEqual(readdirSync(join(root, "etc")), ["hosts"]);
        assert.ok(!has("usr/etc/shadow"));
        assert.ok(!has("srv/rootfs/etc/gshadow-"));
      },
    );
  });

  it("never creates a device node, also outside dev", async () => {
    const node = (path, type) => ({ path, type });
    await withImage(
      [
        [
          node("srv/dev/null", "CharacterDevice"),
          node("srv/disk", "BlockDevice"),
          node("srv/pipe", "FIFO"),
          link("srv/null", "srv/dev/null"),
          file("srv/a"),
        ],
      ],
      ({ root }) => {
        assert.deepStrictEqual(readdirSync(join(root, "srv")), ["a"]);
      },
    );
  });
});

describe("copyright files of an extracted image", () => {
  it("takes the copyright files and nothing else from usr/share/doc", async () => {
    await withImage(
      [
        [
          file("usr/share/doc/foo/copyright"),
          file("usr/share/doc/foo/README"),
          file("usr/share/doc/foo/examples/copyright"),
          file("usr/share/doc/copyright"),
          file("usr/share/licenses/foo/LICENSE"),
        ],
      ],
      ({ has, root }) => {
        assert.deepStrictEqual(readdirSync(join(root, "usr/share/doc")), [
          "foo",
        ]);
        assert.deepStrictEqual(readdirSync(join(root, "usr/share/doc/foo")), [
          "copyright",
        ]);
        assert.ok(has("usr/share/licenses/foo/LICENSE"));
      },
    );
  });

  it("follows links between documentation directories, over layers", async () => {
    await withImage(
      [
        [
          symlink("usr/share/doc/libfoo1", "foo"),
          symlink("usr/share/doc/libfoo-dev", "/usr/share/doc/libfoo1"),
          symlink("usr/share/doc/bar/copyright", "../foo/copyright"),
          file("usr/share/doc/foo/copyright", "old"),
        ],
        [file("usr/share/doc/foo/copyright", "new")],
      ],
      ({ read }) => {
        for (const name of ["foo", "libfoo1", "libfoo-dev", "bar"]) {
          assert.strictEqual(read(`usr/share/doc/${name}/copyright`), "new");
        }
      },
    );
  });

  it("gives no licence for a link that leads elsewhere, in a circle or nowhere", async () => {
    await withImage(
      [
        [
          symlink("usr/share/doc/a", "b"),
          symlink("usr/share/doc/b", "a"),
          symlink("usr/share/doc/c", "../../../../../../outside"),
          symlink("usr/share/doc/d", "missing"),
          symlink("usr/share/doc/e", "."),
          symlink("usr/share/doc/f/copyright", "/etc/hosts"),
          symlink("usr/share/doc/g/copyright", "/srv/copyright"),
          symlink("usr/share/doc/h", "../../../srv"),
          file("etc/hosts"),
          file("srv/copyright"),
        ],
      ],
      ({ has }) => {
        for (const name of ["a", "b", "c", "d", "e", "f", "g", "h"]) {
          assert.ok(!has(`usr/share/doc/${name}/copyright`), name);
        }
      },
      {
        prepare: (_root, work) => {
          mkdirSync(join(work, "outside"));
          writeFileSync(join(work, "outside", "copyright"), "host");
        },
      },
    );
  });

  it("forgets what a later layer removes or replaces", async () => {
    await withImage(
      [
        [
          file("usr/share/doc/foo/copyright", "foo"),
          file("usr/share/doc/now-link/copyright", "stale"),
          symlink("usr/share/doc/removed", "foo"),
          symlink("usr/share/doc/now-dir", "foo"),
        ],
        [
          file("usr/share/doc/.wh.removed", ""),
          symlink("usr/share/doc/now-link", "foo"),
          { path: "usr/share/doc/now-dir/", type: "Directory" },
          file("usr/share/doc/now-dir/copyright", "own"),
        ],
      ],
      ({ has, read }) => {
        assert.ok(!has("usr/share/doc/removed"));
        assert.strictEqual(read("usr/share/doc/now-link/copyright"), "foo");
        assert.strictEqual(read("usr/share/doc/now-dir/copyright"), "own");
      },
    );
    await withImage(
      [
        [
          file("usr/share/doc/foo/copyright"),
          symlink("usr/share/doc/bar", "foo"),
        ],
        [
          file("usr/share/doc/.wh..wh..opq", ""),
          file("usr/share/doc/foo/copyright"),
        ],
      ],
      ({ has }) => assert.ok(!has("usr/share/doc/bar")),
    );
  });
});

describe("hard links of an extracted image", () => {
  it("creates them without using more space, with the facts of the target", async () => {
    await withImage(
      [
        [
          { ...file("usr/bin/foo"), mode: 0o4755 },
          link("usr/bin/foo-link", "./usr/bin/foo"),
          link("opt/new/dir/foo", "/usr/bin/foo-link"),
          link("usr/lib/early", "usr/lib/late"),
          file("usr/lib/late"),
        ],
      ],
      ({ exportData, has, read, root }) => {
        assert.strictEqual(read("usr/bin/foo-link"), "usr/bin/foo");
        assert.strictEqual(read("opt/new/dir/foo"), "usr/bin/foo");
        assert.ok(has("usr/lib/early"));
        assert.strictEqual(
          statSync(join(root, "usr/bin/foo")).ino,
          statSync(join(root, "opt/new/dir/foo")).ino,
        );
        for (const path of [
          "/usr/bin/foo",
          "/usr/bin/foo-link",
          "/opt/new/dir/foo",
        ]) {
          assert.strictEqual(exportData.fileModes.get(path), 0o4000, path);
        }
      },
    );
  });

  it("keeps the order of the layers and their whiteouts", async () => {
    await withImage(
      [
        [
          file("bin/a", "one"),
          link("bin/b", "bin/a"),
          link("bin/c", "bin/a"),
          file("bin/d", "old"),
          file("bin/e", "old"),
          file("bin/f", "old"),
        ],
        [
          file("bin/a", "two"),
          file("bin/.wh.c", ""),
          link("bin/d", "bin/a"),
          link("bin/e", "etc/shadow"),
          symlink("bin/f", "a"),
          file("etc/shadow", "secret"),
        ],
      ],
      ({ has, read }) => {
        // The second layer replaces the name bin/a, not the content that
        // bin/b still names.
        assert.strictEqual(read("bin/a"), "two");
        assert.strictEqual(read("bin/b"), "one");
        assert.ok(!has("bin/c"));
        assert.strictEqual(read("bin/d"), "two");
        // The old files must not pass for the links that replaced them
        assert.ok(!has("bin/e"));
        assert.ok(!has("bin/f"));
      },
    );
  });

  it("neither reads nor writes a file of the host", async () => {
    await withImage(
      [
        [
          file("srv/a", "image"),
          link("srv/up", "../../host/secret"),
          link("srv/mid", "srv/../../../host/secret"),
          link("srv/through", "way-out/secret"),
          link("srv/self", "srv/self"),
          link("srv/dir", "srv"),
          link("srv/none", ""),
          link("../../host/secret", "srv/a"),
          link("way-out/secret", "srv/a"),
          link("way-out/new", "srv/a"),
          link("srv/a", "srv/a"),
        ],
        // Writing to a name must not reach the other names of the file
        [link("srv/b", "srv/a")],
        [file("srv/b", "changed")],
      ],
      ({ read, root, work }) => {
        assert.deepStrictEqual(readdirSync(join(root, "srv")).sort(), [
          "a",
          "b",
        ]);
        assert.strictEqual(read("srv/a"), "image");
        assert.strictEqual(read("srv/b"), "changed");
        assert.deepStrictEqual(readdirSync(join(work, "host")), ["secret"]);
        assert.strictEqual(
          readFileSync(join(work, "host", "secret"), "utf-8"),
          "host",
        );
      },
      {
        prepare: (root, work) => {
          mkdirSync(join(work, "host"));
          writeFileSync(join(work, "host", "secret"), "host");
          // A link that something else left in the directory
          symlinkSync(join(work, "host"), join(root, "way-out"), "junction");
        },
      },
    );
  });

  it("counts every link against the budget of the image", async () => {
    const links = Array.from({ length: 50 }, (_value, index) =>
      link(`srv/${index}`, "srv/a"),
    );
    const budget = { maxBytes: 20 * 4096, usedBytes: 0 };
    await withImage(
      [[file("srv/a"), ...links]],
      ({ root }) => {
        assert.ok(readdirSync(join(root, "srv")).length < 20);
      },
      { budget },
    );
  });
});

describe("files whose names differ in case", () => {
  it("never reports the hash of another file", async () => {
    const sha256 = (text) => createHash("sha256").update(text).digest("hex");
    const status =
      "Package: foo\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\n\n";
    const contents = {
      "usr/bin/HEAD": "upper",
      "usr/bin/head": "lower",
      "usr/bin/Tool": "first layer",
      "usr/bin/tool": "second layer",
      "usr/bin/plain": "plain",
    };
    await withImage(
      [
        [
          file("etc/os-release", 'ID=debian\nVERSION_ID="13"\n'),
          file("var/lib/dpkg/status", status),
          ...[
            "usr/bin/HEAD",
            "usr/bin/head",
            "usr/bin/Tool",
            "usr/bin/plain",
          ].map((path) => ({ ...file(path, contents[path]), mode: 0o755 })),
        ],
        [file("usr/bin/tool", contents["usr/bin/tool"])],
        // A link is not extracted and must not take the other file with it
        [symlink("usr/bin/PLAIN", "plain")],
      ],
      async ({ exportData, has, root }) => {
        assert.ok(has("usr/bin/plain"));
        const ignoresCase = has("USR");
        assert.strictEqual(exportData.fileDigests.size, ignoresCase ? 4 : 0);
        const { executables } = await getOSPackages(
          root,
          { Env: ["PATH=/usr/bin"] },
          { exportData },
        );
        let checked = 0;
        for (const component of executables) {
          const path = component.properties
            .find(({ name }) => name === "internal:SrcFile")
            .value.slice(1);
          const reported = component.hashes?.find(
            ({ alg }) => alg === "SHA-256",
          );
          assert.strictEqual(reported?.content, sha256(contents[path]), path);
          checked += 1;
        }
        assert.ok(checked >= 3);
      },
    );
  });
});

const sha256 = (text) => createHash("sha256").update(text).digest("hex");

const directory = (path) => ({ path, type: "Directory" });

const hashesOf = ({ layerFiles }) =>
  Object.fromEntries(
    [...layerFiles].map(([path, file]) => [path, file.sha256]).sort(),
  );

describe("files that are hashed in the layers", () => {
  it("takes what is left out of /usr and media files, and no secrets", async () => {
    const listed = [
      "opt/app/logo.PNG",
      "usr/lib64/libdevmapper.so",
      "usr/share/doc/foo/README",
      "usr/share/man/man1/a.1",
      "usr/share/zoneinfo/UTC",
    ];
    await withImage(
      [
        [
          ...listed.map((path) => file(path)),
          file("usr/share/doc/foo/copyright"),
          file("etc/issue"),
          file("etc/passwd"),
          file("etc/shadow"),
          file("usr/etc/shadow-"),
          file("root/.gnupg/secring.gpg"),
          file("root/.gnupg/photo.jpg"),
          file("home/me/.ssh/photo.jpg"),
          file("sys/a.png"),
          file("usr/share/man/.wh.a.1", ""),
          { path: "usr/share/man/fifo", type: "FIFO" },
        ],
      ],
      ({ exportData, has }) => {
        assert.deepStrictEqual(
          hashesOf(exportData),
          Object.fromEntries(
            listed.map((path) => [`/${path}`, sha256(path)]).sort(),
          ),
        );
        for (const path of listed) {
          assert.ok(!has(path), path);
        }
      },
    );
  });

  it("keeps the order of the layers and their whiteouts", async () => {
    const dir = "usr/share/man";
    await withImage(
      [
        [
          file(`${dir}/changed`, "old"),
          file(`${dir}/twice`, "first"),
          file(`${dir}/twice`, "second"),
          file(`${dir}/removed`),
          file(`${dir}/linked`),
          file(`${dir}/now-dir`),
          file(`${dir}/gone/a`),
          file(`${dir}/opaque/a`),
          file(`${dir}/kept/a`),
          file(`${dir}/now-file/a`),
          file(`${dir}/now-link/a`),
        ],
        [
          directory(`${dir}/`),
          directory(`${dir}/kept/`),
          directory(`${dir}/now-dir/`),
          file(`${dir}/now-dir/a`),
          file(`${dir}/changed`, "new"),
          file(`${dir}/added`),
          // The whiteouts come last, and do not concern this layer
          file(`${dir}/.wh.added`, ""),
          file(`${dir}/.wh.removed`, ""),
          file(`${dir}/.wh.gone`, ""),
          file(`${dir}/opaque/b`),
          file(`${dir}/opaque/.wh..wh..opq`, ""),
          symlink(`${dir}/linked`, "kept/a"),
          symlink(`${dir}/now-link`, "kept"),
          file(`${dir}/now-file`),
        ],
      ],
      ({ exportData }) => {
        const contents = {
          changed: "new",
          twice: "second",
          "now-dir/a": `${dir}/now-dir/a`,
          "kept/a": `${dir}/kept/a`,
          "opaque/b": `${dir}/opaque/b`,
          "now-file": `${dir}/now-file`,
          added: `${dir}/added`,
        };
        assert.deepStrictEqual(
          hashesOf(exportData),
          Object.fromEntries(
            Object.entries(contents)
              .map(([name, text]) => [`/${dir}/${name}`, sha256(text)])
              .sort(),
          ),
        );
      },
    );
  });

  it("gives a hard link the hash of its target", async () => {
    await withImage(
      [
        [
          file("usr/share/man/a", "page"),
          link("usr/share/man/b", "usr/share/man/a"),
          link("usr/share/man/early", "usr/share/late"),
          file("usr/share/late", "late"),
          link("usr/share/page", "usr/share/man/a"),
          link("usr/share/plain", "usr/share/late"),
          link("usr/share/man/missing", "usr/share/none"),
          link("usr/share/man/self", "usr/share/man/self"),
          link("usr/share/man/up", "../../host/secret"),
          link("usr/share/man/hidden", "etc/shadow"),
          link("usr/share/man/key", "etc/ssl/private/a.pem"),
          link("etc/shadow-", "usr/share/man/a"),
          file("etc/shadow", "secret"),
          file("etc/ssl/private/a.pem", "secret"),
        ],
        // Another name of the file keeps its content
        [
          file("usr/share/man/a", "changed"),
          link("usr/share/man/c", "usr/share/man/b"),
          file("usr/share/page", "extracted now"),
        ],
      ],
      ({ exportData, read }) => {
        assert.deepStrictEqual(hashesOf(exportData), {
          "/usr/share/man/a": sha256("changed"),
          "/usr/share/man/b": sha256("page"),
          "/usr/share/man/c": sha256("page"),
          "/usr/share/man/early": sha256("late"),
        });
        assert.strictEqual(read("usr/share/page"), "extracted now");
      },
    );
  });

  it("lists them like the files on the disk", async () => {
    const files = {
      "etc/issue": "a",
      "etc/Issue": "b",
      "usr/lib/Sys/a": "first directory",
      "usr/lib/sys/b": "second directory",
      "usr/share/app/logo.png": "c",
      "usr/share/app/Logo.png": "d",
      "usr/share/zoneinfo/UTC": "e",
    };
    await withImage(
      [Object.entries(files).map(([path, content]) => file(path, content))],
      async ({ exportData, has, root }) => {
        const { unpackagedFiles } = await getOSPackages(
          root,
          { Env: ["PATH=/usr/bin"] },
          { exportData },
        );
        for (const { hashes, properties } of unpackagedFiles) {
          const path = properties[0].value.slice(1);
          assert.strictEqual(hashes[2].content, sha256(files[path]), path);
        }
        assert.strictEqual(unpackagedFiles.length, has("ETC") ? 6 : 7);
      },
    );
  });
});

describe("files that no package owns", () => {
  it("lists those of the system and none of applications", async () => {
    const listed = [
      "etc/app/config",
      "etc/os-release",
      "lib/apk/db/installed",
      "opt/docker/sbom/a.json",
      "usr/share/app/index.html",
      "usr/share/app/logo.png",
      "var/lib/dpkg/status",
    ];
    const key =
      "-----BEGIN PRIVATE KEY-----\nMC4=\n-----END PRIVATE KEY-----\n";
    await withImage(
      [
        [
          ...listed.map((path) => file(path)),
          file("app/index.js"),
          file("opt/app/a"),
          file("opt/dockerfile/a"),
          file("home/me/a"),
          file("usr/local/a"),
          file("usr/local/a.png"),
          file("usr/src/a"),
          file("usr/share/doc/a/b"),
          file("usr/lib/node_modules/a/index.js"),
          file("usr/lib/node_modules/a/logo.png"),
          file("usr/lib/python3/site-packages/a.py"),
          file("var/lib/app/data"),
          file("etc/machine-id"),
          file("etc/ssl/private/a.pem"),
          file("etc/app/tls.key"),
          file("etc/app/bundle.pem", `certificate\n${key}`),
          symlink("etc/link", "/etc/os-release"),
        ],
      ],
      async ({ exportData, root }) => {
        const { unpackagedFiles } = await getOSPackages(
          root,
          { Env: ["PATH=/usr/bin"] },
          { exportData },
        );
        assert.deepStrictEqual(
          unpackagedFiles
            .map(({ hashes, properties, purl }) => [
              properties[0].value,
              hashes[2].content,
              purl.slice(purl.indexOf("#") + 1),
            ])
            .sort(),
          listed.map((path) => [`/${path}`, sha256(path), path]),
        );
      },
    );
  });

  it("stops at the limit, with the configuration first", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-files-"));
    try {
      for (const dir of ["etc", "usr"]) {
        mkdirSync(join(root, dir));
        for (const name of ["a", "b", "c"]) {
          writeFileSync(join(root, dir, name), name);
        }
      }
      mkdirSync(join(root, "outside"));
      writeFileSync(join(root, "outside", "a"), "a");
      symlinkSync(join(root, "outside"), join(root, "etc", "dir"), "junction");
      const list = (limit, known = []) =>
        listUnpackagedSystemFiles(
          root,
          {},
          (path) => known.includes(path),
          limit,
        );
      assert.deepStrictEqual(list(4), {
        files: ["/etc/a", "/etc/b", "/etc/c", "/usr/a"],
        complete: false,
      });
      assert.deepStrictEqual(list(4, ["/etc/b", "/usr/c"]), {
        files: ["/etc/a", "/etc/c", "/usr/a", "/usr/b"],
        complete: true,
      });
      assert.deepStrictEqual(
        listUnpackagedSystemFiles(join(root, "etc", "a"), {}, () => false, 4),
        { files: [], complete: true },
      );
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("knows the files that can hold secrets", () => {
    for (const path of [
      "/etc/shadow",
      "etc/gshadow-",
      "etc/shadow.bak",
      "etc/passwd.dpkg-old",
      "usr/etc/shadow",
      "etc/security/opasswd",
    ]) {
      assert.ok(isSecretImageFile(path, true), path);
    }
    for (const path of [
      "etc/ssh/ssh_host_rsa_key",
      "etc/ppp/chap-secrets",
      "etc/apt/auth.conf.d/a.conf",
      "etc/krb5.keytab",
      "root/.ssh/id_rsa",
      "root/.gnupg/trustdb.gpg",
    ]) {
      assert.ok(isSecretImageFile(path, true), path);
    }
    assert.ok(isSecretImageFile("usr/share/app/server.key"));
    for (const path of [
      "usr/lib/python3/test/server.key",
      "etc/group",
      "etc/pam.d/passwd",
      "etc/shadowed",
      "etc/apk/keys/a.rsa.pub",
      "etc/ssh/ssh_host_rsa_key.pub",
      "usr/bin/passwd",
    ]) {
      assert.ok(!isSecretImageFile(path, true), path);
    }
  });
});
