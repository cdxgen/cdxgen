import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { describeFirmwareRootfs } from "./firmwareRootfs.js";

const isWindows = process.platform === "win32";

function withRoot(files, fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-firmware-rootfs-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      const target = join(root, file);
      mkdirSync(content === undefined ? target : dirname(target), {
        recursive: true,
      });
      if (content !== undefined) {
        writeFileSync(target, content);
      }
    }
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const BASE = { "bin/busybox": "x", "etc/passwd": "x" };

function runtime(files) {
  return withRoot({ ...BASE, ...files }, (root) =>
    describeFirmwareRootfs(root)
      .properties.filter(({ name }) => name.includes(":runtime:"))
      .map(({ name, value }) => {
        assert.strictEqual(value, "true");
        return name.slice("cdx:firmware:runtime:".length);
      }),
  );
}

describe("describeFirmwareRootfs()", () => {
  it("recognises a root filesystem and its operating system", () =>
    withRoot(
      {
        ...BASE,
        "etc/os-release":
          'ID=openwrt\nVERSION_ID="24.10.0"\nPRETTY_NAME="OpenWrt 24.10.0"\n',
      },
      (root) => {
        const result = describeFirmwareRootfs(root);
        assert.strictEqual(result.isRootfs, true);
        assert.strictEqual(result.isOverlay, false);
        assert.deepStrictEqual(result.os, {
          id: "openwrt",
          version: "24.10.0",
          name: "OpenWrt 24.10.0",
        });
        assert.deepStrictEqual(result.properties, [
          { name: "cdx:firmware:os:id", value: "openwrt" },
          { name: "cdx:firmware:os:version", value: "24.10.0" },
          { name: "cdx:firmware:os:name", value: "OpenWrt 24.10.0" },
        ]);
      },
    ));

  it("gives nothing for a file", () =>
    withRoot({ image: "x" }, (root) => {
      const result = describeFirmwareRootfs(join(root, "image"));
      assert.strictEqual(result.isRootfs || result.isOverlay, false);
      assert.deepStrictEqual(result.properties, []);
    }));

  it("recognises overlays", () => {
    const describeTree = (files) =>
      withRoot(files, (root) => describeFirmwareRootfs(root));
    for (const files of [
      { "upper/etc/config/network": "x", work: undefined },
      { "cow/etc/hostname": "x" },
      { "etc/config/wireless": "x" },
    ]) {
      const result = describeTree(files);
      assert.strictEqual(result.isOverlay, true);
      assert.strictEqual(result.isRootfs, false);
      assert.deepStrictEqual(result.properties[0], {
        name: "cdx:firmware:overlay",
        value: "true",
      });
    }
    const boot = describeTree({ zImage: "x", "dtbs/a.dtb": "x" });
    assert.strictEqual(boot.isOverlay || boot.isRootfs, false);
    // An early microcode archive has a usr directory and no programs.
    const early = describeTree({ "usr/lib/firmware/a.bin": "x" });
    assert.strictEqual(early.isRootfs, false);
  });

  it("finds telnetd in the places that start it", () => {
    for (const files of [
      { "etc/init.d/S50telnet": "#!/bin/sh\n/usr/sbin/telnetd -F &\n" },
      { "etc/init.d/rcS": "if [ -x /a ]; then busybox telnetd; fi\n" },
      {
        "etc/init.d/S50telnet":
          'DAEMON="/usr/sbin/telnetd"\nstart() {\n start-stop-daemon -S -q -x $DAEMON -- -F\n}\n',
      },
      {
        "etc/init.d/telnet":
          "start_service() {\n procd_set_param command /usr/sbin/telnetd -F\n}\n",
      },
      { "etc/inittab": "::respawn:/usr/sbin/telnetd -F\n" },
      {
        "etc/inetd.conf":
          "telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd\n",
      },
      {
        "etc/xinetd.d/telnet":
          "service telnet\n{\n disable = no\n server = /usr/sbin/in.telnetd\n}\n",
      },
    ]) {
      assert.deepStrictEqual(
        runtime(files),
        ["telnetd"],
        Object.keys(files)[0],
      );
    }
  });

  it("does not take a mention of telnetd for a start", () => {
    for (const files of [
      {
        "etc/init.d/S50x":
          "# /usr/sbin/telnetd\nkillall telnetd\necho telnetd started\n[ -x /usr/sbin/telnetd ] && exit 0\nstart-stop-daemon -K -x /usr/sbin/telnetd\n",
      },
      { "etc/init.d/K50telnet": "telnetd\n" },
      { "etc/inittab": "::off:/usr/sbin/telnetd\n#::respawn:telnetd\n" },
      { "etc/inetd.conf": "#telnet stream tcp nowait root /sbin/telnetd\n" },
      {
        "etc/xinetd.d/telnet":
          "service telnet\n{\n disable = yes\n server = /usr/sbin/in.telnetd\n}\n",
      },
      // Run levels exist and none starts the script.
      { "etc/init.d/telnet": "telnetd\n", "etc/rc5.d/S10other": "true\n" },
    ]) {
      assert.deepStrictEqual(runtime(files), [], Object.keys(files)[0]);
    }
  });

  it("finds a shell offered to the network", () => {
    assert.deepStrictEqual(
      runtime({
        "etc/inetd.conf": "1524 stream tcp nowait root /bin/sh sh -i\n",
      }),
      ["networkShell"],
    );
    assert.deepStrictEqual(
      runtime({ "etc/init.d/rcS": "nc -ll -p 99 -e /bin/sh &\n" }),
      ["networkShell"],
    );
    assert.deepStrictEqual(
      runtime({ "etc/init.d/rcS": "telnetd -l /bin/ash -p 2323\n" }),
      ["telnetd", "networkShell"],
    );
  });

  it("reads the systemd units that a target wants", () => {
    const service = {
      "usr/lib/systemd/system/telnet@.service":
        "[Service]\nExecStart=-/usr/sbin/in.telnetd\n",
    };
    assert.deepStrictEqual(runtime(service), []);
    assert.deepStrictEqual(
      runtime({
        ...service,
        "etc/systemd/system/sockets.target.wants/telnet.socket": "[Socket]\n",
      }),
      ["telnetd"],
    );
  });

  it("never repeats text of a script", () =>
    withRoot(
      { ...BASE, "etc/init.d/rcS": "PASS=hunter2 telnetd -l /bin/sh\n" },
      (root) => {
        assert.ok(
          !JSON.stringify(describeFirmwareRootfs(root)).includes("hunter2"),
        );
      },
    ));

  it("reports a root directory that everyone can write to", () => {
    if (isWindows) {
      return;
    }
    withRoot(BASE, (root) => {
      const isReported = () =>
        describeFirmwareRootfs(root).properties.some(
          ({ name }) => name === "cdx:firmware:rootWorldWritable",
        );
      assert.strictEqual(isReported(), false);
      chmodSync(root, 0o777);
      assert.strictEqual(isReported(), true);
    });
  });

  it("does not follow links out of the tree", () => {
    if (isWindows) {
      return;
    }
    withRoot(
      { "init.d/rcS": "telnetd\n", "os-release": "ID=host\n" },
      (outside) =>
        withRoot({ "bin/sh": "x", "etc/x": "x" }, (root) => {
          symlinkSync(join(outside, "init.d"), join(root, "etc/init.d"));
          symlinkSync(
            join(outside, "os-release"),
            join(root, "etc/os-release"),
          );
          const result = describeFirmwareRootfs(root);
          assert.deepStrictEqual(result.properties, []);
        }),
    );
  });

  it("reads hostile scripts in linear time", () => {
    const start = Date.now();
    runtime({
      "etc/init.d/rcS": `${"a=".repeat(50000)}\n${"sh -c ".repeat(30000)}\n${"$x ".repeat(30000)}`,
      "etc/inittab": ":".repeat(200000),
    });
    assert.ok(Date.now() - start < 5000);
  });
});
