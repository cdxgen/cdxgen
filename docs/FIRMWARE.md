# Firmware SBOMs

cdxgen can describe what is inside a firmware image: the modules of a UEFI BIOS, the stages of a coreboot ROM, the microcode and vendor blobs of a platform, and the kernel, bootloader and packages of an embedded Linux device.

```bash
cdxgen -t firmware -o bom.json firmware.bin
```

The types `uefi`, `bios`, `rom` and `fw` are aliases of `firmware`.

The image is opened by [romi](https://github.com/cdxgen/cdxgen-plugins-bin/blob/main/docs/ROMI.md), a separate helper written in Rust. Set `ROMI_CMD` to the path of the romi binary when the installed plugins do not include it. cdxgen reads images and never runs anything from them.

## What cdxgen can and cannot see

The firmware of a computer is in a flash chip on the mainboard. The operating system starts after it and knows only what the firmware reports about itself: a vendor, a version, a date and the GUID of the update. Scanning the disk of a host therefore says nothing about the modules in its flash chip. To see those, scan the image, which is the file the vendor publishes as an update or a copy read from the chip.

For a live host, [`cdxgen -t hbom`](HBOM.md) records the firmware version, the ESRT GUID and, with a cdx-hbom release that supports it, the boot order. The two BOMs can be [linked](#link-an-image-to-the-hosts-that-run-it).

Some limits follow from the images:

- Vendors encrypt or compress parts in their own formats. Such a part is named with a diagnostic and not opened.
- An update package does not always hold the whole chip. A region that the update does not touch is not in the file.
- A module without a debug path, a version or an embedded SBOM has a name and hashes but no release. cdxgen does not guess one.
- Vendors fix modules without changing their release, so a release alone does not prove that a module is vulnerable.

## Get an image

**Vendor updates.** The support page of a device offers its BIOS or firmware update. A capsule (`.cap`), a raw image (`.bin`, `.rom`, `.fd`) and a ZIP archive with images can be scanned directly. Cabinet archives (`.cab`), which the Linux Vendor Firmware Service (LVFS) uses, and self-extracting `.exe` files have to be extracted first, for example with `gcab -x`, `cabextract` or `7z x`. cdxgen names them with the diagnostic `archive-unsupported`.

**Hardware you own.** `flashrom -p internal -r flash.bin` reads the flash chip of many boards, and an external programmer reads the others. A dump can contain serial numbers, network addresses, keys and passwords of that machine, so treat the file as confidential. Reading a chip is safe on most desktop boards and can disturb the embedded controller of some laptops. Read the flashrom documentation for your board first.

**Virtual machines.** Hypervisor packages install UEFI images as ordinary files, such as `/usr/share/OVMF` and `/usr/share/AAVMF` on Debian and Ubuntu, and `/usr/share/edk2` on Fedora. Scan the file, or scan the host or container image with `--deep`.

**Embedded devices.** Vendors of routers, cameras and similar devices publish update files, and projects such as OpenWrt publish `sysupgrade` and `factory` images. On a device with a shell, `/proc/mtd` lists the flash partitions, which `dd` or `nanddump` can copy.

## Commands

| To scan | Command |
| --- | --- |
| One image, capsule or ZIP archive | `cdxgen -t firmware -o bom.json firmware.bin` |
| A directory of images | `cdxgen -t firmware -o bom.json images/` |
| A Linux device update in a tar archive | `cdxgen -t firmware -o bom.json update.tar` |
| The UEFI images in the packages of a container image | `cdxgen -t docker --deep -o bom.json debian:sid` |

A directory gives one BOM in which each image is a component. Two copies of one image are one component with two locations.

`--firmware-max-bytes` sets the largest image to open, which is 4 GiB by default. `--firmware-max-depth` sets how many levels of nested parts are opened, which is 64 by default. A scan that reaches a limit continues, and says so with a diagnostic. These two options cannot be set in a project configuration file, so that a scanned repository cannot change them.

The packages of a Linux root filesystem in an image are listed as in a container scan, without `--deep`. In a scan of an operating system or a container image, `--deep` opens the UEFI images that packages installed, and lists each firmware file of a package that no `WHENCE` file describes.

## Worked example: does an advisory affect this image?

[CVE-2026-97631](https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m) lets an attacker on the network run code in a machine while it boots over PXE, before the operating system starts. The flaw is in the module `UefiPxeBcDxe` of the EDK II package `NetworkPkg`. The fix was merged on 15 October 2026, and `edk2-stable202611` is the first stable release that has it. The image in this example is `QEMU_EFI.fd` from the Ubuntu package `qemu-efi-aarch64`.

Generate the BOM, and find the module:

```bash
cdxgen -t firmware -o bom.json QEMU_EFI.fd
```

```bash
jq '[.. | objects | select(.name? == "UefiPxeBcDxe") | {version, purl, cpe}]' bom.json
```

```json
[
  {
    "version": "edk2-2024.02",
    "purl": "pkg:github/tianocore/edk2@edk2-stable202402#NetworkPkg/UefiPxeBcDxe",
    "cpe": "cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*"
  }
]
```

The image has the module, from `NetworkPkg` of EDK II 2024.02. That release is older than the fix, so the module has the flaw unless Ubuntu added the fix to its own build. The changelog of the package answers that.

When the module is not in the list, look at the image before you conclude that it is absent:

```bash
jq '.metadata.component.properties[] | select(.name | test("complete|networkStack|diagnostic"))' bom.json
```

`cdx:firmware:networkStack` is `absent` only when every part of the image was read, every module was identified, and none belongs to the network stack. When the property is missing, the question is open.

Next, find the hosts that boot from the network. On each host, link its HBOM to the BOM of the image and run the audit:

```bash
cdxgen -t hbom --firmware-image-boms bom.json --bom-audit -o hbom.json .
```

The link needs a capsule image, because only a capsule carries the GUID that hosts report. `HBS-007` names hosts that try network boot before the installed system, and `HBS-008` those that have it as a fallback. Both need a cdx-hbom release that records the boot order.

Then decide:

- **The release is older than the fix and hosts boot from the network.** Update these first, or turn network boot off until the update is installed.
- **The release is older than the fix and network boot is off.** The module is present and does not run in the normal boot order. Schedule the update.
- **The vendor says the fix is in this image although the release is old.** Record that with a VEX statement that names the `bom-ref` of the module.
- **`networkStack` is `absent`.** This supports the VEX justification `vulnerable_code_not_present`.
- **The question is open.** Ask the vendor, and keep the diagnostics of the BOM with the request.

## The BOM model

Firmware BOMs are supported at CycloneDX 1.6, 1.7 and 2.0. Converting one to an older version is out of scope.

### Structure

For one image, `metadata.component` is the image, with type `firmware`. For a directory, `metadata.component` describes the directory and `components` holds one `firmware` component for each image.

Containment is expressed by nesting: a module is in the `components` of the volume that holds it, and a package is in the `components` of its filesystem. Many tools flatten components when they import a BOM, so nothing depends on the nesting alone. Every component inside an image also has

- `cdx:firmware:container`, the `bom-ref` of the component around it, and
- `cdx:firmware:path`, its place in the image as romi reports it, such as `0.1.18`.

The `dependencies` graph is kept for real dependencies, such as those between the packages of a filesystem. Containment is never repeated there.

Not every part of an image becomes a component. Sections, padding and the single files of a filesystem do not. Their facts are recorded on the component around them.

### Component types

| Part of the image | Type |
| --- | --- |
| Image, region, volume, partition, filesystem, vendor blob, option ROM, microcode, bootloader | `firmware` |
| UEFI driver, PEIM, SMM or MM module and the UEFI cores | `device-driver` |
| UEFI application | `application` |
| Linux kernel | `operating-system` |
| Variable store, and files of a volume that hold data | `data` |
| Certificate in a Secure Boot variable | `cryptographic-asset` |
| Packages of an embedded Linux filesystem | as in a container scan |

### Identity

The `bom-ref` of a component inside an image is `firmware:<sha256 of the image>#<path>`, and that of the image is `firmware:<sha256 of the image>`. Two scans of the same image give the same references. The reference does not come from the package URL, because one image can hold the same module twice with different contents.

A package URL is used only when a package identity is known:

| Component | purl | CPE |
| --- | --- | --- |
| EDK II module of a known release | `pkg:github/tianocore/edk2@edk2-stable202402#NetworkPkg/UefiPxeBcDxe` | `cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*` |
| EDK II module of an unknown release | none | none |
| Software named by an embedded CoSWID tag | `pkg:swid/...` | none |
| Package of an embedded Linux filesystem | the purl of its package manager | as in a container scan |
| Linux kernel | none | `cpe:2.3:o:linux:linux_kernel:<version>:*:*:*:*:*:*:*` |
| U-Boot | none | `cpe:2.3:a:denx:u-boot:<version>:*:*:*:*:*:*:*` |
| Microcode, CSME, FSP, PSP, AGESA, option ROM, vendor image | none | none |

Each UEFI module is a component of its own, and the subpath of its package URL names it. A consumer that ignores the subpath sees all modules of one release as one package. Use the `bom-ref`, or `cdx:firmware:guid` with the hash, to tell them apart. These also identify a module that has no package URL.

An EDK II release is written in different ways. A distribution builds from `edk2-2024.02`, and the upstream tag is `edk2-stable202402`. The component version is what the image states. The package URL uses the upstream tag, and is left out when the release does not match a known tag. The CPE uses the number alone, which is the form of the version ranges in the National Vulnerability Database.

A distribution or vendor can fix a module without changing its release. A matching release is a reason to look, not a verdict.

### Properties

All values are strings.

| Property | On | Meaning |
| --- | --- | --- |
| `cdx:firmware:kind` | every firmware component | `image`, `region`, `volume`, `filesystem`, `module`, `data`, `variable-store`, `certificate`, `kernel`, `bootloader`, `microcode`, `platform-blob`, `option-rom` or `sbom-component` |
| `cdx:firmware:format` | every firmware component | Format name from romi, such as `uefi-volume` or `squashfs` |
| `cdx:firmware:path` | parts of an image | Place in the image |
| `cdx:firmware:container` | parts of an image | `bom-ref` of the component around it |
| `cdx:firmware:offset` | parts of an image | Offset in the data of the parent part, in bytes |
| `cdx:firmware:size` | every firmware component | Size in bytes |
| `cdx:firmware:compression` | compressed parts | Compression of the nearest compressed part between the component and its container |
| `cdx:firmware:carved` | parts found by searching | Confidence of the match: `low`, `medium` or `high` |
| `cdx:firmware:guid` | UEFI volumes and files | GUID in upper case |
| `cdx:firmware:fileType` | UEFI files, coreboot files | Type from romi, such as `driver` or `peim` |
| `cdx:firmware:machine` | modules | Processor architecture |
| `cdx:firmware:subsystem` | modules | PE subsystem, such as `efi-boot-service-driver` |
| `cdx:firmware:edk2:release` | EDK II modules | Release as the image states it |
| `cdx:firmware:edk2:package` | EDK II modules | Package, such as `NetworkPkg` |
| `cdx:firmware:edk2:buildTarget` | EDK II modules | `DEBUG`, `RELEASE` or `NOOPT` from the debug path |
| `cdx:firmware:debugPath` | modules | Path of the debug file, without the directories before the EDK II tree |
| `cdx:firmware:depex` | modules | Dependency expression in readable form |
| `cdx:firmware:esrtGuid` | capsule images | Image type GUID, which a host reports in its ESRT |
| `cdx:firmware:esrtVersion` | capsule images | Update version as a decimal number |
| `cdx:firmware:signature:status` | capsules and modules | `unsigned`, `signed` or `digest-mismatch`. cdxgen does not verify signatures |
| `cdx:firmware:signature:signer` | signed parts | Subject of the signing certificate, or its issuer when the image has no more |
| `cdx:firmware:sbomSource` | components from an embedded SBOM | `coswid-pe`, `uswid`, `coreboot-cbfs`, `coswid` for a tag found on its own, `cyclonedx` or `spdx` |
| `cdx:firmware:sbomSigned` | components from an embedded SBOM | `true` when the module that carried the tag has a signature |
| `cdx:firmware:sbom:versionScheme` | components from an embedded SBOM | Version scheme of the tag, such as `semver` |
| `cdx:firmware:variable` | certificates | Secure Boot variable: `PK`, `KEK`, `db` or `dbx`, or its default |
| `cdx:firmware:secureboot:<variable>:certificateCount` | variable stores | Number of certificates |
| `cdx:firmware:secureboot:<variable>:hashCount` | variable stores | Number of hashes |
| `cdx:firmware:secureboot:<variable>:sha256` | variable stores | Digest of the content of the variable |
| `cdx:firmware:fileCount` | filesystems, Linux device firmware | Number of files |
| `cdx:firmware:overlay` | filesystems | `true` for a writable filesystem over a read-only root |
| `cdx:firmware:os:id`, `os:version`, `os:name` | filesystems | Operating system stated by the filesystem |
| `cdx:firmware:runtime:telnetd` | filesystems | `true` when an init script or inetd starts a telnet server |
| `cdx:firmware:runtime:networkShell` | filesystems | `true` when an init script or inetd offers a shell on a network port |
| `cdx:firmware:rootWorldWritable` | filesystems | `true` when every user can write to the root directory. romi does not pass on the mode of the root directory yet, so a scan of an image does not set it |
| `cdx:firmware:processorSignature` | microcode | Processor signature, as in the vendor's release notes. Repeated when a file has updates for several processors |
| `cdx:firmware:platformFlags` | microcode | Platform flags |
| `cdx:firmware:cpu` | microcode | Family, model and stepping, such as `06-8f-08`. Repeated in the same way |
| `cdx:firmware:pci:vendorId`, `pci:deviceId` | option ROMs | PCI identifiers |
| `cdx:firmware:codeType` | option ROMs | Type of the code |
| `cdx:firmware:diagnostic` | any | Something that was not read or contradicts itself: `<code>: <message>`, repeated |
| `cdx:firmware:complete` | image | `false` when a part was not read |
| `cdx:firmware:embeddedSbomCount` | image | Number of SBOM documents and tags in the image |
| `cdx:firmware:database:<name>` | the romi tool in `metadata.tools` | Edition of a name database that romi used |
| `cdx:firmware:moduleCount` | image | Number of UEFI modules |
| `cdx:firmware:networkStack` | image | `present` or `absent`. Left out when the image has no UEFI modules or a part was not read, because the question is then open |

### Evidence

`evidence.identity` holds the field, the confidence and the methods. The technique is `manifest-analysis`, `binary-analysis` or `hash-comparison`, and the value names the source, as in `debug-path: .../NetworkPkg/UefiPxeBcDxe/...`. An SBOM that the vendor put in the image wins over what cdxgen finds out itself, whose results stay as further methods. The CPE of an EDK II module of a known release stays on the component when the vendor's tag gives none, so that vulnerability tools still find it.

`evidence.occurrences` has the path in the image as location and, where it is known, the offset.

### Example

This is `UefiPxeBcDxe` in the BOM of Ubuntu's `QEMU_EFI.fd`, with some properties and methods left out:

```json
{
  "type": "device-driver",
  "name": "UefiPxeBcDxe",
  "bom-ref": "firmware:d2d1228a664adbaed2148c2661e30c930af9bf09f03b6d5aa2a8bbc9cb5cab43#0.1.18.0.1.0.64",
  "hashes": [
    {
      "alg": "SHA-256",
      "content": "cba3b40958520f61ef0cc352e3785098ea25516f0175d07d62d491f5d2e60817"
    }
  ],
  "version": "edk2-2024.02",
  "properties": [
    {
      "name": "cdx:firmware:container",
      "value": "firmware:d2d1228a664adbaed2148c2661e30c930af9bf09f03b6d5aa2a8bbc9cb5cab43#0.1.18.0.1.0"
    },
    {
      "name": "cdx:firmware:edk2:package",
      "value": "NetworkPkg"
    },
    {
      "name": "cdx:firmware:edk2:release",
      "value": "edk2-2024.02"
    },
    {
      "name": "cdx:firmware:guid",
      "value": "B95E9FDA-26DE-48D2-8807-1F9107AC5E3A"
    },
    {
      "name": "cdx:firmware:kind",
      "value": "module"
    },
    {
      "name": "cdx:firmware:path",
      "value": "0.1.18.0.1.0.64"
    },
    {
      "name": "cdx:firmware:signature:status",
      "value": "unsigned"
    }
  ],
  "purl": "pkg:github/tianocore/edk2@edk2-stable202402#NetworkPkg/UefiPxeBcDxe",
  "cpe": "cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*",
  "evidence": {
    "identity": [
      {
        "field": "purl",
        "confidence": 0.9,
        "methods": [
          {
            "technique": "binary-analysis",
            "confidence": 0.9,
            "value": "debug-path: .../NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe/DEBUG/UefiPxeBcDxe.dll"
          },
          {
            "technique": "manifest-analysis",
            "confidence": 0.6,
            "value": "ui-section: UefiPxeBcDxe"
          }
        ]
      }
    ],
    "occurrences": [
      {
        "location": "0.1.18.0.1.0.64",
        "offset": 7040128
      }
    ]
  }
}
```

### What the BOM does not cover

A part that could not be read is named by `cdx:firmware:diagnostic` on the component it concerns, and `cdx:firmware:complete` on the image is `false`. Without romi, the BOM holds only the image with its hashes and detected format, `cdx:firmware:complete` is `false`, and the diagnostic begins with `helper-missing`. A BOM without modules therefore never reads as an image without modules.

These codes are written by cdxgen. Others come from romi and are described in its documentation.

| Code | Meaning |
| --- | --- |
| `helper-missing`, `helper-not-run`, `helper-version` | romi is not installed or does not start, the scan was a dry run, or `ROMI_CMD` names a release that cdxgen does not support |
| `helper-failed`, `report-invalid`, `report-too-large` | romi stopped, or its report could not be used |
| `extract-failed`, `packages-unread` | The filesystems or the package database in the image were not read |
| `no-package-database` | A Linux system in the image lists no installed packages. Many vendors remove that list, and Buildroot has none |
| `archive-unsupported`, `archive-unreadable` | The file is an archive that has to be extracted first, or is damaged |
| `input-budget`, `item-limit`, `limit-reached` | A limit was reached |
| `unknown-format` | A part of 16 KiB or more, or the whole image, has a format that romi does not know. It can be encrypted or specific to the vendor |
| `sbom-not-read` | An SBOM in the image could not be read |
| `whence-missing` | No `WHENCE` file describes these firmware files of a Linux system |

## Device firmware of a Linux system

A scan of a Linux root filesystem or container image also describes the files in `/lib/firmware`. When the `WHENCE` file of the linux-firmware project is there, each driver gets one component with its files, versions and licence. Its `bom-ref` begins with `linux-firmware:` and its format is `linux-firmware`. Files that belong to a package are nested in that package. Many distributions leave `WHENCE` out: Ubuntu 24.04, Alpine and OpenWrt do, and Debian has only that of the AMD microcode. The package then says how many files are not described, and `--deep` lists them.

## Use the BOM with other tools

**Dependency-Track.** It accepts CycloneDX 1.6. Pass `--spec-version 1.6` when your version does not read 1.7. It flattens components on import, so use `cdx:firmware:container` to see where a part belongs. It looks up vulnerabilities by the CPE and the package URL, which only parts of a known release have.

**Grype.** It matches the CPE of EDK II modules: with the release 2023.08 it reports the PixieFail advisories, and with 2024.02 it does not. It reads components of the types `application` and `library` only and skips `device-driver`, so it names `Shell` and `UiApp` and not the network driver. Take its result as a statement about the EDK II release of the image, and look for the module with `cdxi` or `jq`. Some older EDK II advisories have no version range in the National Vulnerability Database, and match every release.

EDK II publishes its advisories in its own GitHub repository. An advisory without version data in the National Vulnerability Database, as CVE-2026-97631 was in December 2026, is not found by any tool that relies on that data. Follow the [advisory page](https://github.com/tianocore/edk2/security/advisories) as well.

**Audit and SARIF.** `cdxgen --bom-audit` runs the [`firmware-security` rules](BOM_AUDIT.md), such as those for test keys in Secure Boot, unsigned capsules, debug builds and telnet servers. `cdx-audit --bom bom.json --direct-bom-audit --report sarif` runs the rules on a saved BOM and writes SARIF. Its predictive audit looks packages up in their registries, which does not apply to firmware.

**Signing.** [cdx-sign](CDX_SIGN.md) signs a firmware BOM like any other. The signature covers the BOM and not the image, whose SHA-256 digest is in `metadata.component`.

**SPDX.** `--format spdx` writes SPDX 3.0.1. Every part of the image becomes a package, and the nesting is not kept.

**Explore.** [`cdxi`](REPL.md) has the commands `.firmware`, `.firmwaremodules`, `.firmwaresboms` and `.firmwarekeys`.

## Link an image to the hosts that run it

A host reports the GUID and version of its firmware in its HBOM, and an update capsule carries the same GUID. `cdxgen -t hbom --firmware-image-boms <file>` links the two and says whether the host runs the version of the image, an older or a newer one. See [HBOM](HBOM.md#link-the-firmware-of-a-host-to-a-firmware-image-bom).
