#!/usr/bin/env python3
"""Generate the committed OCI layer fixtures for issue #4989.

The capability values are raw struct vfs_cap_data bytes carried in a
SCHILY.xattr.security.capability PAX record. Python tarfile is used with
surrogateescape encoding so that bytes above 127 survive unchanged, which
keeps the declared PAX record length equal to the byte length of the value.
Running this script again rewrites the .tar fixtures next to it.
"""

import gzip
import io
import os
import struct
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
CAP_XATTR = "SCHILY.xattr.security.capability"

# Capability bit numbers, from linux/capability.h.
CHOWN = 0
SETUID = 7
NET_BIND_SERVICE = 10
NET_RAW = 13
SYS_ADMIN = 21
CHECKPOINT_RESTORE = 40


def bits(*numbers):
    value = 0
    for number in numbers:
        value |= 1 << number
    return value


def capability_bytes(revision, permitted, inheritable, effective, rootid=0):
    perm_lo = permitted & 0xFFFFFFFF
    perm_hi = (permitted >> 32) & 0xFFFFFFFF
    inh_lo = inheritable & 0xFFFFFFFF
    inh_hi = (inheritable >> 32) & 0xFFFFFFFF
    magic = (revision << 24) | (1 if effective else 0)
    if revision == 1:
        return struct.pack("<III", magic, perm_lo, inh_lo)
    value = struct.pack("<IIIII", magic, perm_lo, inh_lo, perm_hi, inh_hi)
    if revision == 3:
        value += struct.pack("<I", rootid)
    return value


def add_entry(tf, name, data=b"", mode=0o755, cap_value=None, type_=tarfile.REGTYPE, linkname=""):
    info = tarfile.TarInfo(name)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mode = mode
    info.type = type_
    info.linkname = linkname
    info.size = len(data) if type_ == tarfile.REGTYPE else 0
    if cap_value is not None:
        info.pax_headers = {
            CAP_XATTR: cap_value.decode("utf-8", "surrogateescape")
        }
    tf.addfile(info, io.BytesIO(data) if type_ == tarfile.REGTYPE else None)


def write_tar(filename, entries, gzip_compress=False):
    path = os.path.join(HERE, filename)
    raw = open(path, "wb")
    stream = gzip.GzipFile(filename=filename, mode="wb", fileobj=raw, mtime=0) if gzip_compress else raw
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT, encoding="utf-8", errors="surrogateescape") as tf:
        for entry in entries:
            add_entry(tf, **entry)
    stream.close()
    if gzip_compress:
        raw.close()
    print(path)


def main():
    v2 = capability_bytes(2, bits(SYS_ADMIN, NET_RAW), bits(NET_RAW), True)
    v3 = capability_bytes(3, bits(SYS_ADMIN, CHECKPOINT_RESTORE), bits(SYS_ADMIN), False, rootid=1000)
    v1 = capability_bytes(1, bits(CHOWN, SETUID), bits(SETUID), True)

    write_tar("layer-caps-v2.tar", [
        {"name": "usr/bin/capped-v2", "data": b"#!/bin/sh\n", "cap_value": v2},
    ])
    write_tar("layer-caps-v3.tar.gz", [
        {"name": "usr/bin/capped-v3", "data": b"#!/bin/sh\n", "cap_value": v3},
    ], gzip_compress=True)
    write_tar("layer-caps-v1.tar", [
        {"name": "usr/bin/capped-v1", "data": b"#!/bin/sh\n", "cap_value": v1},
    ])
    write_tar("layer-overwrite-caps.tar", [
        {"name": "usr/bin/capped-v2", "data": b"#!/bin/sh\n", "cap_value": capability_bytes(2, bits(CHOWN), 0, False)},
    ])
    write_tar("layer-uncapped-overwrite.tar", [
        {"name": "usr/bin/capped-v2", "data": b"#!/bin/sh\n"},
    ])
    write_tar("layer-whiteout.tar", [
        {"name": "usr/bin/.wh.capped-v2", "data": b"", "mode": 0o644},
    ])
    write_tar("layer-opaque-whiteout.tar", [
        {"name": "usr/bin/.wh..wh..opq", "data": b"", "mode": 0o644},
    ])
    write_tar("layer-symlink.tar", [
        {"name": "usr/bin/capped-target", "data": b"#!/bin/sh\n", "cap_value": capability_bytes(2, bits(NET_BIND_SERVICE), 0, True)},
        {"name": "usr/bin/capped-link", "mode": 0o777, "type_": tarfile.SYMTYPE, "linkname": "capped-target"},
    ])
    bad_magic = struct.pack("<IIIII", (9 << 24) | 1, bits(SYS_ADMIN), 0, 0, 0)
    truncated = capability_bytes(2, bits(SYS_ADMIN), 0, True)[:10]
    oversized = capability_bytes(2, bits(SYS_ADMIN), 0, True) + b"\x00\x00\x00\x00"
    write_tar("layer-corrupt-caps.tar", [
        {"name": "usr/bin/bad-magic", "data": b"x", "cap_value": bad_magic},
        {"name": "usr/bin/truncated", "data": b"x", "cap_value": truncated},
        {"name": "usr/bin/oversized", "data": b"x", "cap_value": oversized},
    ])
    write_tar("layer-setuid-passwd.tar", [
        {"name": "usr/bin/passwd", "data": b"#!/bin/sh\n", "mode": 0o4755},
    ])


if __name__ == "__main__":
    main()
