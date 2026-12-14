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


def tar_header(name, mode, size, typeflag=b"0"):
    header = bytearray(512)

    def put(offset, data):
        header[offset:offset + len(data)] = data

    put(0, name.encode("utf-8"))
    put(100, ("%07o\0" % mode).encode("ascii"))
    put(108, b"0000000\0")
    put(116, b"0000000\0")
    put(124, ("%011o\0" % size).encode("ascii"))
    put(136, ("%011o\0" % 0).encode("ascii"))
    put(148, b"        ")
    put(156, typeflag)
    put(257, b"ustar\0")
    put(263, b"00")
    put(265, b"root\0")
    put(297, b"root\0")
    put(329, b"0000000\0")
    put(337, b"0000000\0")
    put(148, ("%06o\0 " % sum(header)).encode("ascii"))
    return bytes(header)


def padded(data):
    return data + b"\0" * ((512 - len(data) % 512) % 512)


def pax_record(key, value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    rest = b" " + key.encode("utf-8") + b"=" + value + b"\n"
    length = len(rest) + 1
    while True:
        record = str(length).encode("ascii") + rest
        if len(record) == length:
            return record
        length = len(record)


def write_pax_size_override_tar(filename):
    # A hand-built stream whose first entry states a small size in its
    # header but a 1024-byte size in its PAX record, with a decimal mode
    # record (2541 decimal is 0o4755). A reader
    # that trusts the header size walks into the body and loses the
    # second entry, while a reader that honours the PAX size finds it.
    capped = capability_bytes(2, bits(SYS_ADMIN, NET_RAW), bits(NET_RAW), True)
    after = capability_bytes(1, bits(CHOWN, SETUID), bits(SETUID), True)
    pax_first = b"".join([
        pax_record("path", "usr/bin/capped-pax-size"),
        pax_record("size", "1024"),
        pax_record("mode", "2541"),
        pax_record(CAP_XATTR, capped),
    ])
    pax_second = b"".join([
        pax_record("path", "usr/bin/capped-after-pax"),
        pax_record(CAP_XATTR, after),
    ])
    chunks = [
        tar_header("PaxHeader/capped-pax-size", 0o644, len(pax_first), b"x"),
        padded(pax_first),
        tar_header("usr/bin/capped-pax-size", 0o644, 10),
        padded(b"A" * 1024),
        tar_header("PaxHeader/capped-after-pax", 0o644, len(pax_second), b"x"),
        padded(pax_second),
        tar_header("usr/bin/capped-after-pax", 0o755, 5),
        padded(b"hello"),
        b"\0" * 1024,
    ]
    path = os.path.join(HERE, filename)
    with open(path, "wb") as raw:
        raw.write(b"".join(chunks))
    print(path)


def write_pax_global_mode_tar(filename):
    # A global header whose decimal mode record (2541 is 0o4755) applies
    # to every following entry in the scanner mode facts.
    global_body = b"".join([
        pax_record("comment", "fixture"),
        pax_record("mode", "2541"),
    ])
    chunks = [
        tar_header("global", 0o644, len(global_body), b"g"),
        padded(global_body),
        tar_header("usr/bin/capped-global-mode", 0o644, 5),
        padded(b"hello"),
        tar_header("usr/bin/plain-after-global", 0o755, 2),
        padded(b"hi"),
        b"\0" * 1024,
    ]
    path = os.path.join(HERE, filename)
    with open(path, "wb") as raw:
        raw.write(b"".join(chunks))
    print(path)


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
    write_pax_size_override_tar("layer-pax-size-override.tar")
    write_pax_global_mode_tar("layer-pax-global-mode.tar")


if __name__ == "__main__":
    main()
