#!/usr/bin/env python3
import gzip
import os
import json
import re
import sys
import urllib.request
from pathlib import Path

# Setup paths
WORKSPACE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = WORKSPACE_DIR / "data"

def load_toolkit_licenses():
    """Load the licenses of the reference license toolkit checkout.

    The checkout is located via the SCANCODE_DIR environment variable. Falls
    back to a sibling checkout next to this repo.
    """
    toolkit_dir = Path(
        os.environ.get("SCANCODE_DIR") or WORKSPACE_DIR.parent / "scancode-toolkit"
    ).resolve()
    if not (toolkit_dir / "src" / "licensedcode").exists():
        raise SystemExit(
            "Could not locate the reference license toolkit. "
            "Set the SCANCODE_DIR environment variable to a valid checkout."
        )
    sys.path.insert(0, str(toolkit_dir / "src"))
    from licensedcode.models import load_licenses

    return load_licenses(with_deprecated=True)

def normalize_key(name):
    if not name:
        return ""
    # Lowercase and remove all non-alphanumeric/plus characters
    return re.sub(r'[^a-z0-9+]', '', name.lower())

def fetch_spdx_data():
    print("Fetching SPDX licenses...")
    with urllib.request.urlopen("https://raw.githubusercontent.com/spdx/license-list-data/main/json/licenses.json") as response:
        spdx_licenses = json.loads(response.read().decode('utf-8'))
        
    print("Fetching SPDX exceptions...")
    with urllib.request.urlopen("https://raw.githubusercontent.com/spdx/license-list-data/main/json/exceptions.json") as response:
        spdx_exceptions = json.loads(response.read().decode('utf-8'))
        
    return spdx_licenses, spdx_exceptions

GNU_LICENSES = ["GPL-1.0", "GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "AGPL-1.0", "AGPL-3.0", "GFDL-1.1", "GFDL-1.2", "GFDL-1.3"]

# What replaces the deprecated identifiers of SPDX. "GPL-2.0" in the names with
# an exception is read as GPL-2.0-only, as in the deprecated GPL-2.0 itself. The
# terms of eCos-2.0 and wxWindows allow later versions.
SPDX_REPLACEMENTS = {
    # Without '+' is deprecated in favor of '-only'
    **{base: f"{base}-only" for base in GNU_LICENSES},
    # With '+' is deprecated in favor of '-or-later'
    **{f"{base}+": f"{base}-or-later" for base in GNU_LICENSES},
    "BSD-2-Clause-FreeBSD": "BSD-2-Clause-Views",
    "BSD-2-Clause-NetBSD": "BSD-2-Clause",
    "Nunit": "zlib-acknowledgement",
    "StandardML-NJ": "SMLNJ",
    "bzip2-1.0.5": "bzip2-1.0.6",
    "GPL-2.0-with-autoconf-exception": "GPL-2.0-only WITH Autoconf-exception-2.0",
    "GPL-2.0-with-bison-exception": "GPL-2.0-only WITH Bison-exception-2.2",
    "GPL-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0",
    "GPL-2.0-with-font-exception": "GPL-2.0-only WITH Font-exception-2.0",
    "GPL-2.0-with-GCC-exception": "GPL-2.0-only WITH GCC-exception-2.0",
    "GPL-3.0-with-autoconf-exception": "GPL-3.0-only WITH Autoconf-exception-3.0",
    "GPL-3.0-with-GCC-exception": "GPL-3.0-only WITH GCC-exception-3.1",
    "eCos-2.0": "GPL-2.0-or-later WITH eCos-exception-2.0",
    "wxWindows": "LGPL-2.0-or-later WITH WxWindows-exception-3.1",
}


def read_license_db():
    with gzip.open(DATA_DIR / "license-db.json.gz") as f:
        return json.load(f)


def build_license_aliases(spdx_license_list, license_db):
    """Map normalised names to SPDX identifiers.

    A name of SPDX always means the license SPDX gives it. ScanCode uses some
    of the same words for other licenses, such as x11 for ICU, so its names
    only add to those of SPDX. Within SPDX an identifier wins over a full name,
    and a current license over a deprecated one with the same name.
    """
    spdx_names = {}
    entries = [
        *spdx_license_list["exceptions"].items(),
        *spdx_license_list["licenses"].items(),
    ]
    entries.sort(key=lambda entry: not entry[1]["isDeprecated"])
    for by_name in (True, False):
        for spdx_id, meta in entries:
            replacement = SPDX_REPLACEMENTS.get(spdx_id, spdx_id)
            # An alias is one identifier. The deprecations give expressions.
            spdx_names[normalize_key(meta["name"] if by_name else spdx_id)] = (
                spdx_id if " " in replacement else replacement
            )

    toolkit_names = {}
    for key, lic_info in license_db.items():
        names = [
            key,
            lic_info.get("name"),
            lic_info.get("short_name"),
            *lic_info.get("key_aliases", []),
            *lic_info.get("other_spdx_license_keys", []),
        ]
        for name in filter(None, names):
            toolkit_names[normalize_key(name)] = lic_info["spdx_license_key"]

    mapped_names = {}
    lic_mapping_path = DATA_DIR / "lic-mapping.json"
    if lic_mapping_path.exists():
        for entry in json.loads(lic_mapping_path.read_text()):
            for name in entry.get("names", []):
                if entry.get("exp") and normalize_key(name):
                    mapped_names[normalize_key(name)] = entry["exp"]
    return {**mapped_names, **spdx_names, **toolkit_names, **spdx_names}


def to_spdx_expression(expression, license_db):
    """Replace the ScanCode keys of an expression with SPDX identifiers."""
    return "".join(
        license_db[word.lower()]["spdx_license_key"]
        if word.lower() in license_db
        else word
        for word in re.split(r"([\s()]+)", expression)
    )


def build_license_deprecations(license_db):
    license_deprecations = {}
    # ScanCode replaced_by mappings
    for key, lic_info in license_db.items():
        if lic_info["is_deprecated"] and lic_info["replaced_by"]:
            canonical = lic_info["spdx_license_key"]
            expr = SPDX_REPLACEMENTS.get(canonical) or " OR ".join(
                to_spdx_expression(r, license_db) for r in lic_info["replaced_by"]
            )
            license_deprecations[canonical] = expr
            # Also index by key
            license_deprecations[key] = expr
    license_deprecations.update(SPDX_REPLACEMENTS)
    return license_deprecations


def write_compressed(path, text):
    """Write a gzip file that is the same on every run and platform."""
    # A zero mtime and a fixed OS byte leave nothing of the machine in the header.
    compressed = bytearray(gzip.compress(text.encode(), 9, mtime=0))
    compressed[9] = 3
    path.write_bytes(compressed)


def write_derived_files(spdx_license_list, license_db):
    for name, data in (
        ("license-aliases.json.gz", build_license_aliases(spdx_license_list, license_db)),
        ("license-deprecations.json", build_license_deprecations(license_db)),
    ):
        # The entries keep their place in the file, so a diff shows the changes.
        path = DATA_DIR / name
        is_compressed = path.suffix == ".gz"
        kept = {}
        if path.exists():
            content = path.read_bytes()
            kept = json.loads(gzip.decompress(content) if is_compressed else content)
        data = {key: data[key] for key in [*kept, *data] if key in data}
        text = json.dumps(data, indent=2)
        if is_compressed:
            write_compressed(path, text)
        else:
            path.write_text(text)
        print(f"Wrote {path}")


def main():
    # --derived rebuilds the two derived files from the shipped SPDX list and
    # license database, without the network or the toolkit.
    if "--derived" in sys.argv[1:]:
        write_derived_files(
            json.loads((DATA_DIR / "spdx-license-list.json").read_text()),
            read_license_db(),
        )
        return
    spdx_raw_licenses, spdx_raw_exceptions = fetch_spdx_data()
    
    # 1. Build spdx-license-list.json
    spdx_license_list = {
        "licenses": {},
        "exceptions": {}
    }
    
    for lic in spdx_raw_licenses.get("licenses", []):
        spdx_license_list["licenses"][lic["licenseId"]] = {
            "name": lic["name"],
            "isDeprecated": lic.get("isDeprecatedLicenseId", False),
            "isOsiApproved": lic.get("isOsiApproved", False),
            "isFsfLibre": lic.get("isFsfLibre", False),
            "seeAlso": lic.get("seeAlso", [])
        }
        
    for exc in spdx_raw_exceptions.get("exceptions", []):
        spdx_license_list["exceptions"][exc["licenseExceptionId"]] = {
            "name": exc["name"],
            "isDeprecated": exc.get("isDeprecatedLicenseId", False),
            "seeAlso": exc.get("seeAlso", [])
        }
        
    spdx_list_path = DATA_DIR / "spdx-license-list.json"
    with open(spdx_list_path, "w") as f:
        json.dump(spdx_license_list, f, indent=2)
    print(f"Wrote {spdx_list_path}")

    # 2. Build spdx-licenses.json: all identifiers in upstream list order,
    # licenses first, then exceptions, so diffs against a new SPDX release
    # stay readable.
    spdx_ids_path = DATA_DIR / "spdx-licenses.json"
    spdx_ids = [
        lic["licenseId"] for lic in spdx_raw_licenses.get("licenses", [])
    ] + [
        exc["licenseExceptionId"]
        for exc in spdx_raw_exceptions.get("exceptions", [])
    ]
    with open(spdx_ids_path, "w") as f:
        json.dump(spdx_ids, f, indent=2)
        f.write("\n")
    print(f"Wrote {spdx_ids_path}")
    # cdxgen emits these identifiers as license.id, which the bundled
    # CycloneDX spdx.schema.json enum must accept. Refresh it from
    # CycloneDX/specification, then run pnpm run gen:validators and update
    # lib/validator/schema-drift.poku.js and cdxgen-plugins-bin in step.
    with open(DATA_DIR / "spdx.schema.json") as f:
        schema_ids = set(json.load(f).get("enum", []))
    missing_ids = [spdx_id for spdx_id in spdx_ids if spdx_id not in schema_ids]
    if missing_ids:
        print(
            "WARNING: data/spdx.schema.json lacks "
            f"{len(missing_ids)} identifiers: {', '.join(missing_ids)}. "
            "Refresh it from CycloneDX/specification before committing."
        )

    # Load ScanCode licenses
    print("Loading ScanCode licenses...")
    scancode_licenses = load_toolkit_licenses()
    
    # 2. Build license-db.json
    license_db = {}
    for key, lic in scancode_licenses.items():
        ref = lic.to_reference()
        
        # Determine canonical SPDX ID or fallback
        canonical_spdx = ref.get("spdx_license_key")
        if not canonical_spdx or canonical_spdx.startswith("LicenseRef-scancode-"):
            canonical_spdx = f"LicenseRef-scancode-{key}"
            
        license_db[key] = {
            "key": key,
            "spdx_license_key": canonical_spdx,
            "other_spdx_license_keys": ref.get("other_spdx_license_keys", []),
            "key_aliases": ref.get("key_aliases", []),
            "short_name": ref.get("short_name"),
            "name": ref.get("name"),
            "category": ref.get("category", "Unstated License"),
            "is_exception": ref.get("is_exception", False),
            "is_deprecated": lic.is_deprecated,
            "replaced_by": lic.replaced_by or [],
            "osi_url": ref.get("osi_url"),
            "homepage_url": ref.get("homepage_url")
        }
        
    db_path = DATA_DIR / "license-db.json.gz"
    # One license per line. The file is compressed to keep the package small.
    rows = ",\n".join(
        f"{json.dumps(key)}:{json.dumps(entry, separators=(',', ':'))}"
        for key, entry in license_db.items()
    )
    write_compressed(db_path, f"{{\n{rows}\n}}\n")
    print(f"Wrote {db_path}")

    write_derived_files(spdx_license_list, license_db)

if __name__ == "__main__":
    main()
