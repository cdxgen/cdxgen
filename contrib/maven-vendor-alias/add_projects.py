"""Add the artifacts that popular projects use to data/vendor-alias.json.

Reads the POM of the latest release of every project in projects.txt from Maven
Central, with its parents and the BOMs it imports, and collects the groupId and
artifactId of each managed and direct dependency. An artifactId that several
groups publish gets a list of them. These answers replace those of the index for
the same artifactId. No file of a scanned image goes into the list.

usage: python3 -I add_projects.py ../../data/vendor-alias.json.gz
"""

import gzip
import json
import pathlib
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

CENTRAL = "https://repo1.maven.org/maven2/"
MAX_POM_BYTES = 12 << 20
MAX_PARENTS = 8
MAX_IMPORTS = 6
COORDINATES = ("groupId", "artifactId", "version")


def read_xml(url):
    request = urllib.request.Request(url, headers={"User-Agent": "cdxgen-aliases"})
    with urllib.request.urlopen(request, timeout=40) as response:
        root = ET.fromstring(response.read(MAX_POM_BYTES))
    for element in root.iter():
        element.tag = element.tag.split("}")[-1]
    return root


class Poms:
    def __init__(self):
        self.poms = {}
        self.visited = set()
        self.groups = {}

    def read(self, coordinates):
        if coordinates not in self.poms:
            group, name, version = coordinates
            path = f"{group.replace('.', '/')}/{name}/{version}/{name}-{version}.pom"
            try:
                self.poms[coordinates] = read_xml(CENTRAL + path)
            except Exception:
                self.poms[coordinates] = None
        return self.poms[coordinates]

    def add(self, coordinates, depth=0):
        if coordinates in self.visited or depth > MAX_IMPORTS:
            return
        self.visited.add(coordinates)
        pom = self.read(coordinates)
        chain = []
        while pom is not None and len(chain) < MAX_PARENTS:
            chain.append(pom)
            parent = pom.find("parent")
            if parent is None:
                break
            pom = self.read(
                tuple((parent.findtext(key) or "").strip() for key in COORDINATES)
            )
        properties = {
            "project.groupId": coordinates[0],
            "project.version": coordinates[2],
        }
        for each in reversed(chain):
            for item in each.findall("properties/*"):
                properties[item.tag] = (item.text or "").strip()

        def resolve(text):
            for _ in range(6):
                text = re.sub(
                    r"\$\{([^{}]+)\}",
                    lambda match: properties.get(match[1], match[0]),
                    text or "",
                )
            return text.strip()

        for each in chain:
            for item in each.findall(
                "dependencyManagement/dependencies/dependency"
            ) + each.findall("dependencies/dependency"):
                found = tuple(resolve(item.findtext(key)) for key in COORDINATES)
                kind = resolve(item.findtext("type")) or "jar"
                if "$" in found[0] + found[1] or not found[0] or not found[1]:
                    continue
                if kind == "pom" and resolve(item.findtext("scope")) == "import":
                    self.add(found, depth + 1)
                elif kind in ("jar", "bundle"):
                    self.groups.setdefault(found[1], set()).add(found[0])


def latest_release(group, name):
    metadata = read_xml(f"{CENTRAL}{group.replace('.', '/')}/{name}/maven-metadata.xml")
    return [
        version.text
        for version in metadata.iter("version")
        if re.fullmatch(r"[\d.]+(\.Final|\.RELEASE)?", version.text or "")
    ][-1]


def main():
    target = pathlib.Path(sys.argv[1])
    projects = pathlib.Path(__file__).with_name("projects.txt").read_text().split()
    poms = Poms()
    for project in projects:
        group, name = project.split(":")
        try:
            poms.add((group, name, latest_release(group, name)))
        except Exception as error:
            print(f"{project} was not read: {error}", file=sys.stderr)
    packed = target.suffix == ".gz"
    content = target.read_bytes()
    aliases = json.loads(gzip.decompress(content) if packed else content)
    for name, groups in poms.groups.items():
        aliases[name] = sorted(groups) if len(groups) > 1 else next(iter(groups))
    content = (json.dumps(dict(sorted(aliases.items())), indent=2) + "\n").encode()
    target.write_bytes(gzip.compress(content, mtime=0) if packed else content)
    print(f"{len(poms.groups)} artifacts of {len(projects)} projects, {len(aliases)} in all")


if __name__ == "__main__":
    main()
