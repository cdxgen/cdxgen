/**
 * The idea behind this plugin came from the excellent pipdeptree package
 * https://github.com/tox-dev/pipdeptree
 *
 * We use the internal pip api to construct the dependency tree for modern python + pip environments
 */
import { readFileSync } from "node:fs";
import { delimiter, join } from "node:path";

import { PYTHON_EXCLUDED_COMPONENTS } from "../core/env.js";
import {
  getTmpDir,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
} from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import { printToolOutput } from "../core/toolOutput.js";

const PIP_TREE_PLUGIN_CONTENT = `
import importlib.metadata as importlib_metadata
import json
import sys
from functools import lru_cache

from pip._internal.metadata import pkg_resources
from pip._vendor.pkg_resources import parse_requirements

REQUIREMENT_MODULE_FOUND = False
try:
    from packaging.requirements import Requirement
    REQUIREMENT_MODULE_FOUND = True
except ImportError:
    try:
        from pip._vendor.packaging.requirements import Requirement
        REQUIREMENT_MODULE_FOUND = True
    except ImportError:
        pass

def frozen_req_from_dist(dist):
    try:
        from pip._internal.operations.freeze import FrozenRequirement
    except ImportError:
        from pip import FrozenRequirement
    try:
        from pip._internal import metadata

        dist = metadata.pkg_resources.Distribution(dist)
        try:
            fr = FrozenRequirement.from_dist(dist)
        except TypeError:
            fr = FrozenRequirement.from_dist(dist, [])
        return str(fr).strip()
    except ImportError:
        pass


def get_installed_distributions(python_path=None):
    dists = pkg_resources.Environment.from_paths(python_path).iter_installed_distributions(
        local_only=False,
        skip=(),
        user_only=False,
    )
    return [d._dist for d in dists]


@lru_cache(maxsize=None)
def _get_requires(dist):
    # dist.requires() makes pkg_resources evaluate every requirement for every
    # declared extra, which is quadratic in the size of METADATA. Only the
    # requirements of a plain install are needed, so evaluate each marker once.
    if not hasattr(dist, "_parsed_pkg_info"):
        return dist.requires()
    reqs = []
    for req_str in dist._parsed_pkg_info.get_all('Requires-Dist') or []:
        reqs.extend(parse_requirements(req_str))
    return [r for r in dict.fromkeys(reqs) if not r.marker or r.marker.evaluate({'extra': ''})]


def _get_extra_deps_from_dist(dist):
    extra_deps = {}
    if not dist:
        return extra_deps
    # all requirements, some of which may be extra-only:
    reqs = dist.metadata.get_all('Requires-Dist') or []
    # extras this package defines:
    extras = dist.metadata.get_all('Provides-Extra') or []
    # Only the extra named 'all' is consumed (_get_deps_from_extras). Evaluating
    # every requirement for every declared extra is quadratic in the size of METADATA.
    if "all" not in extras:
        return extra_deps
    for req_str in reqs:
        req = Requirement(req_str)
        if req.marker and 'extra' in str(req.marker) and req.marker.evaluate({'extra': 'all'}):
            extra_deps.setdefault("all", []).append({"name": str(req.name), "versionSpecifiers": str(req.specifier), "url": str(req.url) if req.url else None})
    return extra_deps


def _get_deps_from_extras(name_version_cache, name_dist_cache, extra_deps, visited=None, expanded=None):
    dependencies = []
    if not extra_deps:
        return dependencies
    if visited is None:
        visited = set()
    # The subtree of a package is written the first time it is met in one run,
    # and it is a leaf afterwards, so layered extras do not multiply.
    if expanded is None:
        expanded = set()

    # Treat an extra with the name 'all' as dependencies
    all_deps = extra_deps.get("all", [])
    for dep in all_deps:
        dep_name = dep["name"]
        if dep_name in visited:
            continue  # Avoid cycles
        visited.add(dep_name)

        dversion = name_version_cache.get(dep_name)
        if not dversion:
            continue
        dversionSpecifiers = dep.get("versionSpecifiers")
        dpurl = f"pkg:pypi/{dep_name.lower()}@{dversion}"
        dextra_deps = _get_extra_deps_from_dist(name_dist_cache.get(dep_name))
        ddependencies = []
        if dep_name not in expanded:
            expanded.add(dep_name)
            ddependencies = _get_deps_from_extras(
                name_version_cache, name_dist_cache, dextra_deps, visited.copy(), expanded
            )
        dependencies.append({
            "name": dep_name,
            "version": dversion,
            "versionSpecifiers": dversionSpecifiers,
            "purl": dpurl,
            "extra_deps": dextra_deps,
            "dependencies": ddependencies
        })
    return dependencies


def get_installed_with_extras():
    result = {}
    if not REQUIREMENT_MODULE_FOUND:
        return result
    name_version_cache = {}
    name_dist_cache = {}
    for dist in importlib_metadata.distributions():
        name = dist.metadata['Name']
        version = dist.version or ""
        name_version_cache[name] = version
        name_dist_cache[name] = dist
    for dist in importlib_metadata.distributions():
        name = dist.metadata['Name'] or ""
        version = dist.version or ""
        # extras this package defines:
        extras = dist.metadata.get_all('Provides-Extra') or []
        # map each extra → its extra-only dependencies
        extra_deps = _get_extra_deps_from_dist(dist)
        purl = f"pkg:pypi/{name.lower()}@{version}"
        dependencies = _get_deps_from_extras(name_version_cache, name_dist_cache, extra_deps, set())
        result[purl] = {
            'name': name,
            'version': version,
            'extras': extras,
            'purl': purl,
            'extra_deps': extra_deps,
            "dependencies": dependencies
        }
    return result


def find_deps(idx, path, purl, reqs, global_installed, traverse_count, expanded):
    freqs = []
    for r in reqs:
        d = idx.get(r.key)
        if not d:
            continue
        r.project_name = d.project_name if d is not None else r.project_name
        if r.key in path:
            print(f"Cycle detected: {' -> '.join(path)} -> {r.key}")
            continue
        current_path = path + [r.key]
        specs = sorted(r.specs, reverse=True)
        specs_str = ",".join(["".join(sp) for sp in specs]) if specs else ""
        dreqs = _get_requires(d)
        name = r.project_name
        version = importlib_metadata.version(r.key)
        purl = f"pkg:pypi/{name.lower()}@{version}"
        extra_deps = global_installed.get(purl, {}).get("extra_deps", {})
        dependencies = []
        # Every installed distribution has a top-level entry of its own, so the tree below one
        # is written only for its first occurrence in the run. Repeating it for every path and
        # under every parent makes the output grow with (distributions x edges) instead of with the graph
        if r.key not in expanded and traverse_count < 200:
            expanded.add(r.key)
            if dreqs:
                dependencies = find_deps(idx, current_path, purl, dreqs, global_installed, traverse_count + 1, expanded)
            dependencies += global_installed.get(purl, {}).get("dependencies", [])
        freqs.append(
            {
                "name": name,
                "version": version,
                "versionSpecifiers": specs_str,
                'purl': purl,
                "extra_deps": extra_deps,
                "dependencies": dependencies,
            }
        )
    return freqs


def main(argv):
    out_file = "piptree.json" if len(argv) < 2 else argv[-1]
    tree = []
    global_installed = get_installed_with_extras()
    pkgs = get_installed_distributions(python_path=None)
    idx = {p.key: p for p in pkgs}
    traverse_count = 0
    expanded = set()
    # The callers skip the trees of the excluded components, so these go last. Whatever they
    # share with the other distributions is then written in a tree that is read
    for p in sorted(pkgs, key=lambda p: p.key in ${JSON.stringify(PYTHON_EXCLUDED_COMPONENTS)}):
        fr = frozen_req_from_dist(p)
        if fr.startswith('# Editable'):
            fr = p.key
            tmpA = [fr,p.version]
        elif fr.startswith(('#', '-e')) or " @ " in fr:
            # Editable installs and direct references (name @ url) are not of the form name==version.
            # Any == found here belongs to the url or the path and must not become the version.
            tmpA = [fr]
        else:
            tmpA = fr.split("==")
        name = tmpA[0]
        if name.startswith("-e"):
            name = name.split("#egg=")[-1].split(" ")[0].split("&")[0]
        version = "latest"
        if len(tmpA) == 2:
            version = tmpA[1]
        pkgName = name.split(" ")[0]
        purl = f"pkg:pypi/{pkgName.lower()}@{version}"
        extra_deps = global_installed.get(purl, {}).get("extra_deps", "")
        all_dependencies = global_installed.get(purl, {}).get("dependencies", [])
        dependencies = find_deps(idx, [p.key], purl, _get_requires(p), global_installed, traverse_count + 1, expanded)
        tree.append(
            {
                "name": pkgName,
                "version": version,
                "purl": purl,
                "extra_deps": extra_deps,
                "dependencies": dependencies + all_dependencies,
            }
        )
    with open(out_file, mode="w", encoding="utf-8") as fp:
        json.dump(tree, fp)


if __name__ == "__main__":
    main(sys.argv)
`;

/**
 * Execute the piptree plugin and return the generated tree as json object.
 * The resulting tree would also include dependencies belonging to pip.
 * Usage analysis is performed at a later stage to mark many of these packages as optional.
 *
 * @param {Object} env Environment variables to use
 * @param {String} python_cmd Python command to use
 * @param {String} basePath Current working directory
 *
 * @returns {Object} Dependency tree
 */
export const getTreeWithPlugin = (env, python_cmd, basePath) => {
  let tree = [];
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-piptree-"));
  const pipPlugin = join(tempDir, "piptree.py");
  const pipTreeJson = join(tempDir, "piptree.json");
  const pipPluginArgs = [pipPlugin, pipTreeJson];
  safeWriteSync(pipPlugin, PIP_TREE_PLUGIN_CONTENT);
  if (env.PIP_TARGET) {
    // Python resolves an empty PYTHONPATH entry to the working directory, which
    // is the scanned tree, and searches it ahead of the standard library.
    const pythonPath = (env.PYTHONPATH || "").split(delimiter).filter(Boolean);
    if (!pythonPath.includes(env.PIP_TARGET)) {
      pythonPath.push(env.PIP_TARGET);
    }
    env.PYTHONPATH = pythonPath.join(delimiter);
  }
  const result = safeSpawnSync(python_cmd, pipPluginArgs, {
    cwd: basePath,
    env,
  });
  if (result.status !== 0 || result.error) {
    printToolOutput(undefined, result.stdout, result.stderr, result.error);
    reportMessage("CDX1406", {}, { ecosystem: "py", subject: basePath });
  }
  try {
    if (safeExistsSync(pipTreeJson)) {
      tree = JSON.parse(
        readFileSync(pipTreeJson, {
          encoding: "utf-8",
        }),
      );
    }
  } finally {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
  return tree;
};
