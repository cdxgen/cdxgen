// A Go project and a Go program can state the same version of the standard
// library. The scan of a project writes it without a purl and with the bom-ref
// `pkg:golang/stdlib@v1.25.3`. A program inside an npm package gives it the purl
// `pkg:golang/stdlib@1.25.3`, which vulnerability databases know.

import { mergeDependencies, trimComponents } from "./depsUtils.js";
import { goStdlibPurl } from "./purl.js";

const PROJECT_REF_PREFIX = "pkg:golang/stdlib@v";

/**
 * Make one component of the two forms of the Go standard library where a BOM
 * has both for one version. The one with the purl is kept. It takes over the
 * properties, the scope and the dependency edges of the other.
 *
 * @param {Object} bomJson BOM, changed in place
 */
export function mergeGoStdlibComponents(bomJson) {
  const projectForms = (bomJson?.components || []).filter(
    (component) =>
      !component.purl && component["bom-ref"]?.startsWith(PROJECT_REF_PREFIX),
  );
  for (const projectForm of projectForms) {
    const purl = goStdlibPurl(
      `go${projectForm["bom-ref"].slice(PROJECT_REF_PREFIX.length)}`,
    );
    const programForm =
      purl && bomJson.components.find((component) => component.purl === purl);
    if (!programForm) {
      continue;
    }
    const dependencies = bomJson.dependencies || [];
    // Its scope is left out by the project scan, which means required.
    trimComponents(
      [
        programForm,
        { ...projectForm, purl, scope: projectForm.scope || "required" },
      ],
      dependencies,
    );
    bomJson.components = bomJson.components.filter(
      (component) => component !== projectForm,
    );
    // Two entries can have the same ref now.
    bomJson.dependencies = mergeDependencies([], dependencies);
  }
}
