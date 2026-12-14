/**
 * Tests for workload components emitted from Kubernetes, Compose, and Helm
 * manifests (#4987). The tests set CDXGEN_ALLOWED_HOSTS and PATH for the
 * scan process, so they run sequentially at the top level in their own file
 * instead of racing other tests in the same process.
 */
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, it } from "poku";

import { resetRunState } from "../core/runState.js";
import { createBom, createContainerSpecLikeBom } from "./index.js";

const dataDir = fileURLToPath(new URL("../../test/data", import.meta.url));

function propertyMap(component) {
  return Object.fromEntries(
    (component.properties || []).map((property) => [
      property.name,
      property.value,
    ]),
  );
}

function workloadComponents(result) {
  return (result?.bomJson?.components || []).filter((component) =>
    String(component["bom-ref"] || "").startsWith("urn:cdxgen:"),
  );
}

async function scanProject(files, options) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-workload-4987-"));
  const savedHosts = process.env.CDXGEN_ALLOWED_HOSTS;
  process.env.CDXGEN_ALLOWED_HOSTS = "allowed.example.com";
  try {
    for (const [name, fixture] of Object.entries(files)) {
      cpSync(join(dataDir, fixture), join(root, name), {
        force: true,
      });
    }
    resetRunState();
    const result = await createContainerSpecLikeBom(root, {
      projectType: ["kubernetes"],
      specVersion: 1.6,
      multiProject: true,
      installDeps: false,
      ...options,
    });
    return { root, result };
  } catch (err) {
    rmSync(root, { force: true, recursive: true });
    throw err;
  } finally {
    if (savedHosts === undefined) {
      delete process.env.CDXGEN_ALLOWED_HOSTS;
    } else {
      process.env.CDXGEN_ALLOWED_HOSTS = savedHosts;
    }
  }
}

await it("emits one application component per container linked to its image", async () => {
  const { root, result } = await scanProject({
    "deployment.yaml": "workload-pss-compliant.yaml",
    "secret.yaml": "workload-adversarial.yaml",
  });
  try {
    const workloads = workloadComponents(result);
    assert.strictEqual(workloads.length, 3);
    const web = workloads.find(
      (component) =>
        component["bom-ref"] ===
        "urn:cdxgen:k8s:Deployment/prod/compliant#container:web#0",
    );
    assert.ok(web, "the compliant workload component is present");
    assert.strictEqual(web.type, "application");
    assert.strictEqual(web.purl, undefined);
    const webProps = propertyMap(web);
    assert.strictEqual(webProps["cdx:k8s:container:runAsNonRoot"], "true");
    assert.strictEqual(webProps["cdx:k8s:imageRef"], "example.com/web:1.0");
    const imageComponents = (result.bomJson.components || []).filter(
      (component) => component.type === "container",
    );
    assert.ok(
      imageComponents.some((component) =>
        String(component["bom-ref"] || "").startsWith("pkg:oci/web@"),
      ),
      "the image component is present",
    );
    const dependency = (result.bomJson.dependencies || []).find(
      (row) => row.ref === web["bom-ref"],
    );
    assert.ok(dependency?.dependsOn?.length >= 1);
    assert.ok(
      dependency.dependsOn.some((ref) => ref.startsWith("pkg:oci/")),
      "the workload depends on the image component",
    );
    const serialized = JSON.stringify(result.bomJson);
    assert.ok(!serialized.includes("topsecret-value"));
    assert.ok(!serialized.includes("hunter2"));
    assert.ok(!serialized.includes("topsecret-literal-value"));
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("keeps one workload component when the same manifest is scanned by auto-detect and by explicit type", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-workload-dedup-4987-"));
  const savedHosts = process.env.CDXGEN_ALLOWED_HOSTS;
  process.env.CDXGEN_ALLOWED_HOSTS = "allowed.example.com";
  try {
    cpSync(
      join(dataDir, "workload-pss-compliant.yaml"),
      join(root, "deployment.yaml"),
    );
    cpSync(
      join(dataDir, "workload-pss-compliant.yaml"),
      join(root, "copy.yaml"),
    );
    resetRunState();
    const explicit = await createContainerSpecLikeBom(root, {
      projectType: ["kubernetes"],
      specVersion: 1.6,
      multiProject: true,
      installDeps: false,
    });
    const explicitWorkloads = workloadComponents(explicit);
    assert.strictEqual(explicitWorkloads.length, 1);
    assert.strictEqual(
      explicitWorkloads[0]["bom-ref"],
      "urn:cdxgen:k8s:Deployment/prod/compliant#container:web#0",
    );
    resetRunState();
    const auto = await createBom(root, {
      specVersion: 1.6,
      installDeps: false,
    });
    const autoWorkloads = workloadComponents(auto);
    assert.strictEqual(autoWorkloads.length, 1);
    assert.strictEqual(
      autoWorkloads[0]["bom-ref"],
      explicitWorkloads[0]["bom-ref"],
    );
    assert.deepStrictEqual(
      autoWorkloads[0].properties,
      explicitWorkloads[0].properties,
    );
  } finally {
    if (savedHosts === undefined) {
      delete process.env.CDXGEN_ALLOWED_HOSTS;
    } else {
      process.env.CDXGEN_ALLOWED_HOSTS = savedHosts;
    }
    rmSync(root, { force: true, recursive: true });
  }
});

await it("keeps one workload component per file when two manifests differ in their facts", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-workload-overlay-4987-"));
  const savedHosts = process.env.CDXGEN_ALLOWED_HOSTS;
  process.env.CDXGEN_ALLOWED_HOSTS = "allowed.example.com";
  const manifest = (privileged) =>
    [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: app",
      "  namespace: prod",
      "spec:",
      "  template:",
      "    spec:",
      "      containers:",
      "        - name: web",
      "          image: example.com/web:1.0",
      "          securityContext:",
      `            privileged: ${privileged}`,
      "",
    ].join("\n");
  try {
    writeFileSync(join(root, "dev.yaml"), manifest("false"));
    writeFileSync(join(root, "prod.yaml"), manifest("true"));
    resetRunState();
    const result = await createContainerSpecLikeBom(root, {
      projectType: ["kubernetes"],
      specVersion: 1.6,
      multiProject: true,
      installDeps: false,
    });
    const workloads = workloadComponents(result);
    assert.strictEqual(workloads.length, 2);
    const refs = new Set(workloads.map((component) => component["bom-ref"]));
    assert.strictEqual(refs.size, 2);
    for (const workload of workloads) {
      const props = propertyMap(workload);
      const fromProd = String(props["internal:SrcFile"]).endsWith("prod.yaml");
      assert.strictEqual(
        props["cdx:k8s:container:privileged"],
        fromProd ? "true" : "false",
      );
      const privilegedValues = (workload.properties || []).filter(
        (property) => property.name === "cdx:k8s:container:privileged",
      );
      assert.strictEqual(privilegedValues.length, 1);
    }
    // The same workload in one file alone stays a single component.
    rmSync(join(root, "dev.yaml"));
    resetRunState();
    const single = await createContainerSpecLikeBom(root, {
      projectType: ["kubernetes"],
      specVersion: 1.6,
      multiProject: true,
      installDeps: false,
    });
    assert.strictEqual(workloadComponents(single).length, 1);
  } finally {
    if (savedHosts === undefined) {
      delete process.env.CDXGEN_ALLOWED_HOSTS;
    } else {
      process.env.CDXGEN_ALLOWED_HOSTS = savedHosts;
    }
    rmSync(root, { force: true, recursive: true });
  }
});

await it("emits Compose service facts on the component and on the service entry", async () => {
  const { root, result } = await scanProject(
    { "docker-compose.yml": "compose-workload.yml" },
    { projectType: ["docker-compose"] },
  );
  try {
    const sock = workloadComponents(result).find(
      (component) => component["bom-ref"] === "urn:cdxgen:compose:sockshort#0",
    );
    assert.ok(sock, "the compose service component is present");
    const sockProps = propertyMap(sock);
    assert.strictEqual(
      sockProps["cdx:compose:service:hostSocketMounts"],
      "/var/run/docker.sock",
    );
    assert.strictEqual(sockProps["cdx:compose:service:privileged"], "true");
    const serviceEntry = (result.bomJson.services || []).find(
      (service) => service.name === "sockshort",
    );
    assert.ok(serviceEntry, "the CycloneDX service entry is present");
    assert.strictEqual(
      propertyMap(serviceEntry)["cdx:compose:service:hostSocketMounts"],
      "/var/run/docker.sock",
    );
    const serialized = JSON.stringify(result.bomJson);
    assert.ok(!serialized.includes("topsecret-value"));
    assert.ok(!serialized.includes("hunter2"));
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

function writeHelmStub(binDir, marker, body) {
  mkdirSync(binDir, { recursive: true });
  writeFileSync(
    join(binDir, "helm"),
    [
      "#!/bin/sh",
      `printf '%s\\n' "$*" >> ${JSON.stringify(marker)}`,
      ...body,
      "",
    ].join("\n"),
  );
  chmodSync(join(binDir, "helm"), 0o755);
}

async function scanHelmProject(chartFixture, stubBody, scanOptions, mutate) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-helm-4987-"));
  const binDir = join(root, "bin");
  const chartDir = join(root, "chart");
  const marker = join(root, "helm-runs.txt");
  const savedPath = process.env.PATH;
  try {
    cpSync(join(dataDir, chartFixture), chartDir, { recursive: true });
    if (mutate) {
      mutate(chartDir);
    }
    writeHelmStub(binDir, marker, stubBody);
    process.env.PATH = [binDir, savedPath].filter(Boolean).join(delimiter);
    resetRunState();
    const result = await createBom(chartDir, {
      specVersion: 1.6,
      installDeps: true,
      ...scanOptions,
    });
    let runs = "";
    try {
      runs = readFileSync(marker, "utf-8");
    } catch {
      runs = "";
    }
    return { root, result, runs };
  } catch (err) {
    rmSync(root, { force: true, recursive: true });
    throw err;
  } finally {
    if (savedPath === undefined) {
      delete process.env.PATH;
    } else {
      process.env.PATH = savedPath;
    }
  }
}

await it("renders a chart through a stubbed helm binary and records workload facts", async () => {
  if (process.platform === "win32") {
    return;
  }
  const rendered = join(dataDir, "helm-workload-rendered.yaml");
  const { root, result, runs } = await scanHelmProject(
    "helm-workload-chart",
    [`cat ${JSON.stringify(rendered)}`],
    { projectType: ["helm"] },
  );
  try {
    assert.ok(runs.includes("template"));
    assert.ok(runs.includes("workload-app"));
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "workload-app",
    );
    assert.ok(chart, "the chart component is present");
    assert.strictEqual(propertyMap(chart)["cdx:helm:rendered"], "true");
    const workloads = workloadComponents(result);
    assert.strictEqual(workloads.length, 1);
    assert.strictEqual(
      workloads[0]["bom-ref"],
      "urn:cdxgen:k8s:Deployment/default/workload-app-app#container:app#0",
    );
    const props = propertyMap(workloads[0]);
    assert.strictEqual(props["cdx:helm:rendered"], "true");
    assert.strictEqual(props["cdx:helm:chartName"], "workload-app");
    assert.strictEqual(props["cdx:k8s:container:privileged"], "true");
    assert.strictEqual(props["cdx:k8s:workload:hostNetwork"], "true");
    const dependency = (result.bomJson.dependencies || []).find(
      (row) => row.ref === workloads[0]["bom-ref"],
    );
    assert.ok(dependency?.dependsOn?.[0]?.startsWith("pkg:oci/"));
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("stamps a lowercase chart.yaml with its rendered state", async () => {
  if (process.platform === "win32") {
    return;
  }
  const rendered = join(dataDir, "helm-workload-rendered.yaml");
  const { root, result } = await scanHelmProject(
    "helm-workload-chart",
    [`cat ${JSON.stringify(rendered)}`],
    { projectType: ["helm"] },
    (chartDir) => {
      renameSync(join(chartDir, "Chart.yaml"), join(chartDir, "chart.yaml"));
    },
  );
  try {
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "workload-app",
    );
    assert.ok(chart, "the chart component is present");
    assert.strictEqual(propertyMap(chart)["cdx:helm:rendered"], "true");
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("reaches the Helm render through auto-detect as well", async () => {
  if (process.platform === "win32") {
    return;
  }
  const rendered = join(dataDir, "helm-workload-rendered.yaml");
  const { root, result, runs } = await scanHelmProject(
    "helm-workload-chart",
    [`cat ${JSON.stringify(rendered)}`],
    {},
  );
  try {
    assert.ok(runs.includes("template"));
    const workloads = workloadComponents(result);
    assert.strictEqual(workloads.length, 1);
    assert.strictEqual(propertyMap(workloads[0])["cdx:helm:rendered"], "true");
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("falls back with rendered=false and the error class only when the render fails", async () => {
  if (process.platform === "win32") {
    return;
  }
  const { root, result, runs } = await scanHelmProject(
    "helm-workload-chart",
    ["printf '%s\\n' 'boom topsecret-render-value' >&2", "exit 3"],
    { projectType: ["helm"] },
  );
  try {
    assert.ok(runs.includes("template"));
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "workload-app",
    );
    assert.ok(chart, "the chart component is still present");
    const props = propertyMap(chart);
    assert.strictEqual(props["cdx:helm:rendered"], "false");
    assert.strictEqual(props["cdx:helm:renderErrorClass"], "ExitStatus");
    assert.strictEqual(workloadComponents(result).length, 0);
    assert.ok(
      !JSON.stringify(result.bomJson).includes("topsecret-render-value"),
      "render stderr must not reach the BOM",
    );
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("records ToolingNotAllowed and never runs helm when project tooling is disallowed", async () => {
  if (process.platform === "win32") {
    return;
  }
  const { root, result, runs } = await scanHelmProject(
    "helm-workload-chart",
    ["exit 0"],
    { projectType: ["helm"], installDeps: false },
  );
  try {
    assert.strictEqual(runs, "");
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "workload-app",
    );
    assert.ok(chart, "the chart component is present");
    const props = propertyMap(chart);
    assert.strictEqual(props["cdx:helm:rendered"], "false");
    assert.strictEqual(props["cdx:helm:renderErrorClass"], "ToolingNotAllowed");
    assert.strictEqual(workloadComponents(result).length, 0);
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("records ChartTooLarge when the chart copy hits the file count cap", async () => {
  if (process.platform === "win32") {
    return;
  }
  const { root, result, runs } = await scanHelmProject(
    "helm-workload-chart",
    ["exit 0"],
    { projectType: ["helm"] },
    (chartDir) => {
      const extraDir = join(chartDir, "extra");
      mkdirSync(extraDir, { recursive: true });
      for (let i = 0; i < 1005; i++) {
        writeFileSync(join(extraDir, `file-${i}.txt`), "x");
      }
    },
  );
  try {
    assert.strictEqual(runs, "", "helm does not run when the copy is refused");
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "workload-app",
    );
    assert.ok(chart, "the chart component is present");
    const props = propertyMap(chart);
    assert.strictEqual(props["cdx:helm:rendered"], "false");
    assert.strictEqual(props["cdx:helm:renderErrorClass"], "ChartTooLarge");
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

await it("stamps each same name chart from its own directory only", async () => {
  if (process.platform === "win32") {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "cdxgen-helm-same-name-4987-"));
  const binDir = join(root, "bin");
  const rendered = join(dataDir, "helm-workload-rendered.yaml");
  const savedPath = process.env.PATH;
  try {
    cpSync(join(dataDir, "helm-same-name-chart-a"), join(root, "chart-a"), {
      recursive: true,
    });
    cpSync(join(dataDir, "helm-same-name-chart-b"), join(root, "chart-b"), {
      recursive: true,
    });
    writeHelmStub(binDir, join(root, "helm-runs.txt"), [
      'if grep -q "flavor: fail" "$3/values.yaml"; then exit 3; fi',
      `cat ${JSON.stringify(rendered)}`,
    ]);
    process.env.PATH = [binDir, savedPath].filter(Boolean).join(delimiter);
    resetRunState();
    const result = await createBom(root, {
      specVersion: 1.6,
      installDeps: true,
      projectType: ["helm"],
      multiProject: true,
    });
    const charts = (result.bomJson.components || []).filter(
      (component) => component.name === "same-chart",
    );
    assert.strictEqual(charts.length, 2);
    const chartA = charts.find((component) => component.version === "1.0.0");
    const chartB = charts.find((component) => component.version === "2.0.0");
    assert.ok(chartA && chartB, "both chart components are present");
    assert.strictEqual(propertyMap(chartA)["cdx:helm:rendered"], "true");
    assert.ok(!("cdx:helm:renderErrorClass" in propertyMap(chartA)));
    assert.strictEqual(propertyMap(chartB)["cdx:helm:rendered"], "false");
    assert.strictEqual(
      propertyMap(chartB)["cdx:helm:renderErrorClass"],
      "ExitStatus",
    );
  } finally {
    if (savedPath === undefined) {
      delete process.env.PATH;
    } else {
      process.env.PATH = savedPath;
    }
    rmSync(root, { force: true, recursive: true });
  }
});

await it("marks a library chart rendered with no workload components", async () => {
  if (process.platform === "win32") {
    return;
  }
  const { root, result } = await scanHelmProject(
    "helm-library-chart",
    ["exit 0"],
    { projectType: ["helm"] },
  );
  try {
    const chart = (result.bomJson.components || []).find(
      (component) => component.name === "lib-chart",
    );
    assert.ok(chart, "the library chart component is present");
    assert.strictEqual(propertyMap(chart)["cdx:helm:rendered"], "true");
    assert.strictEqual(workloadComponents(result).length, 0);
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});
