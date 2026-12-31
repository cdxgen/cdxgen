import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { afterEach, assert, describe, it } from "poku";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { getNoteGroups, getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import {
  applyGradleVerificationMetadata,
  buildGradleCommandArguments,
  buildObjectForGradleModule,
  describeImageToolchain,
  excludeGradleBuildTooling,
  extractGradleRepositoryUrls,
  findGradleLockfiles,
  findGradleVerificationMetadata,
  getGradleCommand,
  getMavenCommand,
  getMillCommand,
  gradleArgsFromEnv,
  gradleDependencyTasks,
  hasGradleInvocationFailure,
  parseGradleDep,
  parseGradleInfoLogsForUrls,
  parseGradleLockfile,
  parseGradleLockfiles,
  parseGradleProjects,
  parseGradleProperties,
  parseGradleResolvedDistributions,
  parseGradleVerificationMetadata,
  parseGradleVersionCatalog,
  readGradleRootProjectName,
  reconcileGradleComponents,
  recordGradleInvocationFailure,
  resetGradleFailureCauses,
  splitOutputByGradleProjects,
} from "./gradleutils.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");

function getTestFilePath(relativePath) {
  const cleanPath = relativePath.startsWith("./")
    ? relativePath.substring(2)
    : relativePath;
  return path.resolve(repoRoot, cleanPath);
}

it("splits parallel gradle properties output correctly", () => {
  const parallelGradlePropertiesOutput = readFileSync(
    getTestFilePath("./test/gradle-prop-parallel.out"),
    { encoding: "utf-8" },
  );
  const relevantTasks = ["properties"];
  const propOutputSplitBySubProject = splitOutputByGradleProjects(
    parallelGradlePropertiesOutput,
    relevantTasks,
  );

  assert.deepStrictEqual(propOutputSplitBySubProject.size, 4);
  assert.deepStrictEqual(
    propOutputSplitBySubProject.has("dependency-diff-check"),
    true,
  );
  assert.deepStrictEqual(
    propOutputSplitBySubProject.has(":dependency-diff-check-service"),
    true,
  );
  assert.deepStrictEqual(
    propOutputSplitBySubProject.has(":dependency-diff-check-common-core"),
    true,
  );
  assert.deepStrictEqual(
    propOutputSplitBySubProject.has(":dependency-diff-check-client-starter"),
    true,
  );

  const retMap = parseGradleProperties(
    propOutputSplitBySubProject.get("dependency-diff-check"),
  );
  assert.deepStrictEqual(retMap.rootProject, "dependency-diff-check");
  assert.deepStrictEqual(retMap.projects.length, 3);
  assert.deepStrictEqual(retMap.metadata.group, "com.ajmalab");
  assert.deepStrictEqual(retMap.metadata.version, "0.0.1-SNAPSHOT");
});

it("splits parallel gradle dependencies output correctly", async () => {
  const parallelGradleDepOutput = readFileSync(
    getTestFilePath("./test/gradle-dep-parallel.out"),
    { encoding: "utf-8" },
  );
  const relevantTasks = ["dependencies"];
  const depOutputSplitBySubProject = splitOutputByGradleProjects(
    parallelGradleDepOutput,
    relevantTasks,
  );

  assert.deepStrictEqual(depOutputSplitBySubProject.size, 4);
  assert.deepStrictEqual(
    depOutputSplitBySubProject.has("dependency-diff-check"),
    true,
  );
  assert.deepStrictEqual(
    depOutputSplitBySubProject.has(":dependency-diff-check-service"),
    true,
  );
  assert.deepStrictEqual(
    depOutputSplitBySubProject.has(":dependency-diff-check-common-core"),
    true,
  );
  assert.deepStrictEqual(
    depOutputSplitBySubProject.has(":dependency-diff-check-client-starter"),
    true,
  );

  const retMap = await parseGradleDep(
    depOutputSplitBySubProject.get("dependency-diff-check"),
    "dependency-diff-check",
    new Map().set(
      "dependency-diff-check",
      await buildObjectForGradleModule("dependency-diff-check", {
        version: "latest",
      }),
    ),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 12);
  assert.deepStrictEqual(retMap.dependenciesList.length, 13);
});

it("splits interleaved parallel gradle output by the project named in each task header", async () => {
  // Issue 4465: with parallel or interrupted output a task's report can trail
  // another task's header, and a task whose report never printed a `Project`
  // header must not overwrite a sibling project's entry. The fixture
  // rearranges the real captured blocks of gradle-dep-parallel.out into
  // exactly that shape: the client-starter task header is immediately
  // followed by the common-core task, common-core's report precedes the
  // root's, and the service's report comes last.
  const interleavedOutput = readFileSync(
    getTestFilePath("./test/gradle-dep-parallel-interleaved.out"),
    { encoding: "utf-8" },
  );
  const interleavedSplit = splitOutputByGradleProjects(interleavedOutput, [
    "dependencies",
  ]);

  assert.deepStrictEqual(interleavedSplit.size, 4);
  // The interrupted task keeps its own entry, reduced to its task line, and
  // clobbers nobody else's report. A Windows checkout gives the fixture CRLF
  // line endings, which the split keeps as Gradle's own output would have.
  assert.deepStrictEqual(
    interleavedSplit
      .get(":dependency-diff-check-client-starter")
      .replaceAll("\r", ""),
    "> Task :dependency-diff-check-client-starter:dependencies\n",
  );
  for (const [project, ownHeader, otherHeader] of [
    [
      ":dependency-diff-check-common-core",
      "Project ':dependency-diff-check-common-core'",
      "Project ':dependency-diff-check-service'",
    ],
    [
      "dependency-diff-check",
      "Root project 'dependency-diff-check'",
      "Project ':dependency-diff-check-common-core'",
    ],
    [
      ":dependency-diff-check-service",
      "Project ':dependency-diff-check-service'",
      "Root project 'dependency-diff-check'",
    ],
  ]) {
    const chunk = interleavedSplit.get(project);
    assert.ok(chunk, `missing chunk for ${project}`);
    assert.ok(
      chunk.includes(ownHeader),
      `${project} chunk must contain its own report header`,
    );
    assert.ok(
      !chunk.includes(otherHeader),
      `${project} chunk must not contain another project's report header`,
    );
  }

  // Reordering identical task reports must not change the SBOM dependency
  // graph: parsing each project's chunk from the interleaved fixture and from
  // the original sequential one yields the same components and dependsOn
  // edges.
  const sequentialOutput = readFileSync(
    getTestFilePath("./test/gradle-dep-parallel.out"),
    { encoding: "utf-8" },
  );
  const sequentialSplit = splitOutputByGradleProjects(sequentialOutput, [
    "dependencies",
  ]);
  const gradleModules = new Map();
  for (const moduleName of [
    "dependency-diff-check",
    ":dependency-diff-check-service",
    ":dependency-diff-check-common-core",
    ":dependency-diff-check-client-starter",
  ]) {
    gradleModules.set(
      moduleName,
      await buildObjectForGradleModule(moduleName, { version: "latest" }),
    );
  }
  const parseChunk = async (chunk) => {
    const parsed = await parseGradleDep(
      chunk,
      "dependency-diff-check",
      gradleModules,
      "",
    );
    return {
      purls: parsed.pkgList.map((p) => p.purl).sort(),
      dependsOn: parsed.dependenciesList
        .map((d) => `${d.ref}|${d.dependsOn.join(",")}`)
        .sort(),
    };
  };
  for (const project of [
    "dependency-diff-check",
    ":dependency-diff-check-common-core",
    ":dependency-diff-check-service",
  ]) {
    assert.deepStrictEqual(
      await parseChunk(interleavedSplit.get(project)),
      await parseChunk(sequentialSplit.get(project)),
      `dependency graph for ${project} must be identical regardless of task order`,
    );
  }
});

it("keeps every part of an interrupted gradle report with its own project, the root included", async () => {
  // Gradle flushes a long-running task's output in parts and repeats the
  // task header before each later part, which carries no report header of
  // its own. Rebuild gradle-dep-parallel.out in that shape: the root report
  // is cut inside the runtimeClasspath tree and resumes under a second
  // `> Task :dependencies` header after the service's report, and another
  // task's group sits between two reports.
  const sequentialOutput = readFileSync(
    getTestFilePath("./test/gradle-dep-parallel.out"),
    { encoding: "utf-8" },
  );
  const lines = sequentialOutput.split("\n");
  // 1-based, inclusive line ranges of the fixture.
  const block = (first, last) => lines.slice(first - 1, last);
  assert.ok(lines[57].includes("kotlin-stdlib:1.5.31 -> 1.6.20"));
  assert.ok(lines[58].includes("kotlin-stdlib-common:1.6.20"));
  const rootTaskHeader = lines[4];
  assert.ok(rootTaskHeader.startsWith("> Task :dependencies"));
  // A dependencyInsight group prints tree lines too. They belong to its own
  // task, not to the report printed before it.
  const insightGroup = [
    "> Task :dependency-diff-check-service:dependencyInsight",
    "com.google.code.gson:gson:2.10.1",
    "\\--- com.slack.api:slack-api-model:1.29.2",
    "     \\--- runtimeClasspath",
    "",
  ];
  const interleavedOutput = [
    ...block(1, 58),
    ...block(131, 348),
    rootTaskHeader,
    ...block(59, 130),
    ...insightGroup,
    ...block(519, 766),
    ...block(349, 518),
  ].join("\n");
  const interleavedSplit = splitOutputByGradleProjects(interleavedOutput, [
    "dependencies",
  ]);
  const sequentialSplit = splitOutputByGradleProjects(sequentialOutput, [
    "dependencies",
  ]);
  const projects = [
    "dependency-diff-check",
    ":dependency-diff-check-service",
    ":dependency-diff-check-common-core",
    ":dependency-diff-check-client-starter",
  ];
  // The resumed root part is not filed under a separate "root" entry.
  assert.deepStrictEqual([...interleavedSplit.keys()].sort(), projects.sort());
  for (const [project, chunk] of interleavedSplit) {
    assert.ok(
      !chunk.includes("dependencyInsight") &&
        !chunk.includes("\\--- runtimeClasspath"),
      `the dependencyInsight group must not be attributed to ${project}`,
    );
  }
  const gradleModules = new Map();
  for (const moduleName of projects) {
    gradleModules.set(
      moduleName,
      await buildObjectForGradleModule(moduleName, { version: "latest" }),
    );
  }
  const parseChunk = async (chunk, project) => {
    const parsed = await parseGradleDep(chunk, project, gradleModules, "");
    return {
      purls: parsed.pkgList.map((p) => p.purl).sort(),
      dependsOn: parsed.dependenciesList
        .map((d) => `${d.ref}|${d.dependsOn.join(",")}`)
        .sort(),
    };
  };
  for (const project of projects) {
    const interleaved = await parseChunk(
      interleavedSplit.get(project),
      project,
    );
    assert.ok(interleaved.purls.length > 0, `${project} parsed no components`);
    assert.deepStrictEqual(
      interleaved,
      await parseChunk(sequentialSplit.get(project), project),
      `dependency graph for ${project} must not depend on how its report was interrupted`,
    );
  }
});

it("matches gradle task headers by the task name, whatever status follows it", () => {
  const output = [
    "> Task :app:dependencies",
    "Project ':app'",
    "+--- org.a:a:1.0",
    // A status after the task path, and a carriage return, do not hide the
    // task; the header used to fail to match and its report went to `:app`.
    "> Task :lib:dependencies FAILED\r",
    "Project ':lib'",
    "+--- org.l:l:1.0",
    // Neither a longer name nor a camel-cased one is the dependencies task.
    "> Task :web:dependenciess",
    "+--- org.w:w:1.0",
    "> Task :web:androidDependencies",
    "+--- org.x:x:1.0",
  ].join("\n");
  const split = splitOutputByGradleProjects(output, ["dependencies"]);
  assert.deepStrictEqual([...split.keys()], [":app", ":lib"]);
  assert.strictEqual(
    split.get(":app"),
    "> Task :app:dependencies\nProject ':app'\n+--- org.a:a:1.0\n",
  );
  assert.strictEqual(
    split.get(":lib"),
    "> Task :lib:dependencies FAILED\r\nProject ':lib'\n+--- org.l:l:1.0\n",
  );
});

it("splits parallel custom gradle task outputs correctly", async () => {
  const parallelGradleOutputWithOverridenTask = readFileSync(
    getTestFilePath("./test/gradle-build-env-dep.out"),
    { encoding: "utf-8" },
  );
  const overridenTasks = ["buildEnvironment"];
  const customDepTaskOuputSplitByProject = splitOutputByGradleProjects(
    parallelGradleOutputWithOverridenTask,
    overridenTasks,
  );
  assert.deepStrictEqual(customDepTaskOuputSplitByProject.size, 4);
  assert.deepStrictEqual(
    customDepTaskOuputSplitByProject.has("dependency-diff-check"),
    true,
  );
  assert.deepStrictEqual(
    customDepTaskOuputSplitByProject.has(":dependency-diff-check-service"),
    true,
  );
  assert.deepStrictEqual(
    customDepTaskOuputSplitByProject.has(":dependency-diff-check-common-core"),
    true,
  );
  assert.deepStrictEqual(
    customDepTaskOuputSplitByProject.has(
      ":dependency-diff-check-client-starter",
    ),
    true,
  );

  const retMap = await parseGradleDep(
    customDepTaskOuputSplitByProject.get(
      ":dependency-diff-check-client-starter",
    ),
    "dependency-diff-check",
    new Map().set(
      "dependency-diff-check",
      await buildObjectForGradleModule("dependency-diff-check", {
        version: "latest",
      }),
    ),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 22);
  assert.deepStrictEqual(retMap.dependenciesList.length, 23);
});

it("parse gradle dependencies", async () => {
  const modulesMap = new Map();
  modulesMap.set(
    "test-project",
    await buildObjectForGradleModule("test-project", {
      version: "latest",
    }),
  );
  modulesMap.set(
    "dependency-diff-check-common-core",
    await buildObjectForGradleModule("dependency-diff-check-common-core", {
      version: "latest",
    }),
  );
  modulesMap.set(
    "app",
    await buildObjectForGradleModule("app", {
      version: "latest",
    }),
  );
  modulesMap.set(
    "failing-project",
    await buildObjectForGradleModule("failing-project", {
      version: "latest",
    }),
  );
  assert.deepStrictEqual(await parseGradleDep(null), {});
  let parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/gradle-dep.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 33);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 34);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "org.ethereum",
    name: "solcJ-all",
    qualifiers: {
      type: "jar",
    },
    version: "0.4.25",
    "bom-ref": "pkg:maven/org.ethereum/solcJ-all@0.4.25?type=jar",
    purl: "pkg:maven/org.ethereum/solcJ-all@0.4.25?type=jar",
  });

  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-android-dep.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 104);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 105);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "com.android.support.test",
    name: "runner",
    qualifiers: {
      type: "jar",
    },
    scope: "optional",
    version: "1.0.2",
    properties: [
      {
        name: "internal:GradleProfileName",
        value: "debugAndroidTestCompileClasspath",
      },
      {
        name: "internal:GradleProfileName",
        value: "debugAndroidTestRuntimeClasspath",
      },
    ],
    "bom-ref": "pkg:maven/com.android.support.test/runner@1.0.2?type=jar",
    purl: "pkg:maven/com.android.support.test/runner@1.0.2?type=jar",
  });
  assert.deepStrictEqual(parsedList.pkgList[103], {
    group: "androidx.core",
    name: "core",
    qualifiers: {
      type: "jar",
    },
    version: "1.7.0",
    scope: "optional",
    properties: [
      {
        name: "internal:GradleProfileName",
        value: "releaseUnitTestRuntimeClasspath",
      },
    ],
    "bom-ref": "pkg:maven/androidx.core/core@1.7.0?type=jar",
    purl: "pkg:maven/androidx.core/core@1.7.0?type=jar",
  });
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-out1.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 89);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 90);
  // The runtime classpath also lists it, so it is required.
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "org.springframework.boot",
    name: "spring-boot-starter-web",
    version: "2.2.0.RELEASE",
    qualifiers: { type: "jar" },
    scope: "required",
    properties: [
      {
        name: "internal:GradleProfileName",
        value: "compileClasspath",
      },
      {
        name: "internal:GradleProfileName",
        value: "runtimeClasspath",
      },
      {
        name: "internal:GradleProfileName",
        value: "testCompileClasspath",
      },
      {
        name: "internal:GradleProfileName",
        value: "testRuntimeClasspath",
      },
    ],
    "bom-ref":
      "pkg:maven/org.springframework.boot/spring-boot-starter-web@2.2.0.RELEASE?type=jar",
    purl: "pkg:maven/org.springframework.boot/spring-boot-starter-web@2.2.0.RELEASE?type=jar",
  });

  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-rich1.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  // logback-core appears in this fragment only as a `(c)` constraint, which
  // is not a resolved dependency.
  assert.deepStrictEqual(
    parsedList.pkgList.map((p) => p.name),
    ["spotbugs-annotations", "junit-bom", "jsr305"],
  );
  assert.deepStrictEqual(parsedList.pkgList[parsedList.pkgList.length - 1], {
    group: "com.google.code.findbugs",
    name: "jsr305",
    qualifiers: { type: "jar" },
    version: "3.0.2",
    "bom-ref": "pkg:maven/com.google.code.findbugs/jsr305@3.0.2?type=jar",
    purl: "pkg:maven/com.google.code.findbugs/jsr305@3.0.2?type=jar",
  });
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-rich2.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 2);
  assert.deepStrictEqual(parsedList.pkgList, [
    {
      group: "io.appium",
      name: "java-client",
      qualifiers: { type: "jar" },
      version: "8.1.1",
      "bom-ref": "pkg:maven/io.appium/java-client@8.1.1?type=jar",
      purl: "pkg:maven/io.appium/java-client@8.1.1?type=jar",
    },
    {
      group: "org.seleniumhq.selenium",
      name: "selenium-support",
      qualifiers: { type: "jar" },
      version: "4.5.0",
      "bom-ref":
        "pkg:maven/org.seleniumhq.selenium/selenium-support@4.5.0?type=jar",
      purl: "pkg:maven/org.seleniumhq.selenium/selenium-support@4.5.0?type=jar",
    },
  ]);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-rich3.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 1);
  assert.deepStrictEqual(parsedList.pkgList, [
    {
      group: "org.seleniumhq.selenium",
      name: "selenium-remote-driver",
      version: "4.5.0",
      qualifiers: { type: "jar" },
      "bom-ref":
        "pkg:maven/org.seleniumhq.selenium/selenium-remote-driver@4.5.0?type=jar",
      purl: "pkg:maven/org.seleniumhq.selenium/selenium-remote-driver@4.5.0?type=jar",
    },
  ]);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-rich4.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 1);
  assert.deepStrictEqual(parsedList.pkgList, [
    {
      group: "org.seleniumhq.selenium",
      name: "selenium-api",
      version: "4.5.0",
      qualifiers: { type: "jar" },
      "bom-ref":
        "pkg:maven/org.seleniumhq.selenium/selenium-api@4.5.0?type=jar",
      purl: "pkg:maven/org.seleniumhq.selenium/selenium-api@4.5.0?type=jar",
    },
  ]);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-rich5.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 67);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 68);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-out-249.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 21);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 22);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-service.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 35);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 36);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-s.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 28);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 29);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-core.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 18);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 19);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-single.out"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  // wiremock-jre8-standalone is declared without a version and fails to
  // resolve in every configuration, so it is kept and flagged.
  assert.deepStrictEqual(parsedList.pkgList.length, 153);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 154);
  assert.deepStrictEqual(
    parsedList.pkgList.find((p) => p.name === "wiremock-jre8-standalone")
      .properties,
    [
      { name: "internal:GradleProfileName", value: "testCompileClasspath" },
      { name: "internal:GradleProfileName", value: "testRuntimeClasspath" },
      {
        name: "internal:GradleProfileName",
        value: "testSpringCloudImplementation",
      },
      { name: "cdx:gradle:resolutionFailed", value: "true" },
    ],
  );
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-android-app.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 102);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-android-jetify.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 1);
  assert.deepStrictEqual(parsedList.pkgList, [
    {
      group: "androidx.appcompat",
      name: "appcompat",
      version: "1.2.0",
      qualifiers: { type: "jar" },
      "bom-ref": "pkg:maven/androidx.appcompat/appcompat@1.2.0?type=jar",
      purl: "pkg:maven/androidx.appcompat/appcompat@1.2.0?type=jar",
    },
  ]);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-sm.dep"), {
      encoding: "utf-8",
    }),
    "test-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 6);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 7);
  parsedList = await parseGradleDep(
    readFileSync(getTestFilePath("./test/data/gradle-dependencies-559.txt"), {
      encoding: "utf-8",
    }),
    "failing-project",
    modulesMap,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 372);
});

it("parse gradle projects", () => {
  assert.deepStrictEqual(parseGradleProjects(null), {
    projects: [],
    rootProject: "root",
  });
  let retMap = parseGradleProjects(
    readFileSync(getTestFilePath("./test/data/gradle-projects.out"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "elasticsearch");
  assert.deepStrictEqual(retMap.projects.length, 368);
  retMap = parseGradleProjects(
    readFileSync(getTestFilePath("./test/data/gradle-projects1.out"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "elasticsearch");
  assert.deepStrictEqual(retMap.projects.length, 409);
  retMap = parseGradleProjects(
    readFileSync(getTestFilePath("./test/data/gradle-projects2.out"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "fineract");
  assert.deepStrictEqual(retMap.projects.length, 22);
  retMap = parseGradleProjects(
    readFileSync(getTestFilePath("./test/data/gradle-android-app.dep"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "root");
  assert.deepStrictEqual(retMap.projects, [":app"]);
  retMap = parseGradleProjects(
    readFileSync(getTestFilePath("./test/data/gradle-properties-sm.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "root");
  assert.deepStrictEqual(retMap.projects, [
    ":module:dummy:core",
    ":module:dummy:service",
    ":module:dummy:starter",
    ":custom:foo:service",
  ]);
});

it("parse gradle properties", () => {
  assert.deepStrictEqual(parseGradleProperties(null), {
    projects: [],
    rootProject: "root",
    metadata: {
      group: "",
      version: "latest",
      properties: [],
    },
    gradlePlugin: false,
  });
  let retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap, {
    gradlePlugin: false,
    rootProject: "dependency-diff-check",
    projects: [
      ":dependency-diff-check-client-starter",
      ":dependency-diff-check-common-core",
      ":dependency-diff-check-service",
    ],
    metadata: {
      group: "com.ajmalab",
      version: "0.0.1-SNAPSHOT",
      properties: [
        {
          name: "internal:GradleModule",
          value: "dependency-diff-check",
        },
        {
          name: "buildFile",
          value:
            "/home/almalinux/work/sandbox/dependency-diff-check/build.gradle",
        },
        {
          name: "projectDir",
          value: "/home/almalinux/work/sandbox/dependency-diff-check",
        },
        {
          name: "rootDir",
          value: "/home/almalinux/work/sandbox/dependency-diff-check",
        },
      ],
    },
  });
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-single.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap, {
    gradlePlugin: false,
    rootProject: "java-test",
    projects: [":app"],
    metadata: {
      group: "com.ajmalab.demo",
      version: "latest",
      properties: [
        {
          name: "internal:GradleModule",
          value: "java-test",
        },
        {
          name: "buildFile",
          value: "/home/almalinux/work/sandbox/java-test/build.gradle",
        },
        {
          name: "projectDir",
          value: "/home/almalinux/work/sandbox/java-test",
        },
        { name: "rootDir", value: "/home/almalinux/work/sandbox/java-test" },
      ],
    },
  });
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-single2.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap, {
    gradlePlugin: false,
    rootProject: "java-test",
    projects: [],
    metadata: {
      group: "com.ajmalab.demo",
      version: "latest",
      properties: [
        {
          name: "internal:GradleModule",
          value: "java-test",
        },
        {
          name: "buildFile",
          value: "/home/almalinux/work/sandbox/java-test/build.gradle",
        },
        { name: "projectDir", value: "/home/almalinux/work/sandbox/java-test" },
        { name: "rootDir", value: "/home/almalinux/work/sandbox/java-test" },
      ],
    },
  });
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-elastic.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "elasticsearch");
  assert.deepStrictEqual(retMap.projects.length, 409);
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-android.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "CdxgenAndroidTest");
  assert.deepStrictEqual(retMap.projects.length, 2);
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-sm.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "root");
  assert.deepStrictEqual(retMap.projects, []);
  retMap = parseGradleProperties(
    readFileSync(getTestFilePath("./test/data/gradle-properties-559.txt"), {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.rootProject, "failing-project");
  assert.deepStrictEqual(retMap.projects, []);
  // A project name may contain `, ` or a space. Each path is read from inside
  // its quotes, so such a name stays one project, and an entry that does not
  // start with `:` never becomes a module, which gradle would read as an
  // option once a task name is appended to it.
  retMap = parseGradleProperties(
    "subprojects: [project ':app', project ':app, --init-script=evil', project ':my lib']\n",
  );
  assert.deepStrictEqual(retMap.projects, [
    ":app",
    ":app, --init-script=evil",
    ":my lib",
  ]);
  retMap = parseGradleProperties(
    "subprojects: [project ':app', project '--init-script=evil', --offline]\n",
  );
  assert.deepStrictEqual(retMap.projects, [":app"]);
  // An apostrophe in a name does not end the path.
  retMap = parseGradleProperties(
    "subprojects: [project ':bob's lib', project ':app']\n",
  );
  assert.deepStrictEqual(retMap.projects, [":bob's lib", ":app"]);
});

it("looks for the npm package of a gradle module only a bounded number of directories up", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-module-"));
  try {
    const packageDir = path
      .join(dir, "node_modules", "rn-lib")
      .replaceAll("\\", "/");
    mkdirSync(packageDir, { recursive: true });
    writeFileSync(
      path.join(packageDir, "package.json"),
      JSON.stringify({ name: "rn-lib", version: "1.2.3" }),
    );
    const gradleModule = (projectDir) => ({
      group: "com.example",
      version: "latest",
      properties: [{ name: "projectDir", value: projectDir }],
    });
    // The package.json of a real npm package is a few directories above its module.
    const near = await buildObjectForGradleModule(
      "rn-lib",
      gradleModule(`${packageDir}/platforms/android`),
    );
    assert.ok(near.purl.startsWith("pkg:npm/rn-lib@1.2.3"));
    // projectDir is text from the output of `gradle properties` and is not
    // followed up without end.
    const far = await buildObjectForGradleModule(
      "rn-lib",
      gradleModule(`${packageDir}${"/a".repeat(64)}`),
    );
    assert.deepStrictEqual(far.type, "application");
    assert.ok(far.purl.startsWith("pkg:maven/com.example/rn-lib@latest"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("extracts gradle repository URLs correctly", () => {
  const sampleOutput = `
Some gradle build output line
<CDXGEN:repository>: maven-central : https://repo.maven.apache.org/maven2
<CDXGEN:repository>: local-m2 : file:///home/user/.m2/repository
  `;
  const result = extractGradleRepositoryUrls(sampleOutput);
  assert.deepStrictEqual(result, {
    "maven-central": "https://repo.maven.apache.org/maven2",
    "local-m2": "file:///home/user/.m2/repository",
  });
});

it("parses gradle info logs for URLs correctly", () => {
  const sampleStdout = `
Resource found. [HTTP GET: https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar]
Cached resource https://repo1.maven.org/maven2/com/google/guava/guava/31.1-jre/guava-31.1-jre.pom is up-to-date
Cached resource https://dl.google.com/dl/android/maven2/androidx/annotation/annotation/1.6.0/annotation-1.6.0.module is up-to-date
Found locally available resource with matching checksum: [https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/2.0.7/slf4j-api-2.0.7.pom, /Users/prabhu/.m2/repository/org/slf4j/slf4j-api/2.0.7/slf4j-api-2.0.7.pom]
  `;
  const result = parseGradleInfoLogsForUrls(sampleStdout);
  assert.deepStrictEqual(result, {
    "slf4j-api-1.7.36.jar":
      "https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar",
    "guava-31.1-jre.jar":
      "https://repo1.maven.org/maven2/com/google/guava/guava/31.1-jre/guava-31.1-jre.jar",
    "annotation-1.6.0.jar":
      "https://dl.google.com/dl/android/maven2/androidx/annotation/annotation/1.6.0/annotation-1.6.0.jar",
    "slf4j-api-2.0.7.jar":
      "https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/2.0.7/slf4j-api-2.0.7.jar",
  });
});

it("parses gradle resolved distributions correctly", () => {
  const sampleStdout = `
Some gradle build output line
<CDXGEN:distribution>:org.slf4j:slf4j-api:2.0.7 -> https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/2.0.7/slf4j-api-2.0.7.jar
<CDXGEN:distribution>:com.google.android.gms:play-services-basement:18.1.0 -> https://dl.google.com/dl/android/maven2/com/google/android/gms/play-services-basement/18.1.0/play-services-basement-18.1.0.aar
malformed <CDXGEN:distribution>:no-separator-here
  `;
  const result = parseGradleResolvedDistributions(sampleStdout);
  assert.deepStrictEqual(result, {
    "org.slf4j:slf4j-api:2.0.7":
      "https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/2.0.7/slf4j-api-2.0.7.jar",
    "com.google.android.gms:play-services-basement:18.1.0":
      "https://dl.google.com/dl/android/maven2/com/google/android/gms/play-services-basement/18.1.0/play-services-basement-18.1.0.aar",
  });
  assert.deepStrictEqual(parseGradleResolvedDistributions(""), {});
});

// The pinned-tool assertions mutate the shared process environment, so they
// are kept in a single sequential test to avoid races with the other
// (concurrently executed) tests in this file.
it("getMavenCommand and getGradleCommand honour explicit CLI pins over wrappers", async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const osJoin = (await import("node:path")).join;
  const wrapperDir = mkdtempSync(osJoin(tmpdir(), "cdxgen-resolver-test-"));
  const managed = [
    "CDXGEN_JVM_TOOL_PINNED",
    "MVN_CMD",
    "GRADLE_CMD",
    "MAVEN_CMD",
    "MAVEN_HOME",
    "GRADLE_HOME",
  ];
  const saved = {};
  const restore = () => {
    for (const envVar of managed) {
      if (saved[envVar] === undefined || saved[envVar] === false) {
        delete process.env[envVar];
      } else {
        process.env[envVar] = saved[envVar];
      }
    }
  };
  for (const envVar of managed) {
    saved[envVar] = process.env[envVar] ?? false;
    delete process.env[envVar];
  }
  try {
    // Wrappers that answer --version successfully, pinned to another version
    // than the one a CLI pin would request. Windows resolvers look for the
    // .bat variants, so the fixtures follow the platform.
    const isWin = process.platform === "win32";
    const mavenWrapperName = isWin ? "mvnw.bat" : "mvnw";
    const gradleWrapperName = isWin ? "gradlew.bat" : "gradlew";
    if (isWin) {
      writeFileSync(
        osJoin(wrapperDir, mavenWrapperName),
        "@echo off\r\necho Apache Maven 3.9.6\r\nexit /b 0\r\n",
        { encoding: "utf-8" },
      );
      writeFileSync(
        osJoin(wrapperDir, gradleWrapperName),
        "@echo off\r\necho Gradle 8.14\r\nexit /b 0\r\n",
        { encoding: "utf-8" },
      );
    } else {
      writeFileSync(
        osJoin(wrapperDir, mavenWrapperName),
        "#!/bin/sh\necho 'Apache Maven 3.9.6'\nexit 0\n",
        { mode: 0o775, encoding: "utf-8" },
      );
      writeFileSync(
        osJoin(wrapperDir, gradleWrapperName),
        "#!/bin/sh\necho 'Gradle 8.14'\nexit 0\n",
        { mode: 0o775, encoding: "utf-8" },
      );
    }

    // Without a pin, the project wrappers win.
    assert.strictEqual(
      getMavenCommand(wrapperDir, wrapperDir),
      osJoin(wrapperDir, mavenWrapperName),
    );
    assert.strictEqual(
      getGradleCommand(wrapperDir, wrapperDir),
      osJoin(wrapperDir, gradleWrapperName),
    );

    // With a pin, the pinned command beats the wrappers.
    process.env.CDXGEN_JVM_TOOL_PINNED = "true";
    process.env.MVN_CMD = "/opt/sdkman/candidates/maven/3.9.9/bin/mvn";
    process.env.GRADLE_CMD = "/opt/sdkman/candidates/gradle/8.14.3/bin/gradle";
    assert.strictEqual(
      getMavenCommand(wrapperDir, wrapperDir),
      "/opt/sdkman/candidates/maven/3.9.9/bin/mvn",
    );
    assert.strictEqual(
      getGradleCommand(wrapperDir, wrapperDir),
      "/opt/sdkman/candidates/gradle/8.14.3/bin/gradle",
    );

    // With a pin but no command override, fall back without the wrapper.
    delete process.env.MVN_CMD;
    delete process.env.GRADLE_CMD;
    assert.strictEqual(getMavenCommand(wrapperDir, wrapperDir), "mvn");
    assert.strictEqual(getGradleCommand(wrapperDir, wrapperDir), "gradle");
  } finally {
    restore();
    rmSync(wrapperDir, { recursive: true, force: true });
  }
});

describe("recordGradleInvocationFailure()", () => {
  const previousIntrospect = process.env.CDXGEN_INTROSPECT;
  // The recorder reads the environment live, so each test opts back in
  // before recording; the afterEach restores the caller's value.
  const beginRecording = () => {
    process.env.CDXGEN_INTROSPECT = "true";
    resetLedgerEvents();
    resetGradleFailureCauses();
  };

  /**
   * The ledger events of one kind.
   *
   * @param {string} kind Event kind to filter.
   * @returns {Object[]} Matching events.
   */
  const eventsOfKind = (kind) =>
    getLedgerEvents().filter((event) => event.kind === kind);

  /**
   * A spawn result like the ones `safeSpawnSync` produces for a failed
   * gradle invocation.
   *
   * @param {Object} parts Result pieces.
   * @param {number} [parts.status] Exit status.
   * @param {string} [parts.stderr] Standard error.
   * @param {string} [parts.stdout] Standard output.
   * @returns {Object} Spawn result.
   */
  const spawnResult = ({ status = 1, stderr = "", stdout = "" }) => ({
    status,
    stderr,
    stdout,
  });

  afterEach(() => {
    resetLedgerEvents();
    if (previousIntrospect === undefined) {
      delete process.env.CDXGEN_INTROSPECT;
    } else {
      process.env.CDXGEN_INTROSPECT = previousIntrospect;
    }
  });

  it("names the refused JDK when Gradle cannot run on it", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "BUG! exception in phase 'semantic analysis' Unsupported class file major version 69",
      }),
      { command: "gradle properties", gradleVersion: "8.13" },
    );
    const mismatches = eventsOfKind("tool.mismatch");
    assert.equal(mismatches.length, 1);
    assert.equal(mismatches[0].tool, "gradle");
    // Java 25 needs Gradle 9.1.0 or higher, and the running Gradle was 8.13.
    assert.equal(mismatches[0].wanted, "9.1.0");
    assert.equal(mismatches[0].found, "8.13");
    assert.equal(mismatches[0].ecosystem, "java");
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
    assert.equal(degradations[0].impact, "transitive-deps");
  });

  it("names the required JDK when the launcher refuses an old one", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "java.lang.UnsupportedClassVersionError: org/gradle/launcher/daemon/client/DaemonClient has been compiled by a more recent version of the Java Runtime (class file version 61.0), this version of the Java Runtime only recognizes class file versions up to 52.0",
      }),
      { command: "gradlew properties" },
    );
    const mismatches = eventsOfKind("tool.mismatch");
    assert.equal(mismatches.length, 1);
    assert.equal(mismatches[0].tool, "java");
    // Class file 61 is Java 17; the running runtime (class file 52) is Java 8.
    assert.equal(mismatches[0].wanted, "17");
    assert.equal(mismatches[0].found, "8");
  });

  it("names the demanded JDK from the launcher's modern refusal message", () => {
    beginRecording();
    // The phrasing a wrapper-downloaded Gradle prints when the image's JDK
    // predates the release the wrapper pins.
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "FAILURE: Build failed with an exception.\n\n* What went wrong:\nAn exception occurred starting the Gradle daemon.\n\nGradle requires JVM 17 or later to run. Your build is currently configured to use JVM 8.",
      }),
      { command: "./gradlew properties" },
    );
    const mismatches = eventsOfKind("tool.mismatch");
    assert.equal(mismatches.length, 1);
    assert.equal(mismatches[0].kind, "tool.mismatch");
    assert.equal(mismatches[0].tool, "java");
    assert.equal(mismatches[0].wanted, "17");
    assert.equal(mismatches[0].found, "8");
    assert.equal(mismatches[0].source, "invocation");
    assert.match(mismatches[0].detail, /Gradle requires Java 17 or later/);
    assert.match(mismatches[0].detail, /the active JVM is Java 8/);
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
  });

  it("records a mismatch without a found version when the refusal names only the demand", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr: "Gradle requires JVM 21 or later to run.",
      }),
      { command: "gradle properties" },
    );
    const mismatches = eventsOfKind("tool.mismatch");
    assert.equal(mismatches.length, 1);
    assert.equal(mismatches[0].tool, "java");
    assert.equal(mismatches[0].wanted, "21");
    assert.equal(mismatches[0].found, undefined);
    assert.match(mismatches[0].detail, /Gradle requires Java 21 or later/);
  });

  it("records no mismatch when the refusal names no usable major", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "Gradle requires JVM or later to run. Your build is currently configured to use JVM.",
      }),
      { command: "gradle properties" },
    );
    assert.equal(eventsOfKind("tool.mismatch").length, 0);
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
  });

  it("reports a missing JDK when JAVA_HOME names an invalid directory", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr: "ERROR: JAVA_HOME is set to an invalid directory: /opt/nojdk",
      }),
      { command: "gradle properties" },
    );
    const missing = eventsOfKind("tool.missing");
    assert.equal(missing.length, 1);
    assert.equal(missing[0].tool, "java");
    assert.equal(missing[0].source, "JAVA_HOME");
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
  });

  it("reports a daemon that did not start", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "Could not start Gradle Daemon. Daemon could not be started because the JVM is broken.",
      }),
      { command: "gradle properties" },
    );
    const degraded = eventsOfKind("evidence.degraded");
    assert.equal(degraded.length, 1);
    assert.equal(degraded[0].tool, "gradle");
    assert.equal(degraded[0].ecosystem, "java");
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
  });

  it("records only the degradation for an ordinary build failure", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr:
          "FAILURE: Build failed with an exception. Compilation failed; see the compiler error output for details.",
      }),
      { command: "gradle properties" },
    );
    assert.equal(eventsOfKind("tool.mismatch").length, 0);
    assert.equal(eventsOfKind("tool.missing").length, 0);
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(degradations[0].remediationId, "jvm.gradle.invocation-failed");
  });

  it("diagnoses the same cause once per run", () => {
    beginRecording();
    const result = spawnResult({
      stderr: "Unsupported class file major version 68",
    });
    recordGradleInvocationFailure(result, { command: "gradle properties" });
    recordGradleInvocationFailure(result, { command: "gradle dependencies" });
    assert.equal(eventsOfKind("tool.mismatch").length, 1);
    assert.equal(eventsOfKind("command.failed").length, 2);
  });

  it("diagnoses each run of one process on its own", () => {
    beginRecording();
    const result = spawnResult({
      stderr: "Unsupported class file major version 68",
    });
    recordGradleInvocationFailure(result, { command: "gradle properties" });
    assert.equal(hasGradleInvocationFailure(), true);
    assert.equal(eventsOfKind("tool.mismatch").length, 1);
    // As the server does between scans: the next run is not told that its
    // gradle failed, and when it fails for the same reason the diagnosis is
    // recorded again.
    resetRunState();
    assert.equal(hasGradleInvocationFailure(), false);
    assert.equal(getLedgerEvents().length, 0);
    recordGradleInvocationFailure(result, { command: "gradle properties" });
    assert.equal(hasGradleInvocationFailure(), true);
    assert.equal(eventsOfKind("tool.mismatch").length, 1);
  });

  it("records nothing for a successful invocation", () => {
    beginRecording();
    recordGradleInvocationFailure(spawnResult({ status: 0, stdout: "ok" }), {
      command: "gradle properties",
    });
    assert.equal(getLedgerEvents().length, 0);
  });

  it("keeps the excerpt the caller names instead of the whole output", () => {
    beginRecording();
    recordGradleInvocationFailure(
      spawnResult({
        stderr: "Unsupported class file major version 69",
        stdout: "signingInMemoryKey: lQdGBF4jUfwBEACblZV4uBViHcYLOb2280tE",
      }),
      {
        command: "gradle properties",
        outputExcerpt: "Unsupported class file major version 69",
      },
    );
    // The whole output is still read for the diagnosis.
    assert.equal(eventsOfKind("tool.mismatch").length, 1);
    const degradations = eventsOfKind("command.failed");
    assert.equal(degradations.length, 1);
    assert.equal(
      degradations[0].outputExcerpt,
      "Unsupported class file major version 69",
    );
  });
});

describe("executeParallelGradleProperties() when the invocation fails", () => {
  // What Gradle leaves behind when the build fails after the properties task
  // ran: the report on stdout, with the operator's project properties among
  // the built-in ones, and the failure on stderr.
  const propertyReport = [
    "> Task :properties",
    "",
    "------------------------------------------------------------",
    "Root project 'inventory-service'",
    "------------------------------------------------------------",
    "",
    "group: com.example",
    "mavenCentralPassword: pw-23a7de821493f5652e712a21",
    "name: inventory-service",
    "signingInMemoryKey: lQdGBF4jUfwBEACblZV4uBViHcYLOb2280tE",
    "version: 1.4.2",
  ].join("\n");
  const failure = [
    "FAILURE: Build failed with an exception.",
    "",
    "* What went wrong:",
    "Deprecated Gradle features were used in this build, making it incompatible with Gradle 10",
  ].join("\n");

  /**
   * Run the properties task against a gradle that fails after printing its
   * report, and collect what reached the console and the ledger.
   *
   * @param {boolean} debugMode Whether debug mode is on.
   * @returns {Promise<{output: string, printed: string, events: Object[]}>}
   */
  const runFailingProperties = async (debugMode, extra = {}) => {
    const sinon = (await import("sinon")).default;
    const gradleutils = await esmock("./gradleutils.js", {
      "../core/activity.js": { DEBUG_MODE: debugMode },
      "../core/fs.js": {
        safeSpawnSync: () => ({
          status: 1,
          stdout: propertyReport,
          stderr: failure,
        }),
      },
      "../inventory/buildToolRateLimit.js": {
        isBuildToolRateLimited: () => false,
        noteBuildToolRateLimit: () => false,
      },
    });
    const previousIntrospect = process.env.CDXGEN_INTROSPECT;
    process.env.CDXGEN_INTROSPECT = "true";
    resetLedgerEvents();
    const errorStub = sinon.stub(console, "error");
    const logStub = sinon.stub(console, "log");
    try {
      const output = gradleutils.executeParallelGradleProperties(
        tmpdir(),
        [null],
        [],
        { installDeps: false, ...extra },
      );
      const printed = [...errorStub.getCalls(), ...logStub.getCalls()]
        .map((call) => call.args.join(" "))
        .join("\n");
      return { output, printed, events: getLedgerEvents() };
    } finally {
      errorStub.restore();
      logStub.restore();
      resetLedgerEvents();
      if (previousIntrospect === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previousIntrospect;
      }
    }
  };

  it("reports the failure with a code and keeps the output back", async () => {
    resetRunState();
    const { printed } = await runFailingProperties(false);
    assert.ok(!printed.includes("* What went wrong:"));
    const note = getNotes().find((entry) => entry.code === "CDX1201");
    assert.strictEqual(note.severity, "error");
    assert.strictEqual(note.subject, tmpdir());
    await runFailingProperties(false);
    const group = getNoteGroups().find((entry) => entry.kind === "CDX1201");
    assert.ok(group.count >= 2);
    assert.ok(group.subjects.includes(tmpdir()));
  });

  it("prints and records the failure without the property report", async () => {
    const { output, printed, events } = await runFailingProperties(false, {
      failOnError: true,
    });
    assert.ok(printed.includes("*** GRADLE BUILD ERRORS ***"));
    assert.ok(printed.includes("* What went wrong:"));
    assert.ok(!printed.includes("pw-23a7de821493f5652e712a21"));
    assert.ok(!printed.includes("lQdGBF4jUfwBEACblZV4uBViHcYLOb2280tE"));
    const degradations = events.filter(
      (event) => event.remediationId === "jvm.gradle.invocation-failed",
    );
    assert.equal(degradations.length, 1);
    assert.ok(degradations[0].outputExcerpt.includes("* What went wrong:"));
    assert.ok(
      !degradations[0].outputExcerpt.includes("signingInMemoryKey"),
      "the property report reached the ledger",
    );
    // The properties the task did print are still parsed.
    assert.ok(output.includes("name: inventory-service"));
  });

  it("still prints the whole output in debug mode", async () => {
    const { printed } = await runFailingProperties(true);
    assert.ok(printed.includes("name: inventory-service"));
    assert.ok(printed.includes("* What went wrong:"));
  });
});

describe("parseGradleVersionCatalog()", () => {
  it("emits only catalog entries whose version resolves to a literal", () => {
    const pkgList = parseGradleVersionCatalog(
      "./test/data/gradle-smoke/gradle/libs.versions.toml",
    );
    assert.strictEqual(pkgList.length, 2);

    const stdlib = pkgList.find((p) => p.name === "kotlin-stdlib");
    assert.strictEqual(stdlib.group, "org.jetbrains.kotlin");
    assert.strictEqual(stdlib.version, "2.0.21");
    assert.strictEqual(
      stdlib.purl,
      "pkg:maven/org.jetbrains.kotlin/kotlin-stdlib@2.0.21",
    );
    assert.strictEqual(
      stdlib.properties.find((p) => p.name === "cdx:gradle:catalog").value,
      "true",
    );

    const junit = pkgList.find((p) => p.name === "junit-bom");
    assert.strictEqual(junit.version, "5.11.3");

    // A version.ref with no matching entry and a rich range must be skipped.
    assert.ok(!pkgList.some((p) => p.name === "okhttp"));
    assert.ok(!pkgList.some((p) => p.name === "legacy-lib"));
  });

  it("returns nothing for an unreadable catalog", () => {
    assert.deepStrictEqual(
      parseGradleVersionCatalog("./test/data/gradle-smoke/missing.toml"),
      [],
    );
  });

  it("reads libraries written as group:name:version", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-catalog-"));
    try {
      const catalogFile = path.join(tmpDir, "libs.versions.toml");
      writeFileSync(
        catalogFile,
        [
          "[libraries]",
          'a = "com.example:a:1.2.3"',
          'range = "com.example:b:[1.0,2.0)"',
          'unversioned = "com.example:c"',
          'empty = "com.example::1.0"',
        ].join("\n"),
      );
      assert.deepStrictEqual(
        parseGradleVersionCatalog(catalogFile).map((p) => p.purl),
        ["pkg:maven/com.example/a@1.2.3"],
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("skips a version longer than any real one", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-catalog-"));
    try {
      const catalogFile = path.join(tmpDir, "libs.versions.toml");
      writeFileSync(
        catalogFile,
        [
          "[versions]",
          `shared = "${"1".repeat(257)}"`,
          'short = "1.0.0"',
          "[libraries]",
          'a = { module = "g:a", version.ref = "shared" }',
          'b = { module = "g:b", version.ref = "shared" }',
          `c = { module = "g:c", version = "${"2".repeat(257)}" }`,
          'd = { module = "g:d", version.ref = "short" }',
        ].join("\n"),
      );
      const pkgList = parseGradleVersionCatalog(catalogFile);
      assert.deepStrictEqual(
        pkgList.map((p) => p.purl),
        ["pkg:maven/g/d@1.0.0"],
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("project-local wrappers are skipped when dependency installation is disabled", () => {
  it("getMavenCommand, getGradleCommand and getMillCommand ignore mvnw/gradlew/mill with installDeps false", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const osJoin = (await import("node:path")).join;
    const wrapperDir = mkdtempSync(osJoin(tmpdir(), "cdxgen-resolver-gate-"));
    const managed = [
      "CDXGEN_JVM_TOOL_PINNED",
      "MVN_CMD",
      "GRADLE_CMD",
      "MAVEN_CMD",
      "MAVEN_HOME",
      "GRADLE_HOME",
    ];
    const saved = {};
    const restore = () => {
      for (const envVar of managed) {
        if (saved[envVar] === undefined || saved[envVar] === false) {
          delete process.env[envVar];
        } else {
          process.env[envVar] = saved[envVar];
        }
      }
    };
    for (const envVar of managed) {
      saved[envVar] = process.env[envVar] ?? false;
      delete process.env[envVar];
    }
    try {
      const isWin = process.platform === "win32";
      const mavenWrapperName = isWin ? "mvnw.bat" : "mvnw";
      const gradleWrapperName = isWin ? "gradlew.bat" : "gradlew";
      const millWrapperName = isWin ? "mill.bat" : "mill";
      if (isWin) {
        writeFileSync(
          osJoin(wrapperDir, mavenWrapperName),
          "@echo off\r\necho Apache Maven 3.9.6\r\nexit /b 0\r\n",
          { encoding: "utf-8" },
        );
        writeFileSync(
          osJoin(wrapperDir, gradleWrapperName),
          "@echo off\r\necho Gradle 8.14\r\nexit /b 0\r\n",
          { encoding: "utf-8" },
        );
        writeFileSync(
          osJoin(wrapperDir, millWrapperName),
          "@echo off\r\necho Mill 0.12.10\r\nexit /b 0\r\n",
          { encoding: "utf-8" },
        );
      } else {
        writeFileSync(
          osJoin(wrapperDir, mavenWrapperName),
          "#!/bin/sh\necho 'Apache Maven 3.9.6'\nexit 0\n",
          { mode: 0o775, encoding: "utf-8" },
        );
        writeFileSync(
          osJoin(wrapperDir, gradleWrapperName),
          "#!/bin/sh\necho 'Gradle 8.14'\nexit 0\n",
          { mode: 0o775, encoding: "utf-8" },
        );
        writeFileSync(
          osJoin(wrapperDir, millWrapperName),
          "#!/bin/sh\necho 'Mill 0.12.10'\nexit 0\n",
          { mode: 0o775, encoding: "utf-8" },
        );
      }

      // Default (dependency installation allowed): the wrappers win.
      assert.strictEqual(
        getMavenCommand(wrapperDir, wrapperDir),
        osJoin(wrapperDir, mavenWrapperName),
      );
      assert.strictEqual(
        getGradleCommand(wrapperDir, wrapperDir),
        osJoin(wrapperDir, gradleWrapperName),
      );
      assert.strictEqual(
        getMillCommand(wrapperDir),
        osJoin(wrapperDir, millWrapperName),
      );

      // --no-install-deps (and the pre-build lifecycle): wrappers from the
      // scanned project must never be chmod'ed or executed, so the system
      // commands are used instead.
      const opts = { installDeps: false };
      assert.strictEqual(getMavenCommand(wrapperDir, wrapperDir, opts), "mvn");
      assert.strictEqual(
        getGradleCommand(wrapperDir, wrapperDir, opts),
        "gradle",
      );
      assert.strictEqual(
        getMillCommand(wrapperDir, opts).startsWith("mill"),
        true,
      );

      // Explicit opt-in keeps the historical wrapper behaviour.
      const optsOn = { installDeps: true };
      assert.strictEqual(
        getMavenCommand(wrapperDir, wrapperDir, optsOn),
        osJoin(wrapperDir, mavenWrapperName),
      );
      assert.strictEqual(
        getGradleCommand(wrapperDir, wrapperDir, optsOn),
        osJoin(wrapperDir, gradleWrapperName),
      );
    } finally {
      restore();
      rmSync(wrapperDir, { recursive: true, force: true });
    }
  });
});

describe("project-local wrappers that are symbolic links are not made executable", () => {
  it("getMavenCommand, getGradleCommand and getMillCommand leave the mode of a link's target alone", () => {
    if (process.platform === "win32") {
      return;
    }
    const root = mkdtempSync(path.join(tmpdir(), "cdxgen-wrapper-link-"));
    try {
      // A file outside the scanned project, such as a private key.
      const victim = path.join(root, "id_ed25519");
      writeFileSync(victim, "PRIVATE KEY\n", { mode: 0o600 });
      const projectDir = path.join(root, "project");
      const moduleDir = path.join(projectDir, "module");
      mkdirSync(moduleDir, { recursive: true });
      for (const wrapperName of ["mvnw", "gradlew", "mill"]) {
        symlinkSync(victim, path.join(projectDir, wrapperName));
      }
      getMavenCommand(projectDir, projectDir);
      getGradleCommand(projectDir, projectDir);
      getMillCommand(projectDir);
      // The root-level lookups
      getMavenCommand(moduleDir, projectDir);
      getGradleCommand(moduleDir, projectDir);
      assert.strictEqual(statSync(victim).mode & 0o777, 0o600);

      // A wrapper that is a regular file still gets its execute permission.
      const plainWrapper = path.join(moduleDir, "gradlew");
      writeFileSync(plainWrapper, "#!/bin/sh\nexit 0\n", { mode: 0o644 });
      assert.strictEqual(getGradleCommand(moduleDir, projectDir), plainWrapper);
      assert.strictEqual(statSync(plainWrapper).mode & 0o777, 0o775);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("buildGradleCommandArguments forces the evaluation model the init script needs", () => {
  it("turns isolated projects and the configuration cache off on every invocation", () => {
    const [args] = buildGradleCommandArguments([], ["dependencies"], [], 6);
    // The bundled init script reaches into every project via allprojects and
    // registers build listeners, which isolated projects forbid (issue #4444)
    // and the configuration cache would skip on reuse. The property is spelled
    // org.gradle.unsafe.isolated-projects until Gradle 9.7 renamed it, so both
    // spellings must be forced off to cover every Gradle in between.
    assert.ok(args.includes("-Dorg.gradle.isolated-projects=false"));
    assert.ok(args.includes("-Dorg.gradle.unsafe.isolated-projects=false"));
    assert.ok(args.includes("-Dorg.gradle.configuration-cache=false"));
    assert.ok(args.includes("-Dorg.gradle.unsafe.configuration-cache=false"));
    assert.ok(args.includes("dependencies"));
  });

  it("keeps an explicit value the user passed for either spelling", () => {
    // Gradle disables a feature when any spelling is false, so forcing the
    // other spelling off would silently cancel the user's choice.
    const [args] = buildGradleCommandArguments(
      [
        "-Dorg.gradle.isolated-projects=true",
        "-Dorg.gradle.unsafe.configuration-cache=true",
      ],
      ["dependencies"],
      [],
      6,
    );
    assert.ok(!args.some((arg) => arg.includes("isolated-projects=false")));
    assert.ok(!args.some((arg) => arg.includes("configuration-cache=false")));
    assert.ok(args.includes("-Dorg.gradle.isolated-projects=true"));
    assert.ok(args.includes("-Dorg.gradle.unsafe.configuration-cache=true"));
  });

  it("treats the command-line feature options as the user's choice", () => {
    const [args] = buildGradleCommandArguments(
      ["--configuration-cache", "--no-isolated-projects"],
      ["dependencies"],
      [],
      6,
    );
    // Command-line options beat -D properties, so overriding them is moot.
    assert.ok(!args.some((arg) => arg.includes("isolated-projects=false")));
    assert.ok(!args.some((arg) => arg.includes("configuration-cache=false")));
  });
});

it("getMillVersion reads the version file, the build header or the launcher", async () => {
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { getMillVersion } = await import("./gradleutils.js");
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-millver-"));
  try {
    // No version anywhere: the launcher is probed
    assert.strictEqual(getMillVersion(dir, "false"), null);
    writeFileSync(path.join(dir, ".mill-version"), "1.0.6\n");
    assert.strictEqual(getMillVersion(dir, "false"), "1.0.6");
    rmSync(path.join(dir, ".mill-version"));
    writeFileSync(
      path.join(dir, "build.mill"),
      "//| mill-version: 1.0.4\npackage build\n",
    );
    assert.strictEqual(getMillVersion(dir, "false"), "1.0.4");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("stopMillDaemons stops only the daemons the scan started", async () => {
  const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = await import(
    "node:fs"
  );
  const { tmpdir } = await import("node:os");
  const esmock = (await import("esmock")).default;
  const sinon = (await import("sinon")).default;
  const fsCore = await import("../core/fs.js");
  const safeSpawnSync = sinon.stub().returns({ status: 0 });
  const { findMillDaemons, stopMillDaemons } = await esmock(
    "./gradleutils.js",
    {
      "../core/fs.js": { ...fsCore, safeSpawnSync },
    },
  );
  const scanDir = mkdtempSync(path.join(tmpdir(), "cdxgen-milldaemon-"));
  const daemonDir = (...parts) => {
    const dir = path.join(scanDir, ...parts);
    mkdirSync(dir, { recursive: true });
    return dir;
  };
  try {
    // A live daemon in the root build, written the way Mill 1.x does
    writeFileSync(
      path.join(daemonDir("out", "mill-daemon"), "processId"),
      `${process.pid}\n`,
    );
    const launcherName = process.platform === "win32" ? "mill.bat" : "mill";
    writeFileSync(path.join(scanDir, launcherName), "#!/bin/sh\n");
    // A daemon of a nested build in the Mill 0.12 layout, whose process is gone
    writeFileSync(
      path.join(
        daemonDir("plugin", "out", "mill-server", "a1b2-1"),
        "processId",
      ),
      "999999999",
    );
    // The root daemon was already running before the scan: it is kept
    const before = findMillDaemons(scanDir);
    assert.deepStrictEqual([...before.keys()], [scanDir]);
    stopMillDaemons(scanDir, before);
    assert.strictEqual(safeSpawnSync.callCount, 0);
    // Started during the scan: it is stopped through the build's launcher
    stopMillDaemons(scanDir, new Map());
    assert.strictEqual(safeSpawnSync.callCount, 1);
    assert.deepStrictEqual(safeSpawnSync.firstCall.args[1], ["shutdown"]);
    assert.strictEqual(safeSpawnSync.firstCall.args[2].cwd, scanDir);
    assert.strictEqual(
      safeSpawnSync.firstCall.args[0],
      path.join(scanDir, launcherName),
    );
    // A scan that could not run Mill started no daemon, so the scanned
    // project's launcher is never run.
    stopMillDaemons(scanDir, new Map(), { installDeps: false });
    assert.strictEqual(safeSpawnSync.callCount, 1);
  } finally {
    rmSync(scanDir, { recursive: true, force: true });
  }
});

it("isProjectToolingAllowed() lets secure mode win over introspection", async () => {
  // The gate lives in lib/core/projectTooling.js and reads CDXGEN_SECURE_MODE
  // on every call; gradleutils re-exports it for its existing callers.
  const { isProjectToolingAllowed } = await import("./gradleutils.js");
  const saved = process.env.CDXGEN_SECURE_MODE;
  try {
    process.env.CDXGEN_SECURE_MODE = "true";
    assert.strictEqual(
      isProjectToolingAllowed({ installDeps: false, introspect: true }),
      false,
    );
    assert.strictEqual(isProjectToolingAllowed({ installDeps: true }), true);
    delete process.env.CDXGEN_SECURE_MODE;
    assert.strictEqual(
      isProjectToolingAllowed({ installDeps: false, introspect: true }),
      true,
    );
    assert.strictEqual(isProjectToolingAllowed({ installDeps: false }), false);
  } finally {
    if (saved === undefined) {
      delete process.env.CDXGEN_SECURE_MODE;
    } else {
      process.env.CDXGEN_SECURE_MODE = saved;
    }
  }
});

describe("parseGradleDep() dependency tree semantics", () => {
  const ref = (group, name, version) =>
    `pkg:maven/${group}/${name}@${version}?type=jar`;
  const projectModules = async () => {
    const modules = new Map();
    modules.set(
      "repro",
      await buildObjectForGradleModule("repro", {
        group: "com.example",
        version: "1.0",
      }),
    );
    for (const projectPath of [":app", ":platform", ":lib", ":core"]) {
      modules.set(
        projectPath,
        await buildObjectForGradleModule(projectPath.slice(1), {
          group: "com.example",
          version: "1.0",
        }),
      );
    }
    return modules;
  };
  const parseTree = async (text, project = ":app", modules = undefined) => {
    const parsed = await parseGradleDep(
      text,
      project,
      modules || (await projectModules()),
      "",
    );
    const edges = Object.fromEntries(
      parsed.dependenciesList.map((d) => [d.ref, d.dependsOn]),
    );
    const components = Object.fromEntries(
      parsed.pkgList.map((p) => [p["bom-ref"], p]),
    );
    return { edges, components, parsed };
  };
  const app = ref("com.example", "app", "1.0");
  const platform = ref("com.example", "platform", "1.0");
  const lib = ref("com.example", "lib", "1.0");
  const core = ref("com.example", "core", "1.0");
  // Platforms are poms.
  const pomRef = (group, name, version) =>
    ref(group, name, version).replace("?type=jar", "?type=pom");
  const junitBom = pomRef("org.junit", "junit-bom", "5.10.2");
  const jupiter = ref("org.junit.jupiter", "junit-jupiter", "5.10.2");
  const jacksonCore = ref(
    "com.fasterxml.jackson.core",
    "jackson-core",
    "2.15.4",
  );
  const jacksonBom = pomRef("com.fasterxml.jackson", "jackson-bom", "2.15.4");
  const commonsLang3 = ref("org.apache.commons", "commons-lang3", "3.14.0");
  const guava = ref("com.google.guava", "guava", "33.0.0-jre");

  // Real `gradle -q :app:dependencies` output of the same multi-project build
  // from Gradle 8.14.5, which prints `project :lib`, and Gradle 9.6.1, which
  // prints `project ':lib'`.
  for (const gradleVersion of ["8", "9"]) {
    const fixture = `./test/data/gradle-constraints-g${gradleVersion}.out`;

    it(`keeps project-to-project edges from Gradle ${gradleVersion} output`, async () => {
      const { edges, components } = await parseTree(
        readFileSync(getTestFilePath(fixture), { encoding: "utf-8" }),
      );
      assert.ok(edges[app].includes(platform), "app -> platform");
      assert.ok(edges[app].includes(lib), "app -> lib");
      assert.deepStrictEqual(edges[lib], [core]);
      assert.deepStrictEqual(edges[core], [guava]);
      // Only the report's own direct dependencies hang off the app.
      assert.ok(!edges[app].includes(core), "app must not depend on core");
      assert.ok(!edges[app].includes(guava), "app must not depend on guava");
      assert.ok(!edges[app].includes(junitBom), "junit-bom is under platform");
      assert.ok(
        !Object.keys(components).some((r) => r.includes("'")),
        "no component carries a quoted project path",
      );
    });

    it(`gives constraint lines no edges in Gradle ${gradleVersion} output`, async () => {
      const { edges, components } = await parseTree(
        readFileSync(getTestFilePath(fixture), { encoding: "utf-8" }),
      );
      // Issue 4678: a platform prints the members it constrains as `(c)`.
      assert.deepStrictEqual(edges[junitBom], []);
      assert.deepStrictEqual(edges[platform], [junitBom]);
      // The real edges to the BOM stay, and its members stay components.
      assert.ok(edges[jupiter].includes(junitBom));
      assert.ok(components[jupiter]);
      assert.ok(components[commonsLang3]);
      // jackson-core imports jackson-bom, which constrains jackson-core: no cycle.
      assert.deepStrictEqual(edges[jacksonCore], [jacksonBom]);
      assert.deepStrictEqual(edges[jacksonBom], []);
    });

    it(`resolves rich versions and flags failed resolution in Gradle ${gradleVersion} output`, async () => {
      const { edges, components } = await parseTree(
        readFileSync(getTestFilePath(fixture), { encoding: "utf-8" }),
      );
      assert.ok(components[ref("org.slf4j", "slf4j-api", "2.0.9")]);
      assert.ok(components[ref("org.yaml", "snakeyaml", "2.2")]);
      assert.ok(components[jacksonCore]);
      assert.ok(!Object.keys(components).some((r) => r.includes("{")));
      const missing = ref("does.not", "exist", "9.9.9");
      assert.deepStrictEqual(
        components[missing].properties.find(
          (p) => p.name === "cdx:gradle:resolutionFailed",
        )?.value,
        "true",
      );
      assert.ok(edges[app].includes(missing));
      // commons-logging is replaced by jcl-over-slf4j.
      assert.ok(components[ref("org.slf4j", "jcl-over-slf4j", "2.0.9")]);
      assert.ok(!components[ref("commons-logging", "commons-logging", "1.2")]);
    });

    it(`keeps the strongest scope across configurations in Gradle ${gradleVersion} output`, async () => {
      const { components } = await parseTree(
        readFileSync(getTestFilePath(fixture), { encoding: "utf-8" }),
      );
      // integrationTestRuntimeClasspath sorts before runtimeClasspath.
      assert.notStrictEqual(components[guava].scope, "optional");
      assert.strictEqual(
        components[ref("org.junit.jupiter", "junit-jupiter-engine", "5.10.2")]
          .scope,
        "optional",
      );
    });
  }

  // Issue 4616: a component keeps every configuration that resolves it.
  describe("records every configuration of a component", () => {
    const profileNames = (component) =>
      (component.properties || [])
        .filter((p) => p.name === "internal:GradleProfileName")
        .map((p) => p.value);
    const reproOutput = [
      "checkstyle",
      "\\--- org.jspecify:jspecify:1.0.0",
      "",
      "compileClasspath - Compile classpath for source set 'main'.",
      "+--- com.google.guava:guava:33.3.1-jre",
      "|    +--- com.google.guava:failureaccess:1.0.2",
      "|    \\--- org.jspecify:jspecify:1.0.0",
      "\\--- org.jspecify:jspecify:1.0.0",
      "",
      "runtimeClasspath - Runtime classpath of source set 'main'.",
      "\\--- com.google.guava:guava:33.3.1-jre",
      "     +--- com.google.guava:failureaccess:1.0.2",
      "     \\--- org.jspecify:jspecify:1.0.0",
      "",
      "testCompileClasspath - Compile classpath for source set 'test'.",
      "\\--- com.google.guava:guava:33.3.1-jre",
      "",
      "testRuntimeClasspath - Runtime classpath of source set 'test'.",
      "\\--- com.google.guava:guava:33.3.1-jre",
      "",
    ].join("\n");

    it("lists one property for each configuration, in the order Gradle prints them", async () => {
      const { components } = await parseTree(reproOutput, ":app");
      const guavaComponent =
        components[ref("com.google.guava", "guava", "33.3.1-jre")];
      assert.deepStrictEqual(profileNames(guavaComponent), [
        "compileClasspath",
        "runtimeClasspath",
        "testCompileClasspath",
        "testRuntimeClasspath",
      ]);
      const jspecify = components[ref("org.jspecify", "jspecify", "1.0.0")];
      assert.deepStrictEqual(profileNames(jspecify), [
        "checkstyle",
        "compileClasspath",
        "runtimeClasspath",
      ]);
    });

    it("still takes the scope of the strongest configuration", async () => {
      const { components } = await parseTree(reproOutput, ":app");
      assert.strictEqual(
        components[ref("com.google.guava", "guava", "33.3.1-jre")].scope,
        "required",
      );
    });

    it("records a configuration once when the tree repeats a dependency", async () => {
      const { components } = await parseTree(
        [
          "runtimeClasspath - Runtime classpath of source set 'main'.",
          "+--- a.b:c:1.0",
          "|    \\--- a.b:d:1.0",
          "\\--- a.b:d:1.0",
          "",
        ].join("\n"),
      );
      assert.deepStrictEqual(profileNames(components[ref("a.b", "d", "1.0")]), [
        "runtimeClasspath",
      ]);
    });

    it("leaves a single configuration as one property", async () => {
      const { components } = await parseTree(
        ["checkstyle", "\\--- org.only:checkstyle-lib:1.0", ""].join("\n"),
      );
      assert.deepStrictEqual(
        profileNames(components[ref("org.only", "checkstyle-lib", "1.0")]),
        ["checkstyle"],
      );
    });
  });

  // Issue 4713: a module substituted by the root project. Gradle 9.6 and
  // later print the selected side as `root project '<name>'`, earlier
  // versions as `root project :` or `project :`.
  for (const selectedRoot of [
    "root project 'main'",
    "root project :",
    "project :",
  ]) {
    it(`resolves a substitution by the root project printed as "${selectedRoot}"`, async () => {
      const modules = new Map();
      modules.set(
        "main",
        await buildObjectForGradleModule("main", {
          group: "org.ex",
          version: "1.0",
        }),
      );
      modules.set(
        ":sub",
        await buildObjectForGradleModule("sub", {
          group: "org.ex",
          version: "1.0",
        }),
      );
      const { edges, components } = await parseTree(
        [
          "runtimeClasspath - Runtime classpath of source set 'main'.",
          `\\--- org.ex:main:1.0 -> ${selectedRoot}`,
          "     \\--- org.jspecify:jspecify:1.0.0",
          "",
        ].join("\n"),
        ":sub",
        modules,
      );
      const mainRef = ref("org.ex", "main", "1.0");
      const subRef = ref("org.ex", "sub", "1.0");
      const jspecify = ref("org.jspecify", "jspecify", "1.0.0");
      assert.ok(
        !Object.keys(components).some(
          (r) => r.includes("root") || r.includes("'") || r.includes(" "),
        ),
        "no component takes the root project text as its version",
      );
      // The only org.ex:main component is the root module itself.
      assert.deepStrictEqual(
        Object.keys(components).filter((r) =>
          r.startsWith("pkg:maven/org.ex/main@"),
        ),
        [mainRef],
      );
      assert.deepStrictEqual(edges[subRef], [mainRef]);
      assert.deepStrictEqual(edges[mainRef], [jspecify]);
      assert.ok(components[jspecify]);
    });
  }

  it("never takes a selected value with whitespace as a version", async () => {
    const { components } = await parseTree(
      [
        "runtimeClasspath - x",
        "\\--- org.ex:other:1.0 -> something else entirely",
        "",
      ].join("\n"),
    );
    assert.ok(
      !Object.keys(components).some((r) => r.includes("something")),
      "no component carries the unknown selected text as its version",
    );
  });

  it("parses a report with Windows line endings the same way", async () => {
    const report = readFileSync(
      getTestFilePath("./test/data/gradle-constraints-g9.out"),
      { encoding: "utf-8" },
    ).replaceAll("\r\n", "\n");
    const unix = await parseTree(report);
    const windows = await parseTree(report.replaceAll("\n", "\r\n"));
    assert.deepStrictEqual(windows.parsed, unix.parsed);
    assert.ok(unix.parsed.pkgList.length > 20);
  });

  it("scopes configurations by what they feed, including bare headers", async () => {
    const { components } = await parseTree(
      [
        "annotationProcessor - Annotation processors and their dependencies for source set 'main'.",
        "\\--- org.projectlombok:lombok:1.18.30",
        "",
        "integrationTestRuntimeClasspath - Runtime classpath of source set 'integration test'.",
        "\\--- ch.qos.logback:logback-classic:1.4.14",
        "",
        "kotlinCompilerClasspath",
        "\\--- org.jetbrains.kotlin:kotlin-compiler-embeddable:1.9.22",
        "",
        "productionRuntimeClasspath",
        "\\--- org.postgresql:postgresql:42.7.1",
        "",
        "runtimeClasspath - Runtime classpath of source set 'main'.",
        "\\--- ch.qos.logback:logback-classic:1.4.14",
        "",
      ].join("\n"),
    );
    assert.strictEqual(
      components[ref("org.projectlombok", "lombok", "1.18.30")].scope,
      "excluded",
    );
    assert.strictEqual(
      components[
        ref("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "1.9.22")
      ].scope,
      "excluded",
    );
    assert.strictEqual(
      components[ref("org.postgresql", "postgresql", "42.7.1")].scope,
      "required",
    );
    const logback =
      components[ref("ch.qos.logback", "logback-classic", "1.4.14")];
    assert.strictEqual(logback.scope, "required");
    assert.deepStrictEqual(logback.properties, [
      {
        name: "internal:GradleProfileName",
        value: "integrationTestRuntimeClasspath",
      },
      { name: "internal:GradleProfileName", value: "runtimeClasspath" },
    ]);
  });

  it("does not map an external artifact onto a project with the same name", async () => {
    const modules = await projectModules();
    const { edges, components } = await parseTree(
      [
        "runtimeClasspath - x",
        "\\--- org.other:repro:2.0",
        "     \\--- org.slf4j:slf4j-api:2.0.9",
        "",
      ].join("\n"),
      "repro",
      modules,
    );
    const external = ref("org.other", "repro", "2.0");
    const root = ref("com.example", "repro", "1.0");
    assert.ok(components[external]);
    assert.deepStrictEqual(edges[root], [external]);
    assert.deepStrictEqual(edges[external], [
      ref("org.slf4j", "slf4j-api", "2.0.9"),
    ]);
  });

  it("attaches each line to the parent printed above it", async () => {
    const { edges } = await parseTree(
      [
        "runtimeClasspath - x",
        "+--- a.b:x:1.0",
        "|    +--- a.b:x:1.0 (c)",
        "|    \\--- a.b:y:1.0",
        "|         \\--- a.b:z:1.0",
        "\\--- a.b:w:1.0",
        "     \\--- a.b:v:1.0",
        "",
      ].join("\n"),
    );
    assert.deepStrictEqual(edges[app], [
      ref("a.b", "w", "1.0"),
      ref("a.b", "x", "1.0"),
    ]);
    assert.deepStrictEqual(edges[ref("a.b", "x", "1.0")], [
      ref("a.b", "y", "1.0"),
    ]);
    assert.deepStrictEqual(edges[ref("a.b", "y", "1.0")], [
      ref("a.b", "z", "1.0"),
    ]);
    assert.deepStrictEqual(edges[ref("a.b", "w", "1.0")], [
      ref("a.b", "v", "1.0"),
    ]);
  });

  it("keeps failed dependencies with the version they were requested at", async () => {
    const { components } = await parseTree(
      [
        "runtimeClasspath - x",
        "+--- a.b:req:{require 1.0; reject 1.1} FAILED",
        "+--- a.b:pref:{prefer 2.0} FAILED",
        "+--- a.b:range:{strictly [1.0, 2.0)} FAILED",
        "+--- a.b:dynamic:1.+ FAILED",
        "+--- a.b:none FAILED",
        "\\--- a.b:resolved FAILED",
        "",
        "compileClasspath - x",
        "\\--- a.b:resolved -> 3.0",
        "",
      ].join("\n"),
    );
    // a.b:resolved failed in one configuration and resolved in another.
    assert.ok(components[ref("a.b", "resolved", "3.0")]);
    const versionless = (name) => `pkg:maven/a.b/${name}?type=jar`;
    assert.deepStrictEqual(Object.keys(components).sort(), [
      versionless("dynamic"),
      versionless("none"),
      ref("a.b", "pref", "2.0"),
      versionless("range"),
      ref("a.b", "req", "1.0"),
      ref("a.b", "resolved", "3.0"),
    ]);
    const propertiesOf = (bomRef) =>
      Object.fromEntries(
        components[bomRef].properties
          .filter((p) => p.name.startsWith("cdx:gradle:"))
          .map((p) => [p.name, p.value]),
      );
    assert.deepStrictEqual(propertiesOf(ref("a.b", "req", "1.0")), {
      "cdx:gradle:resolutionFailed": "true",
      "cdx:gradle:requestedVersion": "{require 1.0; reject 1.1}",
    });
    assert.deepStrictEqual(propertiesOf(versionless("range")), {
      "cdx:gradle:resolutionFailed": "true",
      "cdx:gradle:requestedVersion": "{strictly [1.0, 2.0)}",
    });
    assert.deepStrictEqual(propertiesOf(versionless("none")), {
      "cdx:gradle:resolutionFailed": "true",
    });
    assert.strictEqual(components[versionless("none")].version, undefined);
  });

  it("gives every copy of a component the strongest scope across projects", () => {
    const pkgList = reconcileGradleComponents([
      { "bom-ref": "a", scope: "optional" },
      { "bom-ref": "a" },
      { "bom-ref": "b", scope: "excluded" },
      { "bom-ref": "b", scope: "optional" },
      { "bom-ref": "c", scope: "optional" },
      { "bom-ref": "d", scope: "required" },
      { "bom-ref": "d", scope: "optional" },
    ]);
    assert.deepStrictEqual(
      pkgList.map((p) => `${p["bom-ref"]}:${p.scope}`),
      [
        "a:undefined",
        "a:undefined",
        "b:optional",
        "b:optional",
        "c:optional",
        "d:required",
        "d:required",
      ],
    );
  });

  // Each test gets its own module with safeSpawnSync replaced, so no test can
  // reach a real gradle and the calls it would have made can be asserted.
  const withStubbedSpawn = async (stdout = "") => {
    const calls = [];
    const gradleutils = await esmock("./gradleutils.js", {
      "../core/fs.js": {
        safeSpawnSync: (_command, args) => {
          calls.push(args);
          return { status: 0, stdout, stderr: "" };
        },
      },
      // The rate-limit state is shared by the whole process; a 429 another
      // test recorded must not stop these runs.
      "../inventory/buildToolRateLimit.js": {
        isBuildToolRateLimited: () => false,
        noteBuildToolRateLimit: () => false,
      },
    });
    return { gradleutils, calls };
  };

  it("reads no properties when every project in the reports is known", async () => {
    const { gradleutils, calls } = await withStubbedSpawn();
    const modules = await projectModules();
    const added = await gradleutils.loadGradleModulesForReports(
      [
        readFileSync(getTestFilePath("./test/data/gradle-constraints-g9.out"), {
          encoding: "utf-8",
        }),
      ],
      modules,
      "",
      { installDeps: true },
    );
    assert.deepStrictEqual(added, []);
    assert.deepStrictEqual(calls, []);
    assert.strictEqual(modules.size, 5);
  });

  it("runs no gradle task for unknown projects when project tooling is off", async () => {
    const { gradleutils, calls } = await withStubbedSpawn();
    const modules = await projectModules();
    const added = await gradleutils.loadGradleModulesForReports(
      ["+--- project ':included:lib'"],
      modules,
      "",
      { installDeps: false },
    );
    assert.deepStrictEqual(added, []);
    assert.deepStrictEqual(calls, []);
    assert.ok(!modules.has(":included:lib"));
  });

  it("reads the properties of unknown projects in one gradle run", async () => {
    const { gradleutils, calls } = await withStubbedSpawn(
      [
        "> Task :included:lib:properties",
        "",
        "------------------------------------------------------------",
        "Project ':included:lib'",
        "------------------------------------------------------------",
        "",
        "group: org.included",
        "name: lib",
        "version: 2.0",
        "",
      ].join("\n"),
    );
    const modules = await projectModules();
    const added = await gradleutils.loadGradleModulesForReports(
      [
        "+--- project ':included:lib'",
        "\\--- com.example:old:1.0 -> project ':included:lib' (*)",
        "+--- project ':included:missing'",
      ],
      modules,
      "",
      { installDeps: true },
    );
    assert.strictEqual(calls.length, 1);
    assert.ok(calls[0].includes(":included:lib:properties"));
    assert.ok(calls[0].includes(":included:missing:properties"));
    assert.deepStrictEqual(added, [":included:lib"]);
    assert.strictEqual(
      modules.get(":included:lib").purl,
      "pkg:maven/org.included/lib@2.0?type=jar",
    );
    assert.ok(!modules.has(":included:missing"));
  });

  it("builds a component for a project the modules do not have without running gradle", async () => {
    const { gradleutils, calls } = await withStubbedSpawn();
    const parsed = await gradleutils.parseGradleDep(
      [
        "runtimeClasspath - x",
        "+--- project ':unknown'",
        "|    \\--- org.slf4j:slf4j-api:2.0.9",
        "\\--- project ':tools:codegen'",
        "",
      ].join("\n"),
      ":app",
      await projectModules(),
      "",
    );
    assert.deepStrictEqual(calls, []);
    const edges = Object.fromEntries(
      parsed.dependenciesList.map((d) => [d.ref, d.dependsOn]),
    );
    const unknown = ref("com.example", "unknown", "1.0");
    const codegen = ref("com.example", "codegen", "1.0");
    assert.deepStrictEqual(edges[app], [codegen, unknown]);
    assert.deepStrictEqual(edges[unknown], [
      ref("org.slf4j", "slf4j-api", "2.0.9"),
    ]);
  });

  it("runs the properties task only for the root and for project paths", async () => {
    const { gradleutils, calls } = await withStubbedSpawn();
    gradleutils.executeParallelGradleProperties("", [
      null,
      ":app",
      "--init-script=evil",
    ]);
    assert.strictEqual(calls.length, 1);
    assert.deepStrictEqual(calls[0].slice(-2), [
      "properties",
      ":app:properties",
    ]);
    gradleutils.executeParallelGradleProperties("", ["--init-script=evil"]);
    assert.strictEqual(calls.length, 1);
  });

  it("returns nothing for a report whose project is not a known module", async () => {
    assert.deepStrictEqual(
      await parseGradleDep(
        "runtimeClasspath\n\\--- a.b:c:1.0\n",
        ":nope",
        new Map(),
        "",
      ),
      {},
    );
  });

  it("keeps resolved versions that carry build metadata after a plus", async () => {
    const { edges, components } = await parseTree(
      [
        "runtimeClasspath - x",
        "\\--- net.fabricmc.fabric-api:fabric-api:0.92.2+1.20.1",
        "     \\--- net.fabricmc.fabric-api:fabric-api-base:0.4.31+1802ada577",
        "",
      ].join("\n"),
    );
    const api = ref("net.fabricmc.fabric-api", "fabric-api", "0.92.2+1.20.1");
    const base = ref(
      "net.fabricmc.fabric-api",
      "fabric-api-base",
      "0.4.31+1802ada577",
    );
    assert.deepStrictEqual(Object.keys(components).sort(), [api, base].sort());
    assert.deepStrictEqual(edges[app], [api]);
    assert.deepStrictEqual(edges[api], [base]);
  });

  it("classifies real configuration names by the words they are made of", async () => {
    const scopes = {};
    const configurations = {
      debugAnnotationProcessorClasspath: "excluded",
      kaptDebugKotlin: "excluded",
      kotlinKlibCommonizerClasspath: "excluded",
      kotlinBuildToolsApiClasspath: "excluded",
      kotlinCompilerPluginClasspathMain: "excluded",
      developmentOnly: "excluded",
      lintChecks: "excluded",
      jvmTestRuntimeClasspath: "optional",
      testFixturesRuntimeClasspath: "optional",
      debugAndroidTestRuntimeClasspath: "optional",
      latestRuntimeClasspath: "required",
      productionRuntimeClasspath: "required",
      // Follows a required configuration, so a missed header shows.
      "integration-test": "optional",
      // Compile-only dependencies do not ship, like Maven's provided scope.
      compileClasspath: "excluded",
      debugCompileClasspath: "excluded",
      // Configurations no rule names are build tooling.
      androidJacocoAnt: "excluded",
      graphqlClient: "excluded",
      ktlintBaselineReporter: "excluded",
      processAotClasspath: "excluded",
      // Configurations whose dependencies ship.
      debugRuntimeClasspath: "required",
      jvmRuntimeClasspath: "required",
      iosArm64CompileKlibraries: "required",
      linuxX64TestCompileKlibraries: "optional",
      compile: "required",
      default: "required",
      runtime: "required",
      shadow: "required",
      testCompile: "optional",
      // The Android Gradle plugin's internal tooling.
      "_internal-unified-test-platform-android-device-provider-ddmlib":
        "excluded",
    };
    const lines = [];
    for (const [index, name] of Object.keys(configurations).entries()) {
      lines.push(`${name} - x`, `\\--- org.sample:c${index}:1.0`, "");
    }
    const { components } = await parseTree(lines.join("\n"));
    for (const [index, name] of Object.keys(configurations).entries()) {
      scopes[name] = components[ref("org.sample", `c${index}`, "1.0")].scope;
    }
    assert.deepStrictEqual(scopes, configurations);
  });

  it("clears the failure flag once another configuration resolves the dependency", async () => {
    for (const order of [
      ["testRuntimeClasspath", "runtimeClasspath"],
      ["runtimeClasspath", "testRuntimeClasspath"],
    ]) {
      const { components } = await parseTree(
        [
          `${order[0]} - x`,
          `\\--- a.b:c:1.0${order[0] === "testRuntimeClasspath" ? " FAILED" : ""}`,
          "",
          `${order[1]} - x`,
          `\\--- a.b:c:1.0${order[1] === "testRuntimeClasspath" ? " FAILED" : ""}`,
          "",
        ].join("\n"),
      );
      const component = components[ref("a.b", "c", "1.0")];
      assert.strictEqual(component.scope, "required", order.join(" then "));
      assert.ok(
        !component.properties?.some((p) => p.name.startsWith("cdx:gradle:")),
        `${order.join(" then ")} must not leave a failure flag`,
      );
    }
  });

  it("clears the failure flag when another project resolved the dependency", () => {
    const failed = () => ({
      "bom-ref": "x",
      scope: "optional",
      properties: [
        { name: "internal:GradleProfileName", value: "testRuntimeClasspath" },
        { name: "cdx:gradle:resolutionFailed", value: "true" },
        { name: "cdx:gradle:requestedVersion", value: "1.+" },
      ],
    });
    const pkgList = reconcileGradleComponents([
      failed(),
      { "bom-ref": "x", scope: "required" },
      failed(),
      { "bom-ref": "y", properties: failed().properties },
    ]);
    assert.deepStrictEqual(pkgList[0].properties, [
      { name: "internal:GradleProfileName", value: "testRuntimeClasspath" },
    ]);
    assert.strictEqual(pkgList[0].scope, "required");
    assert.strictEqual(pkgList[2].properties.length, 1);
    assert.strictEqual(pkgList[3].properties.length, 3);
  });

  it("gives the children of a line it cannot read no parent", async () => {
    const { edges } = await parseTree(
      [
        "runtimeClasspath - x",
        "+--- a.b:p:1.0",
        "|    \\--- a.b:q:1.0",
        "+--- :flat:1.0",
        "|    \\--- a.b:orphan:1.0",
        "+--- a.b:declared (n)",
        "|    \\--- a.b:orphan2:1.0",
        "\\--- a.b:r:1.0",
        "",
      ].join("\n"),
    );
    assert.deepStrictEqual(edges[ref("a.b", "p", "1.0")], [
      ref("a.b", "q", "1.0"),
    ]);
    assert.deepStrictEqual(edges[app], [
      ref("a.b", "p", "1.0"),
      ref("a.b", "r", "1.0"),
    ]);
    assert.deepStrictEqual(edges[ref("a.b", "orphan", "1.0")], []);
    assert.ok(
      !Object.values(edges).some(
        (dependsOn) =>
          dependsOn.includes(ref("a.b", "orphan", "1.0")) ||
          dependsOn.includes(ref("a.b", "orphan2", "1.0")),
      ),
    );
  });

  it("keeps a failed request when only a constraint or declaration names the module", async () => {
    const { components } = await parseTree(
      [
        "runtimeClasspath - x",
        "+--- a.b:bom:1.0",
        "|    \\--- a.b:c:1.0 (c)",
        "+--- a.b:c FAILED",
        "\\--- a.b:d:2.0 (n)",
        "",
        "compileClasspath - x",
        "\\--- a.b:d FAILED",
        "",
      ].join("\n"),
    );
    for (const name of ["c", "d"]) {
      assert.ok(
        components[`pkg:maven/a.b/${name}?type=jar`]?.properties?.some(
          (p) => p.name === "cdx:gradle:resolutionFailed",
        ),
        `a.b:${name} must stay as a failed dependency`,
      );
    }
  });

  it("starts a new tree at every configuration header", async () => {
    const { edges } = await parseTree(
      [
        "runtimeClasspath - x",
        "\\--- a.b:p:1.0",
        "     \\--- a.b:q:1.0",
        "testRuntimeClasspath - x",
        "     \\--- a.b:stray:1.0",
        "",
      ].join("\n"),
    );
    assert.ok(
      !Object.values(edges).some((dependsOn) =>
        dependsOn.includes(ref("a.b", "stray", "1.0")),
      ),
      "a line indented under a new header has no parent",
    );
  });

  it("reads quoted and unquoted project paths", () => {
    assert.deepStrictEqual(
      parseGradleProjects(
        [
          "+--- project ':lib'",
          "|    \\--- project :core",
          "\\--- com.example:old:1.0 -> project ':legacy:api' (*)",
        ].join("\n"),
      ).projects,
      [":lib", ":core", ":legacy:api"],
    );
  });
});

describe("a module that shares the root project's purl (issue #4695)", () => {
  // Recorded from test/repotests/gradle-root-named-module with Gradle 9.6.0:
  // the root project and its main module are both named example-service and
  // both carry com.example:example-service:1.0.0.
  const propertiesOutput = readFileSync(
    getTestFilePath("./test/data/gradle-properties-4695.txt"),
    { encoding: "utf-8" },
  );
  const dependenciesOutput = readFileSync(
    getTestFilePath("./test/data/gradle-dependencies-4695.txt"),
    { encoding: "utf-8" },
  );

  // Builds the module map the way createJavaBom does: the root project keyed
  // by its name, every subproject by its path.
  const loadModules = async () => {
    const gradleModules = new Map();
    let rootComponent;
    for (const [key, output] of splitOutputByGradleProjects(propertiesOutput, [
      "properties",
    ])) {
      const isRoot = !key.startsWith(":");
      const retMap = parseGradleProperties(output, isRoot ? null : key);
      const component = await buildObjectForGradleModule(
        retMap.rootProject,
        retMap.metadata,
      );
      if (isRoot) {
        rootComponent = component;
      }
      gradleModules.set(key, component);
    }
    return { gradleModules, rootComponent };
  };

  const resolveScopes = async (gradleModules, skippedKeys = []) => {
    const perProject = splitOutputByGradleProjects(dependenciesOutput, [
      "dependencies",
    ]);
    let pkgList = [];
    for (const key of gradleModules.keys()) {
      if (skippedKeys.includes(key)) {
        continue;
      }
      const parsed = await parseGradleDep(
        perProject.get(key) || "",
        key,
        gradleModules,
        "/workspace/example-service",
      );
      pkgList = pkgList.concat(parsed.pkgList || []);
    }
    reconcileGradleComponents(pkgList);
    return new Map(pkgList.map((pkg) => [pkg.name, pkg.scope]));
  };

  it("gives the module and the root the same purl", async () => {
    const { gradleModules, rootComponent } = await loadModules();
    assert.strictEqual(
      rootComponent.purl,
      gradleModules.get(":example-service").purl,
    );
    assert.strictEqual(
      rootComponent.purl,
      "pkg:maven/com.example/example-service@1.0.0?type=jar",
    );
  });

  it("runs the dependencies task of the module named after the root", async () => {
    const { gradleModules, rootComponent } = await loadModules();
    assert.deepStrictEqual(
      gradleDependencyTasks(gradleModules, rootComponent, "dependencies"),
      [
        "dependencies",
        ":example-service:dependencies",
        ":example-service-it:dependencies",
        ":example-service-rest-api:dependencies",
      ],
    );
  });

  it("honours root and module entries in the skip list", async () => {
    const { gradleModules, rootComponent } = await loadModules();
    assert.deepStrictEqual(
      gradleDependencyTasks(gradleModules, rootComponent, "dependencies", [
        "root",
        ":example-service-it",
      ]),
      [
        ":example-service:dependencies",
        ":example-service-rest-api:dependencies",
      ],
    );
  });

  it("uses the configured task name", async () => {
    const { gradleModules, rootComponent } = await loadModules();
    assert.deepStrictEqual(
      gradleDependencyTasks(
        gradleModules,
        rootComponent,
        "androidDependencies",
      ),
      [
        "androidDependencies",
        ":example-service:androidDependencies",
        ":example-service-it:androidDependencies",
        ":example-service-rest-api:androidDependencies",
      ],
    );
  });

  it("keeps the module's own libraries required", async () => {
    const { gradleModules } = await loadModules();
    const scopes = await resolveScopes(gradleModules);
    for (const name of ["slf4j-api", "commons-lang3", "okio"]) {
      assert.ok(scopes.has(name), `${name} is missing`);
      assert.notStrictEqual(
        scopes.get(name),
        "optional",
        `${name} is optional`,
      );
    }
  });

  it("reports the libraries as optional when the module's report is missing", async () => {
    // Without the module's own report, the libraries reach the BOM only
    // through the integration-test module's test classpath, which is what
    // the issue observed.
    const { gradleModules } = await loadModules();
    const scopes = await resolveScopes(gradleModules, [":example-service"]);
    assert.strictEqual(scopes.get("slf4j-api"), "optional");
    assert.strictEqual(scopes.get("commons-lang3"), "optional");
  });
});

describe("gradleDependencyTasks()", () => {
  const root = { name: "app", purl: "pkg:maven/com.example/app@1.0?type=jar" };

  it("runs only the root task for a single-project build", () => {
    assert.deepStrictEqual(
      gradleDependencyTasks(new Map([["app", root]]), root, "dependencies"),
      ["dependencies"],
    );
  });

  it("runs a task for an included build whose root shares the main purl", () => {
    const includedRoot = { ...root };
    const modules = new Map([
      ["app", root],
      [":build-logic", includedRoot],
      [
        ":core:api",
        { name: "api", purl: "pkg:maven/com.example/api@1.0?type=jar" },
      ],
    ]);
    assert.deepStrictEqual(
      gradleDependencyTasks(modules, root, "dependencies"),
      ["dependencies", ":build-logic:dependencies", ":core:api:dependencies"],
    );
  });

  it("runs every module task when the root component has no purl", () => {
    const bare = { name: "app" };
    const modules = new Map([
      ["app", bare],
      [":lib", { name: "lib" }],
    ]);
    assert.deepStrictEqual(
      gradleDependencyTasks(modules, bare, "dependencies"),
      ["dependencies", ":lib:dependencies"],
    );
  });

  it("runs no task for a key that is not a project path", () => {
    const modules = new Map([
      ["app", root],
      [":lib", { name: "lib" }],
      ["--init-script=evil", { name: "evil" }],
    ]);
    assert.deepStrictEqual(
      gradleDependencyTasks(modules, root, "dependencies"),
      ["dependencies", ":lib:dependencies"],
    );
  });
});

describe("gradle findings from the adversarial review", () => {
  it("keeps a project path with a space in a task header", () => {
    const split = splitOutputByGradleProjects(
      [
        "> Task :my lib:dependencies",
        "Project ':my lib'",
        "> Task :app:dependencies UP-TO-DATE",
        "Project ':app'",
        "> Task :dependencies",
        "Root project 'demo'",
        "",
      ].join("\n"),
      ["dependencies"],
    );
    assert.deepStrictEqual([...split.keys()], [":my lib", ":app", "demo"]);
    assert.match(split.get(":my lib"), /Project ':my lib'/);
  });

  it("reads Gradle arguments without empty entries", () => {
    const previous = process.env.GRADLE_ARGS;
    process.env.GRADLE_ARGS = " --offline  --stacktrace ";
    try {
      assert.deepStrictEqual(gradleArgsFromEnv("GRADLE_ARGS"), [
        "--offline",
        "--stacktrace",
      ]);
    } finally {
      if (previous === undefined) {
        delete process.env.GRADLE_ARGS;
      } else {
        process.env.GRADLE_ARGS = previous;
      }
    }
    assert.deepStrictEqual(gradleArgsFromEnv("CDXGEN_TEST_UNSET_ARGS"), []);
  });

  it("forces the lifecycle log level unless the user chose one", () => {
    const [defaults] = buildGradleCommandArguments([], ["properties"], [], 6);
    assert.ok(defaults.includes("-Dorg.gradle.logging.level=lifecycle"));
    for (const choice of ["-q", "--info", "-Dorg.gradle.logging.level=warn"]) {
      const [args] = buildGradleCommandArguments(
        [choice],
        ["properties"],
        [],
        6,
      );
      assert.ok(
        !args.includes("-Dorg.gradle.logging.level=lifecycle"),
        `the override replaced the user's ${choice}`,
      );
    }
  });

  it("never emits a Windows invocation without a task", async () => {
    const gradleutils = await esmock("./gradleutils.js", {
      "../core/paths.js": { isWin: true },
    });
    const longArgs = [`-Dcdxgen.padding=${"x".repeat(7600)}`];
    const invocations = gradleutils.buildGradleCommandArguments(
      longArgs,
      [":a:dependencies", ":b:dependencies"],
      [],
      6,
    );
    for (const args of invocations) {
      assert.ok(
        args.some((arg) => arg.endsWith(":dependencies")),
        "an invocation carries no task",
      );
    }
    assert.strictEqual(
      invocations.flat().filter((arg) => arg.endsWith(":dependencies")).length,
      2,
    );
  });

  it("recognises a project that builds Gradle plugins", () => {
    const pluginBuild = parseGradleProperties(
      [
        "Root project 'build-logic'",
        "gradlePlugin: extension 'gradlePlugin'",
        "name: build-logic",
        "",
      ].join("\n"),
    );
    assert.strictEqual(pluginBuild.gradlePlugin, true);
    const libraryBuild = parseGradleProperties(
      ["Root project 'shared'", "name: shared", "group: com.shared", ""].join(
        "\n",
      ),
    );
    assert.strictEqual(libraryBuild.gradlePlugin, false);
  });

  it("excludes a build-tooling report's components but not the modules", () => {
    const module = { "bom-ref": "application:build-logic:latest" };
    const library = {
      "bom-ref": "pkg:maven/a/b@1?type=jar",
      scope: "required",
    };
    const untouched = { "bom-ref": "pkg:maven/a/c@1?type=jar" };
    excludeGradleBuildTooling(
      [module, library, untouched],
      new Map([[":build-logic", module]]),
    );
    assert.strictEqual(module.scope, undefined);
    assert.strictEqual(library.scope, "excluded");
    assert.strictEqual(untouched.scope, "excluded");
    // Another project's runtime copy keeps the stronger scope.
    const runtimeCopy = { "bom-ref": library["bom-ref"] };
    reconcileGradleComponents([library, runtimeCopy]);
    assert.strictEqual(library.scope, undefined);
  });

  it("turns a platform into a pom with the excluded scope", async () => {
    const modules = new Map([
      ["plat", { "bom-ref": "pkg:maven/com.p/plat@1?type=jar" }],
    ]);
    const { pkgList, dependenciesList } = await parseGradleDep(
      [
        "runtimeClasspath - Runtime classpath of source set 'main'.",
        "+--- com.fasterxml.jackson:jackson-bom:2.21.1",
        "|    +--- com.fasterxml.jackson.core:jackson-databind:2.21.1 (c)",
        "|    \\--- com.fasterxml.jackson.core:jackson-core:2.21.1 (c)",
        "+--- com.fasterxml.jackson.core:jackson-databind -> 2.21.1",
        "|    +--- com.fasterxml.jackson.core:jackson-core:2.21.1",
        "|    |    \\--- com.fasterxml.jackson:jackson-bom:2.21.1 (*)",
        "|    \\--- com.fasterxml.jackson:jackson-bom:2.21.1 (*)",
        "\\--- net.java.dev.jna:jna-platform:5.14.0",
        "     \\--- net.java.dev.jna:jna:5.14.0",
        "",
      ].join("\n"),
      "plat",
      modules,
    );
    const bomRef =
      "pkg:maven/com.fasterxml.jackson/jackson-bom@2.21.1?type=pom";
    const platform = pkgList.find((pkg) => pkg.name === "jackson-bom");
    assert.strictEqual(platform["bom-ref"], bomRef);
    assert.strictEqual(platform.purl, bomRef);
    assert.strictEqual(platform.scope, "excluded");
    const edges = new Map(
      dependenciesList.map((entry) => [entry.ref, entry.dependsOn]),
    );
    assert.ok(edges.has(bomRef));
    assert.ok(
      edges
        .get(
          "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.21.1?type=jar",
        )
        .includes(bomRef),
    );
    assert.ok(
      ![...edges.values()]
        .flat()
        .some((ref) => ref.includes("jackson-bom@2.21.1?type=jar")),
    );
    // A jar named like a platform that has dependencies stays a jar.
    const jna = pkgList.find((pkg) => pkg.name === "jna-platform");
    assert.strictEqual(
      jna.purl,
      "pkg:maven/net.java.dev.jna/jna-platform@5.14.0?type=jar",
    );
    assert.strictEqual(jna.scope, "required");
  });

  describe("parseGradleDep() with reportedProjects", () => {
    const modules = new Map([
      ["demo", { "bom-ref": "pkg:maven/com.e/demo@1?type=jar" }],
      [":app", { "bom-ref": "pkg:maven/com.e/app@1?type=jar" }],
      [":lib", { "bom-ref": "pkg:maven/com.e/lib@1?type=jar" }],
    ]);
    const appReport = [
      "runtimeClasspath - Runtime classpath of source set 'main'.",
      "+--- project :lib",
      "|    \\--- org.slf4j:slf4j-api:2.0.7 -> 2.0.17",
      "\\--- org.slf4j:slf4j-api:2.0.17",
      "",
    ].join("\n");
    const libRef = "pkg:maven/com.e/lib@1?type=jar";
    const appRef = "pkg:maven/com.e/app@1?type=jar";
    const newSlf4j = "pkg:maven/org.slf4j/slf4j-api@2.0.17?type=jar";

    it("leaves another project's edges to that project's own report", async () => {
      const { dependenciesList } = await parseGradleDep(
        appReport,
        ":app",
        modules,
        "",
        new Set(["demo", ":app", ":lib"]),
      );
      const edges = new Map(
        dependenciesList.map((entry) => [entry.ref, entry.dependsOn]),
      );
      assert.deepStrictEqual(edges.get(appRef), [libRef, newSlf4j]);
      assert.ok(!edges.get(libRef)?.length, `${libRef}: ${edges.get(libRef)}`);
    });

    it("keeps those edges when the project has no report of its own", async () => {
      const { dependenciesList } = await parseGradleDep(
        appReport,
        ":app",
        modules,
        "",
        new Set(["demo", ":app"]),
      );
      const edges = new Map(
        dependenciesList.map((entry) => [entry.ref, entry.dependsOn]),
      );
      assert.deepStrictEqual(edges.get(libRef), [newSlf4j]);
    });
  });
});

describe("parseGradleLockfile()", () => {
  const singleLock = getTestFilePath(
    "test/data/gradle-lockfile/single/gradle.lockfile",
  );

  it("reads a Gradle 6+ lockfile with the strongest scope of a line's configurations", () => {
    const pkgs = parseGradleLockfile(singleLock);
    assert.strictEqual(pkgs.length, 3);
    const byName = new Map(pkgs.map((p) => [p.name, p]));
    // compileClasspath alone is compile-only, which the Gradle parser reads
    // as the excluded scope.
    assert.strictEqual(byName.get("jsr305").scope, "excluded");
    assert.strictEqual(byName.get("guava").scope, "required");
    assert.strictEqual(byName.get("junit-jupiter-api").scope, "optional");
    // The `empty=` line names the configurations that resolved nothing.
    assert.ok(!pkgs.some((p) => p.group === "empty"));
  });

  it("emits the purl and bom-ref that parseGradleDep builds for the same coordinate", async () => {
    const modules = new Map([
      [
        "demo",
        await buildObjectForGradleModule("demo", {
          group: "com.example",
          version: "1.0",
        }),
      ],
    ]);
    const tree = [
      "runtimeClasspath - Dependencies for source set 'main'.",
      "+--- com.google.guava:guava:31.1-jre",
      "\\--- org.junit.jupiter:junit-jupiter-api:5.10.0",
      "",
    ].join("\n");
    const { pkgList } = await parseGradleDep(tree, "demo", modules, "");
    const lockPkgs = parseGradleLockfile(singleLock);
    for (const name of ["guava", "junit-jupiter-api"]) {
      const dep = pkgList.find((p) => p.name === name);
      const locked = lockPkgs.find((p) => p.name === name);
      assert.ok(dep, `${name} in the tree`);
      assert.ok(locked, `${name} in the lockfile`);
      assert.strictEqual(locked.purl, dep.purl);
      assert.strictEqual(locked["bom-ref"], dep["bom-ref"]);
    }
  });

  it("carries manifest-analysis evidence, confidence 1 and only an internal:SrcFile property", () => {
    const pkgs = parseGradleLockfile(singleLock);
    for (const p of pkgs) {
      assert.strictEqual(p.evidence.identity.field, "purl");
      assert.strictEqual(p.evidence.identity.confidence, 1);
      assert.strictEqual(p.evidence.identity.concludedValue, p.purl);
      const method = p.evidence.identity.methods[0];
      assert.strictEqual(method.technique, "manifest-analysis");
      assert.strictEqual(method.confidence, 1);
      assert.strictEqual(path.basename(method.value), "gradle.lockfile");
      assert.strictEqual(p.properties.length, 1);
      assert.strictEqual(p.properties[0].name, "internal:SrcFile");
      assert.strictEqual(
        path.basename(p.properties[0].value),
        "gradle.lockfile",
      );
    }
  });

  it("keeps line content out of the properties, whatever a line carries", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(
        lockFile,
        [
          "# This is a Gradle generated file for dependency locking.",
          "com.example:api:1.0=runtimeClasspath",
          "password=hunter2",
          "com.example:client:2.0=runtimeClasspath?api_key=sk-live-abcd1234",
          "",
        ].join("\n"),
      );
      const pkgs = parseGradleLockfile(lockFile);
      assert.strictEqual(pkgs.length, 2);
      const json = JSON.stringify(pkgs);
      assert.ok(
        !json.includes("hunter2"),
        "a malformed line must be dropped whole",
      );
      assert.ok(
        !json.includes("sk-live"),
        "configuration text must not be copied",
      );
      for (const p of pkgs) {
        assert.deepStrictEqual(
          p.properties.map((prop) => prop.name),
          ["internal:SrcFile"],
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("tolerates a BOM, CRLF endings, comments and trailing whitespace", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(
        lockFile,
        Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(
            "# This is a Gradle generated file for dependency locking.\r\ncom.example:api:1.0=runtimeClasspath  \r\n\r\n   \r\n# another comment\r\ncom.example:lib:2.0=compileClasspath\r\n",
            "utf8",
          ),
        ]),
      );
      const pkgs = parseGradleLockfile(lockFile);
      assert.strictEqual(pkgs.length, 2);
      assert.strictEqual(pkgs.find((p) => p.name === "api").scope, "required");
      assert.strictEqual(pkgs.find((p) => p.name === "lib").scope, "excluded");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips malformed, partial and unresolved lines one line at a time", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(
        lockFile,
        [
          "not-a-coordinate",
          "com.example:",
          ":noname:1.0=runtimeClasspath",
          "group:name=runtimeClasspath",
          "group:name:=runtimeClasspath",
          "group:name:1.0",
          "group:name:latest.release=runtimeClasspath",
          "group:name:1.0+=runtimeClasspath",
          "group:name:2.*=runtimeClasspath",
          "group:name:[1.0,2.0)=runtimeClasspath",
          "group:name:1.0!!=runtimeClasspath",
          "group:name:{strictly 1.0}=runtimeClasspath",
          "group:name:1.0=runtimeClasspath",
          "group:name:1.0.0+build=runtimeClasspath",
        ].join("\n"),
      );
      const pkgs = parseGradleLockfile(lockFile);
      // Only the concrete version and the concrete version with build
      // metadata survive.
      assert.deepStrictEqual(
        pkgs.map((p) => p.version),
        ["1.0", "1.0.0+build"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips a lockfile past the read bound whole", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(
        lockFile,
        "com.example:big:1.0=runtimeClasspath\n".repeat(300000),
      );
      assert.deepStrictEqual(parseGradleLockfile(lockFile), []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops reading at the line cap", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(
        lockFile,
        `com.example:first:1.0=runtimeClasspath\r\n${"#\n".repeat(99999)}com.example:past:1.0=runtimeClasspath\n`,
      );
      assert.deepStrictEqual(
        parseGradleLockfile(lockFile).map((p) => p.name),
        ["first"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a symlinked lockfile", () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-lock-"));
    try {
      const lockFile = path.join(dir, "gradle.lockfile");
      writeFileSync(lockFile, "com.example:api:1.0=runtimeClasspath\n");
      symlinkSync(lockFile, path.join(dir, "linked.lockfile"));
      assert.deepStrictEqual(
        parseGradleLockfile(path.join(dir, "linked.lockfile")),
        [],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("parseGradleLockfiles() over the legacy dependency-locks layout", () => {
  it("takes the configuration from the file name", () => {
    const lockFiles = findGradleLockfiles(
      getTestFilePath("test/data/gradle-lockfile/legacy"),
    );
    assert.strictEqual(lockFiles.length, 2);
    const pkgs = parseGradleLockfiles(lockFiles);
    const byName = new Map(pkgs.map((p) => [p.name, p]));
    assert.strictEqual(byName.size, 2);
    // compileClasspath and runtimeClasspath both lock guava; runtime keeps it
    // required.
    assert.strictEqual(byName.get("guava").scope, "required");
    assert.strictEqual(byName.get("failureaccess").scope, "required");
  });

  it("reads a legacy buildscript lock as build tooling", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-legacy-"));
    try {
      const locksDir = path.join(dir, "gradle", "dependency-locks");
      mkdirSync(locksDir, { recursive: true });
      writeFileSync(
        path.join(locksDir, "runtimeClasspath.lockfile"),
        "# This is a Gradle generated file for dependency locking.\ncom.example:api:1.0\n",
      );
      writeFileSync(
        path.join(locksDir, "buildscript-compileClasspath.lockfile"),
        "org.example:build-plugin:2.0\n",
      );
      writeFileSync(path.join(dir, "build.gradle"), "plugins { id 'java' }");
      const pkgs = parseGradleLockfiles(findGradleLockfiles(dir));
      const byName = new Map(pkgs.map((p) => [p.name, p]));
      assert.strictEqual(byName.get("api").scope, "required");
      assert.strictEqual(byName.get("build-plugin").scope, "excluded");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("collapses a module locked by several projects into one component with the strongest scope", () => {
    const lockFiles = findGradleLockfiles(
      getTestFilePath("test/data/gradle-lockfile/multi"),
    );
    // The root project, the app subproject and the buildscript classpath.
    assert.strictEqual(lockFiles.length, 3);
    const pkgs = parseGradleLockfiles(lockFiles);
    const slf4j = pkgs.filter((p) => p.name === "slf4j-api");
    assert.strictEqual(slf4j.length, 1);
    // The app subproject compiles against slf4j-api while the root project
    // only tests with it, so the strongest scope wins.
    assert.strictEqual(slf4j[0].scope, "required");
    const values = slf4j[0].evidence.identity.methods
      .map((m) => m.value.split(/[\\/]/).slice(-2).join("/"))
      .sort();
    assert.deepStrictEqual(values, [
      "app/gradle.lockfile",
      "multi/gradle.lockfile",
    ]);
    const plugin = pkgs.find((p) => p.name === "gradle-versions-plugin");
    assert.strictEqual(plugin.scope, "excluded");
  });

  it("lists each lockfile once in the evidence of a module locked by many", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-many-"));
    try {
      const locksDir = path.join(dir, "gradle", "dependency-locks");
      mkdirSync(locksDir, { recursive: true });
      writeFileSync(path.join(dir, "build.gradle"), "plugins { id 'java' }");
      const lockFiles = [];
      for (let i = 0; i < 200; i++) {
        const lockFile = path.join(locksDir, `c${i}.lockfile`);
        writeFileSync(lockFile, "com.example:api:1.0\ncom.example:impl:1.0\n");
        lockFiles.push(lockFile);
      }
      // The same file handed over twice must not be listed twice.
      const pkgs = parseGradleLockfiles([...lockFiles, lockFiles[0]]);
      assert.strictEqual(pkgs.length, 2);
      for (const pkg of pkgs) {
        const values = pkg.evidence.identity.methods.map((m) => m.value);
        assert.deepStrictEqual(values, lockFiles);
        assert.strictEqual(
          pkg.properties.find((p) => p.name === "internal:SrcFile").value,
          lockFiles[0],
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("findGradleLockfiles()", () => {
  it("finds both layouts below the root and skips output, cache and vendored copies", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-find-"));
    try {
      // A project with a lockfile and a subproject with its own, found even
      // though no --multi-project is in play.
      writeFileSync(
        path.join(dir, "settings.gradle"),
        "rootProject.name = 'x'",
      );
      writeFileSync(
        path.join(dir, "gradle.lockfile"),
        "a:b:1=runtimeClasspath",
      );
      mkdirSync(path.join(dir, "app"), { recursive: true });
      writeFileSync(
        path.join(dir, "app", "build.gradle.kts"),
        'plugins { id "java" }',
      );
      writeFileSync(
        path.join(dir, "app", "gradle.lockfile"),
        "a:c:1=runtimeClasspath",
      );
      mkdirSync(path.join(dir, "gradle", "dependency-locks"), {
        recursive: true,
      });
      writeFileSync(
        path.join(
          dir,
          "gradle",
          "dependency-locks",
          "compileClasspath.lockfile",
        ),
        "a:d:1",
      );
      // Gradle's own output and cache directories.
      mkdirSync(path.join(dir, "build"), { recursive: true });
      writeFileSync(path.join(dir, "build", "build.gradle"), "");
      writeFileSync(path.join(dir, "build", "gradle.lockfile"), "a:e:1=x");
      mkdirSync(path.join(dir, ".gradle"), { recursive: true });
      writeFileSync(path.join(dir, ".gradle", "gradle.lockfile"), "a:f:1=x");
      // A lockfile with no Gradle build beside it.
      mkdirSync(path.join(dir, "notes"), { recursive: true });
      writeFileSync(path.join(dir, "notes", "gradle.lockfile"), "a:g:1=x");
      // A vendored project's lockfile.
      mkdirSync(path.join(dir, "vendor", "copied"), { recursive: true });
      writeFileSync(path.join(dir, "vendor", "copied", "build.gradle"), "");
      writeFileSync(
        path.join(dir, "vendor", "copied", "gradle.lockfile"),
        "a:h:1=x",
      );

      const rels = findGradleLockfiles(dir).map((f) =>
        path.relative(dir, f).split(path.sep).join("/"),
      );
      assert.deepStrictEqual(rels, [
        "app/gradle.lockfile",
        "gradle.lockfile",
        "gradle/dependency-locks/compileClasspath.lockfile",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds the lockfiles of a scan root that sits under a directory named build", () => {
    const base = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-find-"));
    try {
      for (const ancestor of ["build", ".gradle", "node_modules"]) {
        const dir = path.join(base, ancestor, "proj");
        mkdirSync(path.join(dir, "app"), { recursive: true });
        writeFileSync(path.join(dir, "settings.gradle"), "include 'app'");
        writeFileSync(
          path.join(dir, "gradle.lockfile"),
          "a:b:1=runtimeClasspath",
        );
        writeFileSync(path.join(dir, "app", "build.gradle"), "");
        writeFileSync(
          path.join(dir, "app", "gradle.lockfile"),
          "a:c:1=runtimeClasspath",
        );
        // The project's own output directory is still skipped.
        mkdirSync(path.join(dir, "app", "build"), { recursive: true });
        writeFileSync(path.join(dir, "app", "build", "build.gradle"), "");
        writeFileSync(
          path.join(dir, "app", "build", "gradle.lockfile"),
          "a:d:1=x",
        );
        const rels = findGradleLockfiles(dir).map((f) =>
          path.relative(dir, f).split(path.sep).join("/"),
        );
        assert.deepStrictEqual(
          rels,
          ["app/gradle.lockfile", "gradle.lockfile"],
          `scan root under ${ancestor}`,
        );
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("readGradleRootProjectName()", () => {
  const withSettings = (fileName, text, fn) => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-settings-"));
    try {
      writeFileSync(path.join(dir, fileName), text);
      return fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("reads a single- or double-quoted literal from either settings script", () => {
    withSettings("settings.gradle", "rootProject.name = 'main'\n", (dir) =>
      assert.strictEqual(readGradleRootProjectName(dir), "main"),
    );
    withSettings(
      "settings.gradle.kts",
      'pluginManagement { }\r\n  rootProject.name = "kts-app" // the root\r\ninclude("lib")\r\n',
      (dir) => assert.strictEqual(readGradleRootProjectName(dir), "kts-app"),
    );
    withSettings(
      "settings.gradle",
      "rootProject.name = 'first';\nrootProject.name = 'second'\n",
      (dir) => assert.strictEqual(readGradleRootProjectName(dir), "second"),
    );
  });

  it("ignores values a static read cannot resolve", () => {
    for (const text of [
      'rootProject.name = "$prefix-app"',
      "rootProject.name = providers.gradleProperty('n').get()",
      "rootProject.name = 'unterminated",
      "rootProject.name = ''",
      "rootProject.name = '../escape'",
      "// rootProject.name = 'commented'",
    ]) {
      withSettings("settings.gradle", text, (dir) =>
        assert.strictEqual(readGradleRootProjectName(dir), undefined, text),
      );
    }
  });

  it("returns undefined without a settings script", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-settings-"));
    try {
      assert.strictEqual(readGradleRootProjectName(dir), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("parseGradleVerificationMetadata()", () => {
  const issue978File = getTestFilePath(
    "test/data/gradle-verification/issue-978/gradle/verification-metadata.xml",
  );
  const pgpFile = getTestFilePath(
    "test/data/gradle-verification/gradle-pgp/gradle/verification-metadata.xml",
  );
  const generatedFile = getTestFilePath(
    "test/data/gradle-verification/generated/gradle/verification-metadata.xml",
  );

  it("parses the issue 978 sample with its flags and counts", () => {
    const parsed = parseGradleVerificationMetadata(issue978File);
    assert.ok(parsed, "the sample must parse");
    assert.strictEqual(parsed.configuration.verifyMetadata, true);
    assert.strictEqual(parsed.configuration.verifySignatures, false);
    assert.strictEqual(parsed.configuration.trustedKeyCount, 0);
    assert.strictEqual(parsed.configuration.trustedArtifactRuleCount, 0);
    assert.strictEqual(parsed.configuration.ignoredKeyCount, 0);
    assert.strictEqual(parsed.configuration.keyServerCount, 0);
    assert.strictEqual(parsed.components.size, 95);
  });

  it("reads a jar with its sha256 and sha512, and pom-only entries", () => {
    const parsed = parseGradleVerificationMetadata(issue978File);
    const databind = parsed.components.get(
      "com.fasterxml.jackson.core:jackson-databind:2.17.0",
    );
    assert.ok(databind, "jackson-databind must be present");
    const jar = databind.artifacts.find(
      (a) => a.extension === "jar" && !a.classifier,
    );
    assert.ok(jar, "the main jar must be present");
    assert.deepStrictEqual(
      jar.hashes.map((h) => h.alg),
      ["SHA-512", "SHA-256"],
    );
    assert.strictEqual(
      jar.hashes.find((h) => h.alg === "SHA-256").content,
      "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
    );
    assert.strictEqual(
      jar.hashes.find((h) => h.alg === "SHA-512").content.length,
      128,
    );
    // A component may carry several artifacts and another only one; both
    // shapes must read the same way.
    assert.strictEqual(databind.artifacts.length > 1, true);
    const ossParent = parsed.components.get("com.fasterxml:oss-parent:56");
    assert.ok(ossParent, "the pom-only coordinate must be present");
    assert.strictEqual(ossParent.artifacts.length, 1);
    assert.strictEqual(ossParent.artifacts[0].extension, "pom");
    assert.strictEqual(ossParent.artifacts[0].classifier, "");
  });

  it("normalises the PGP key ids of the gradle-pgp excerpt", () => {
    const parsed = parseGradleVerificationMetadata(pgpFile);
    assert.strictEqual(parsed.configuration.verifyMetadata, false);
    assert.strictEqual(parsed.configuration.verifySignatures, true);
    assert.strictEqual(parsed.configuration.trustedKeyCount, 6);
    assert.strictEqual(parsed.configuration.trustedArtifactRuleCount, 4);
    assert.strictEqual(parsed.components.size, 32);
    const lz4 = parsed.components.get("at.yawk.lz4:lz4-java:1.11.4");
    assert.ok(lz4, "lz4-java must be present");
    assert.deepStrictEqual(lz4.artifacts[0].pgpKeyIds, [
      "C5D9B9B0683DBD130CA4B8C7BF3FE5E70418D06D",
    ]);
    assert.deepStrictEqual(lz4.artifacts[0].hashes, []);
    // A signed artifact may also carry a checksum.
    const caffeine = parsed.components.get(
      "com.github.ben-manes.caffeine:caffeine:2.6.2",
    );
    assert.strictEqual(caffeine.artifacts[0].pgpKeyIds.length, 1);
    assert.strictEqual(caffeine.artifacts[0].hashes.length, 1);
    assert.strictEqual(caffeine.artifacts[0].hashes[0].alg, "SHA-256");
  });

  it("keeps origins, reasons and other free text out of the result", () => {
    for (const parsed of [
      parseGradleVerificationMetadata(issue978File),
      parseGradleVerificationMetadata(pgpFile),
    ]) {
      const json = JSON.stringify(parsed);
      assert.ok(!json.includes("Generated by Gradle"));
      assert.ok(!json.includes("Artifact is not signed"));
      assert.ok(!json.includes("origin"));
      assert.ok(!json.includes("reason"));
      assert.ok(!json.includes("keyring"));
    }
  });

  it("parses the file a real Gradle 9.5 run wrote", () => {
    const parsed = parseGradleVerificationMetadata(generatedFile);
    assert.ok(parsed, "the generated sample must parse");
    assert.strictEqual(parsed.components.size, 21);
    const databind = parsed.components.get(
      "com.fasterxml.jackson.core:jackson-databind:2.17.0",
    );
    const jar = databind.artifacts.find((a) => a.extension === "jar");
    assert.strictEqual(
      jar.hashes.find((h) => h.alg === "SHA-256").content,
      "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
    );
  });

  it("returns undefined for malformed XML", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(
        metadataFile,
        "<verification-metadata><configuration><verify-metadata>true",
      );
      assert.strictEqual(
        parseGradleVerificationMetadata(metadataFile, { rootDir: dir }),
        undefined,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips an oversized file", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(metadataFile, Buffer.alloc(32 * 1024 * 1024 + 1, 0x20));
      assert.strictEqual(
        parseGradleVerificationMetadata(metadataFile, { rootDir: dir }),
        undefined,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads the file only inside the root directory", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    const outside = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-out-"));
    try {
      const outsideFile = path.join(outside, "verification-metadata.xml");
      writeFileSync(outsideFile, "<verification-metadata />");
      const metadataFile = path.join(dir, "verification-metadata.xml");
      symlinkSync(outsideFile, metadataFile);
      assert.strictEqual(
        parseGradleVerificationMetadata(metadataFile, { rootDir: dir }),
        undefined,
        "a symlink out of the root must not be read",
      );
      const insideFile = path.join(dir, "gradle", "verification-metadata.xml");
      mkdirSync(path.join(dir, "gradle"), { recursive: true });
      writeFileSync(insideFile, "<verification-metadata />");
      assert.ok(
        parseGradleVerificationMetadata(insideFile, { rootDir: dir }),
        "the same file inside the root must be read",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("accepts a namespace prefix on every element and strips a BOM", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(
        metadataFile,
        `\uFEFF<dv:verification-metadata xmlns:dv="https://schema.gradle.org/dependency-verification">
  <dv:configuration><dv:verify-metadata>false</dv:verify-metadata></dv:configuration>
  <dv:components>
    <dv:component group="org.example" name="lib" version="1.0">
      <dv:artifact name="lib-1.0.jar">
        <dv:sha256 value="d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418" />
      </dv:artifact>
    </dv:component>
  </dv:components>
</dv:verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      assert.ok(parsed, "the prefixed document must parse");
      assert.strictEqual(parsed.configuration.verifyMetadata, false);
      assert.strictEqual(parsed.components.size, 1);
      const artifact = parsed.components.get("org.example:lib:1.0")
        ?.artifacts[0];
      assert.strictEqual(
        artifact?.hashes[0]?.content,
        "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("drops a hash of the wrong length and a key id that is no key id", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="lib" version="1.0">
      <artifact name="lib-1.0.jar">
        <sha256 value="d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b63741" />
        <sha1 value="0123456789abcdef0123456789abcdef01234567" />
        <md5 value="0123456789abcdef0123456789abcdef" />
        <pgp value="not-a-key" />
        <pgp value="0123456789abcdef" />
        <pgp value="0123456789abcdef0123456789abcdef0123456 7" />
      </artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const artifact = parsed.components.get("org.example:lib:1.0")
        .artifacts[0];
      assert.deepStrictEqual(
        artifact.hashes.map((h) => [h.alg, h.content.length]),
        [
          ["SHA-1", 40],
          ["MD5", 32],
        ],
      );
      assert.deepStrictEqual(artifact.pgpKeyIds, ["0123456789ABCDEF"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps the primary hash and ignores the also-trust alternates", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    const primary = "0123456789abcdef0123456789abcdef01234567";
    const alternate = "fedcba9876543210fedcba9876543210fedcba98";
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="lib" version="1.0">
      <artifact name="lib-1.0.jar">
        <sha1 value="${primary}">
          <also-trust value="${alternate}" />
        </sha1>
      </artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const artifact = parsed.components.get("org.example:lib:1.0")
        .artifacts[0];
      assert.deepStrictEqual(artifact.hashes, [
        { alg: "SHA-1", content: primary },
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("splits timestamped SNAPSHOT file names into the same artifact", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="tool" version="1.0.0-SNAPSHOT">
      <artifact name="tool-1.0.0-20240401.123456-1.jar">
        <sha256 value="d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418" />
      </artifact>
      <artifact name="tool-1.0.0-20240401.123456-1-sources.jar">
        <sha256 value="787c8ca3f0e7c4ae13a0456ff2f39bdd0848a5ca4b8b2c32ac208ed58b434c86" />
      </artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const component = parsed.components.get(
        "org.example:tool:1.0.0-SNAPSHOT",
      );
      assert.strictEqual(component.artifacts.length, 2);
      assert.deepStrictEqual(component.artifacts[0], {
        fileName: "tool-1.0.0-20240401.123456-1.jar",
        classifier: "",
        extension: "jar",
        hashes: [
          {
            alg: "SHA-256",
            content:
              "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
          },
        ],
        pgpKeyIds: [],
      });
      assert.strictEqual(component.artifacts[1].classifier, "sources");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("caps the artifacts of one component and drops an odd file name", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      const artifacts = [];
      for (let index = 0; index < 65; index++) {
        artifacts.push(
          `<artifact name="lib-1.0-${index}.jar"><sha1 value="0123456789abcdef0123456789abcdef01234567" /></artifact>`,
        );
      }
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="lib" version="1.0">
      ${artifacts.join("\n      ")}
      <artifact name="not-of-this-coordinate.jar" />
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const component = parsed.components.get("org.example:lib:1.0");
      // The cap keeps the first 64 artifacts, and the odd file name past it
      // never counts as one of them.
      assert.strictEqual(component.artifacts.length, 64);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("findGradleVerificationMetadata()", () => {
  it("finds the file of a build root with a marker", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-find-"));
    try {
      writeFileSync(path.join(dir, "build.gradle"), "plugins { id 'java' }");
      assert.strictEqual(findGradleVerificationMetadata(dir), undefined);
      mkdirSync(path.join(dir, "gradle"), { recursive: true });
      const metadataFile = path.join(
        dir,
        "gradle",
        "verification-metadata.xml",
      );
      writeFileSync(metadataFile, "<verification-metadata />");
      assert.strictEqual(findGradleVerificationMetadata(dir), metadataFile);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("returns undefined without a build file at the root", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-find-"));
    try {
      mkdirSync(path.join(dir, "gradle"), { recursive: true });
      writeFileSync(
        path.join(dir, "gradle", "verification-metadata.xml"),
        "<verification-metadata />",
      );
      assert.strictEqual(findGradleVerificationMetadata(dir), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("applyGradleVerificationMetadata()", () => {
  const metadataFile = path.join(
    "test",
    "data",
    "gradle-verification",
    "issue-978",
    "gradle",
    "verification-metadata.xml",
  );
  const issue978Metadata = parseGradleVerificationMetadata(
    getTestFilePath(metadataFile),
  );

  it("enriches a jar component with the digests of its main artifact", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        qualifiers: { type: "jar" },
      },
    ];
    const enriched = applyGradleVerificationMetadata(
      pkgs,
      issue978Metadata,
      metadataFile,
    );
    assert.strictEqual(enriched, 1);
    assert.strictEqual(pkgs[0].hashes.length, 2);
    assert.strictEqual(pkgs[0].hashes[0].alg, "SHA-512");
    assert.strictEqual(pkgs[0].hashes[1].alg, "SHA-256");
    const properties = new Map(
      pkgs[0].properties.map((p) => [p.name, p.value]),
    );
    assert.strictEqual(
      properties.get("cdx:gradle:verificationMethods"),
      "sha256,sha512",
    );
    assert.strictEqual(properties.has("cdx:gradle:pgpKeyIds"), false);
    // The evidence of the component is left alone: a component found by a
    // Gradle run or a lockfile keeps the identity evidence of that source.
    assert.strictEqual(pkgs[0].evidence, undefined);
  });

  it("picks the pom artifact for a pom component", () => {
    const pkgs = [
      {
        group: "com.fasterxml",
        name: "oss-parent",
        version: "56",
        purl: "pkg:maven/com.fasterxml/oss-parent@56?type=pom",
        qualifiers: { type: "pom" },
      },
    ];
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      1,
    );
    assert.strictEqual(pkgs[0].hashes.length, 2);
    assert.strictEqual(
      pkgs[0].hashes[0].content,
      "15c6a21926b0ee0172ed9544bf2cd8154ce96ea85f42a89e1fa29e3571ceb736879298763efac5e0e6541c81bd1877513a41bff6cb91ecf8e0fd8f957ba490b8",
    );
  });

  it("merges only the algorithms a component lacks", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        hashes: [{ alg: "SHA-1", content: "a".repeat(40) }],
      },
    ];
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      1,
    );
    // The digest the component already had stays first; the recorded ones
    // fill in behind it.
    assert.deepStrictEqual(
      pkgs[0].hashes.map((h) => [h.alg, h.content]),
      [
        ["SHA-1", "a".repeat(40)],
        [
          "SHA-512",
          "c6b06d4b20941d9e32b462552031e6c98378e5edce57693e55adcc73cf7d5088af5b3a666a59e94a7f0b57066ac694863919f398f28ee0d7ceb362c8c05f7491",
        ],
        [
          "SHA-256",
          "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
        ],
      ],
    );
    assert.strictEqual(pkgs[0].properties.length, 1);
  });

  it("flags a recorded digest that differs from the artifact's own", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        hashes: [
          { alg: "SHA-256", content: "b".repeat(64) },
          { alg: "SHA-512", content: "c".repeat(128) },
        ],
      },
    ];
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      1,
    );
    // The artifact's own digests stay; the disagreement is flagged.
    assert.deepStrictEqual(
      pkgs[0].hashes.map((h) => h.content),
      ["b".repeat(64), "c".repeat(128)],
    );
    const properties = new Map(
      pkgs[0].properties.map((p) => [p.name, p.value]),
    );
    assert.strictEqual(
      properties.get("cdx:gradle:verificationMismatch"),
      "true",
    );
    assert.strictEqual(
      properties.get("cdx:gradle:verificationMethods"),
      "sha256,sha512",
    );
    // A second pass changes nothing further.
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      0,
    );
  });

  it("leaves an agreeing digest set untouched", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        hashes: [
          {
            alg: "SHA-256",
            content:
              "d0ed5b54cb1b0bbb0828e24ce752a43a006dc188b34e3a4ae3238acc7b637418",
          },
          {
            alg: "SHA-512",
            content:
              "c6b06d4b20941d9e32b462552031e6c98378e5edce57693e55adcc73cf7d5088af5b3a666a59e94a7f0b57066ac694863919f398f28ee0d7ceb362c8c05f7491",
          },
        ],
      },
    ];
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      1,
    );
    assert.strictEqual(pkgs[0].hashes.length, 2);
    const properties = new Map(
      pkgs[0].properties.map((p) => [p.name, p.value]),
    );
    assert.strictEqual(
      properties.has("cdx:gradle:verificationMismatch"),
      false,
    );
  });

  it("compares an upper-case digest without flagging it", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        hashes: [
          {
            alg: "SHA-256",
            content:
              "D0ED5B54CB1B0BBB0828E24CE752A43A006DC188B34E3A4AE3238ACC7B637418",
          },
        ],
      },
    ];
    applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile);
    assert.ok(
      !pkgs[0].properties.some(
        (p) => p.name === "cdx:gradle:verificationMismatch",
      ),
    );
    // The missing SHA-512 is still filled in.
    assert.deepStrictEqual(
      pkgs[0].hashes.map((h) => h.alg),
      ["SHA-256", "SHA-512"],
    );
  });

  it("does not compare a digest that is not hex", () => {
    const pkgs = [
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "2.17.0",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar",
        hashes: [
          {
            alg: "SHA-256",
            content: "0O1bVMsbC7CCjiTnUuJUOgBtwYizTjSuMjgW50e3dBg=",
          },
        ],
      },
    ];
    applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile);
    assert.ok(
      !pkgs[0].properties.some(
        (p) => p.name === "cdx:gradle:verificationMismatch",
      ),
    );
  });

  it("does not flag a SNAPSHOT whose cache holds a newer build", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-snap-"));
    try {
      const snapshotFile = path.join(dir, "verification-metadata.xml");
      const olderHash = "a".repeat(64);
      const newerHash = "b".repeat(64);
      writeFileSync(
        snapshotFile,
        `<verification-metadata>
  <components>
    <component group="org.example" name="lib" version="1.0-SNAPSHOT">
      <artifact name="lib-1.0-20240101.010101-1.jar">
        <sha256 value="${olderHash}"/>
      </artifact>
      <artifact name="lib-1.0-20240202.020202-2.jar">
        <sha256 value="${newerHash}"/>
      </artifact>
    </component>
  </components>
</verification-metadata>`,
      );
      const metadata = parseGradleVerificationMetadata(snapshotFile, {
        rootDir: dir,
      });
      const pkgs = [
        {
          group: "org.example",
          name: "lib",
          version: "1.0-SNAPSHOT",
          purl: "pkg:maven/org.example/lib@1.0-SNAPSHOT?type=jar",
          qualifiers: { type: "jar" },
          hashes: [{ alg: "SHA-256", content: newerHash }],
        },
      ];
      applyGradleVerificationMetadata(pkgs, metadata, snapshotFile);
      assert.deepStrictEqual(
        pkgs[0].hashes.map((h) => h.content),
        [newerHash],
      );
      assert.ok(
        !pkgs[0].properties.some(
          (p) => p.name === "cdx:gradle:verificationMismatch",
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps sources, javadoc, module and pom hashes away from a jar", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-apply-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      const jarHash = "d".repeat(64);
      const sourcesHash = "e".repeat(64);
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="lib" version="1.0">
      <artifact name="lib-1.0.module"><sha256 value="${"a".repeat(64)}" /></artifact>
      <artifact name="lib-1.0.pom"><sha256 value="${"b".repeat(64)}" /></artifact>
      <artifact name="lib-1.0-sources.jar"><sha256 value="${sourcesHash}" /></artifact>
      <artifact name="lib-1.0-javadoc.jar"><sha256 value="${"f".repeat(64)}" /></artifact>
      <artifact name="lib-1.0.jar"><sha256 value="${jarHash}" /></artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const pkgs = [
        {
          group: "org.example",
          name: "lib",
          version: "1.0",
          purl: "pkg:maven/org.example/lib@1.0?type=jar",
        },
      ];
      applyGradleVerificationMetadata(pkgs, parsed, metadataFile);
      assert.deepStrictEqual(pkgs[0].hashes, [
        { alg: "SHA-256", content: jarHash },
      ]);
      // An aar coordinate falls back to its aar when no jar exists.
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="ui" version="2.0">
      <artifact name="ui-2.0.aar"><sha256 value="${"9".repeat(64)}" /></artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const aarParsed = parseGradleVerificationMetadata(metadataFile);
      const aarPkgs = [
        {
          group: "org.example",
          name: "ui",
          version: "2.0",
          purl: "pkg:maven/org.example/ui@2.0?type=jar",
        },
      ];
      applyGradleVerificationMetadata(aarPkgs, aarParsed, metadataFile);
      assert.deepStrictEqual(aarPkgs[0].hashes, [
        { alg: "SHA-256", content: "9".repeat(64) },
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("caps the PGP key ids a property names at ten", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-gradle-vm-apply-"));
    try {
      const metadataFile = path.join(dir, "verification-metadata.xml");
      const pgpElements = [];
      for (let index = 0; index < 12; index++) {
        const id = (index.toString(16) + "0".repeat(15)).slice(0, 16);
        pgpElements.push(`<pgp value="${id}" />`);
      }
      writeFileSync(
        metadataFile,
        `<verification-metadata>
  <configuration />
  <components>
    <component group="org.example" name="signed" version="1.0">
      <artifact name="signed-1.0.jar">
        ${pgpElements.join("\n        ")}
      </artifact>
    </component>
  </components>
</verification-metadata>
`,
      );
      const parsed = parseGradleVerificationMetadata(metadataFile);
      const pkgs = [
        {
          group: "org.example",
          name: "signed",
          version: "1.0",
          purl: "pkg:maven/org.example/signed@1.0?type=jar",
        },
      ];
      applyGradleVerificationMetadata(pkgs, parsed, metadataFile);
      const property = pkgs[0].properties.find(
        (p) => p.name === "cdx:gradle:pgpKeyIds",
      );
      assert.strictEqual(property.value.split(",").length, 10);
      const methods = pkgs[0].properties.find(
        (p) => p.name === "cdx:gradle:verificationMethods",
      );
      assert.strictEqual(methods.value, "pgp");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips components without a match, without an artifact and of other purl types", () => {
    const pkgs = [
      {
        group: "org.example",
        name: "unknown",
        version: "1.0",
        purl: "pkg:maven/org.example/unknown@1.0?type=jar",
      },
      {
        group: "com.fasterxml.jackson.core",
        name: "jackson-databind",
        version: "9.9.9",
        purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@9.9.9?type=jar",
      },
      {
        name: "left-pad",
        version: "1.3.0",
        purl: "pkg:npm/left-pad@1.3.0",
      },
    ];
    assert.strictEqual(
      applyGradleVerificationMetadata(pkgs, issue978Metadata, metadataFile),
      0,
    );
    for (const pkg of pkgs) {
      assert.strictEqual(pkg.hashes, undefined);
      assert.strictEqual(pkg.properties, undefined);
    }
  });
});

describe("describeImageToolchain()", () => {
  const names = ["CDXGEN_IN_CONTAINER", "JAVA_VERSION", "GRADLE_VERSION"];
  const saved = names.map((name) => process.env[name]);
  afterEach(() => {
    names.forEach((name, index) => {
      if (saved[index] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = saved[index];
      }
    });
  });

  it("states the versions the image has", () => {
    process.env.CDXGEN_IN_CONTAINER = "true";
    process.env.JAVA_VERSION = "25.0.5.1+2-tem";
    process.env.GRADLE_VERSION = "9.9.3";
    assert.strictEqual(
      describeImageToolchain("GRADLE_VERSION", "Gradle"),
      " This cdxgen image has Java 25.0.5.1+2-tem with Gradle 9.9.3.",
    );
  });

  it("says nothing about an image outside of one", () => {
    delete process.env.CDXGEN_IN_CONTAINER;
    process.env.JAVA_VERSION = "17";
    process.env.GRADLE_VERSION = "8";
    assert.strictEqual(describeImageToolchain("GRADLE_VERSION", "Gradle"), "");
  });
});
