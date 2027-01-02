import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";

import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import { markSbomDocumentComponents } from "../inventory/sbomDocument.js";
import { mergeExternalReferences } from "./ecosystems.js";
import {
  getCratesMetadata,
  getDartMetadata,
  getMvnMetadata,
  getPyMetadata,
  guessPypiMatchingVersion,
  parseBdistMetadata,
  parsePom,
  readZipEntry,
} from "./utils.js";

/*
it("get maven metadata", async () => {
  let data = await utils.getMvnMetadata([
    {
      group: "com.squareup.okhttp3",
      name: "okhttp",
      version: "3.8.1",
    },
  ]);
  assert.deepStrictEqual(data, [
    {
      description: "",
      group: "com.squareup.okhttp3",
      name: "okhttp",
      version: "3.8.1",
    },
  ]);

  data = await utils.getMvnMetadata([
    {
      group: "com.fasterxml.jackson.core",
      name: "jackson-databind",
      version: "2.8.5",
    },
    {
      group: "com.github.jnr",
      name: "jnr-posix",
      version: "3.0.47",
    },
  ]);
  assert.deepStrictEqual(data, [
    {
      group: "com.fasterxml.jackson.core",
      name: "jackson-databind",
      version: "2.8.5",
      description:
        "General data-binding functionality for Jackson: works on core streaming API",
      repository: { url: "http://github.com/FasterXML/jackson-databind" },
    },
    {
      group: "com.github.jnr",
      name: "jnr-posix",
      version: "3.0.47",
      license: ["EPL-2.0", "GPL-2.0-only", "LGPL-2.1-only"],
      description: "\n    Common cross-project/cross-platform POSIX APIs\n  ",
      repository: { url: "git@github.com:jnr/jnr-posix.git" },
    },
  ]);
});
*/

it("get py metadata", async () => {
  const data = await getPyMetadata(
    [
      {
        group: "",
        name: "Flask",
        version: "1.1.0",
      },
    ],
    false,
  );
  assert.deepStrictEqual(data, [
    {
      group: "",
      name: "Flask",
      version: "1.1.0",
    },
  ]);
}, 240000);

it("get py metadata leaves a document's purl-less component alone", async () => {
  // A C library a wheel's SBOM lists without a purl is not a PyPI project:
  // its name is not sent to PyPI and it gets no pkg:pypi purl.
  const [component] = markSbomDocumentComponents([
    { type: "library", name: "zlib", version: "1.3.1", "bom-ref": "zlib" },
  ]);
  const previousUrl = process.env.PYPI_URL;
  process.env.PYPI_URL = "http://127.0.0.1:9/";
  try {
    const data = await getPyMetadata([component], true);
    assert.strictEqual(data.length, 1);
    assert.strictEqual(data[0].purl, undefined);
    assert.strictEqual(data[0]["bom-ref"], "zlib");
  } finally {
    if (previousUrl === undefined) {
      delete process.env.PYPI_URL;
    } else {
      process.env.PYPI_URL = previousUrl;
    }
  }
});

it("get py metadata adds distribution external references", async () => {
  const agentGetStub = sinon.stub().resolves({
    body: {
      info: {
        author: "",
        author_email: "",
        classifiers: [],
        license: "",
        license_expression: "",
        name: "requests",
        summary: "HTTP client",
        version: "2.31.0",
      },
      releases: {
        "2.31.0": [
          {
            digests: { sha256: "abc123" },
            filename: "requests-2.31.0-py3-none-any.whl",
            packagetype: "bdist_wheel",
            url: "https://files.pythonhosted.org/packages/example/requests-2.31.0-py3-none-any.whl",
          },
          {
            digests: { sha256: "def456" },
            filename: "requests-2.31.0.tar.gz",
            packagetype: "sdist",
            url: "https://files.pythonhosted.org/packages/example/requests-2.31.0.tar.gz",
          },
        ],
      },
    },
  });
  // getPyMetadata prefetches, and the prefetch dispatches to the cdxrs
  // subprocess when the binary is present, bypassing this mock and reaching
  // the real PyPI. Pin the JS batch pool so every request goes through the
  // mocked cdxgenAgent and the assertions below describe the stub rather than
  // whatever PyPI is serving today.
  const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
  const { resetBatchFetchAvailability } = await import(
    "../inventory/fetchBatch.js"
  );
  process.env.CDXGEN_RS_DISABLE = "fetch";
  resetBatchFetchAvailability();
  let data;
  try {
    const { getPyMetadata: mockedGetPyMetadata } = await esmock(
      "./utils.js",
      {},
      {
        "../core/httpClient.js": {
          createHttpClient: sinon.stub().returns({ get: agentGetStub }),
        },
      },
    );
    data = await mockedGetPyMetadata(
      [
        {
          externalReferences: [
            {
              type: "website",
              url: "https://example.com/requests",
            },
          ],
          group: "",
          name: "requests",
          version: "2.31.0",
        },
      ],
      true,
    );
  } finally {
    resetBatchFetchAvailability();
    if (previousRsDisable === undefined) {
      delete process.env.CDXGEN_RS_DISABLE;
    } else {
      process.env.CDXGEN_RS_DISABLE = previousRsDisable;
    }
  }
  assert.strictEqual(data.length, 1);
  assert.ok(
    data[0].externalReferences?.some(
      (reference) => reference.type === "website",
    ),
  );
  assert.ok(
    data[0].externalReferences?.some(
      (reference) =>
        reference.type === "distribution" &&
        reference.url.endsWith(".whl") &&
        reference.comment === "requests-2.31.0-py3-none-any.whl",
    ),
  );
  assert.ok(
    data[0].externalReferences?.some(
      (reference) =>
        reference.type === "distribution" &&
        reference.url.endsWith(".tar.gz") &&
        reference.comment === "requests-2.31.0.tar.gz",
    ),
  );
});

it("get crates metadata", async () => {
  const dep_list = await getCratesMetadata([
    {
      group: "",
      name: "abscissa_core",
      version: "0.5.2",
      _integrity:
        "sha256-6a07677093120a02583717b6dd1ef81d8de1e8d01bd226c83f0f9bdf3e56bb3a",
    },
  ]);
  assert.deepStrictEqual(dep_list.length, 1);
  assert.strictEqual(dep_list[0].group, "");
  assert.strictEqual(dep_list[0].name, "abscissa_core");
  assert.strictEqual(dep_list[0].version, "0.5.2");
  assert.strictEqual(dep_list[0].license, "Apache-2.0");
  assert.strictEqual(
    dep_list[0].distribution?.url,
    "https://crates.io/api/v1/crates/abscissa_core/0.5.2/download",
  );
  assert.ok(
    dep_list[0].properties.find(
      (property) => property.name === "cdx:cargo:crate_id",
    ),
  );
  assert.ok(
    dep_list[0].properties.find(
      (property) => property.name === "cdx:cargo:latest_version",
    ),
  );
  assert.ok(
    dep_list[0].properties.find(
      (property) => property.name === "cdx:cargo:versionCount",
    ),
  );
  assert.ok(
    dep_list[0].properties.find(
      (property) => property.name === "cdx:cargo:publishTime",
    ),
  );
}, 20000);

// This test is flaky
it("get dart metadata", async () => {
  const dep_list = await getDartMetadata([
    {
      group: "",
      name: "async",
      version: "2.11.0",
    },
  ]);
  assert.deepStrictEqual(dep_list.length, 1);
  assert.ok(dep_list[0]);
}, 120000);

it("get nget metadata", async () => {
  const dep_list = [
    {
      dependsOn: [
        "pkg:nuget/Microsoft.NET.Test.Sdk@17.1.0",
        "pkg:nuget/Microsoft.NETCore.App@2.1.0",
        "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies@1.0.0",
        "pkg:nuget/NLog@4.5.0",
        "pkg:nuget/NUnit.Console@3.11.1",
        "pkg:nuget/NUnit3TestAdapter@3.16.1",
        "pkg:nuget/NUnitLite@3.13.3",
        "pkg:nuget/PublicApiGenerator@10.1.2",
        "pkg:nuget/Serilog.Sinks.TextWriter@2.0.0",
        "pkg:nuget/Serilog@3.0.1",
        "pkg:nuget/System.Net.NameResolution@4.3.0",
        "pkg:nuget/System.Net.Primitives@4.3.0",
        "pkg:nuget/System.Security.Permissions@4.7.0",
        "pkg:nuget/System.Security.Permissions@6.0.0",
        "pkg:nuget/log4net@2.0.13",
      ],
      ref: "pkg:nuget/Castle.Core@4.4.0",
    },
    {
      dependsOn: [
        "pkg:nuget/Microsoft.CSharp@4.0.1",
        "pkg:nuget/System.Collections@4.0.11",
        "pkg:nuget/System.Dynamic.Runtime@4.0.11",
        "pkg:nuget/System.Globalization@4.0.11",
        "pkg:nuget/System.Linq@4.1.0",
        "pkg:nuget/System.Reflection.Extensions@4.0.1",
        "pkg:nuget/System.Reflection@4.1.0",
        "pkg:nuget/System.Runtime.Extensions@4.1.0",
        "pkg:nuget/System.Runtime@4.1.0",
        "pkg:nuget/System.Text.RegularExpressions@4.1.0",
        "pkg:nuget/System.Threading@4.0.11",
      ],
      ref: "pkg:nuget/Serilog@3.0.1",
    },
    {
      dependsOn: ["pkg:nuget/Serilog@3.0.1"],
      ref: "pkg:nuget/Sample@latest",
    },
  ];
  const pkg_list = [
    {
      group: "",
      name: "Castle.Core",
      version: "4.4.0",
      "bom-ref": "pkg:nuget/Castle.Core@4.4.0",
    },
    {
      group: "",
      name: "Serilog",
      version: "3.0.1",
      "bom-ref": "pkg:nuget/Serilog@3.0.1",
    },
    {
      group: "",
      name: "Sample",
      version: "latest",
      "bom-ref": "pkg:nuget/Sample@latest",
    },
  ];
  const responses = new Map([
    [
      "https://api.nuget.org/v3/index.json",
      {
        body: {
          resources: [
            {
              "@type": "RegistrationsBaseUrl/3.6.0",
              "@id": "https://api.nuget.org/v3/registration3/",
            },
          ],
        },
      },
    ],
    [
      "https://api.nuget.org/v3/registration3/castle.core/index.json",
      {
        body: {
          items: [
            {
              lower: "4.0.0",
              upper: "4.4.0",
              items: [
                {
                  catalogEntry: {
                    version: "4.4.0",
                    description:
                      "Castle Core, including DynamicProxy, Logging Abstractions and DictionaryAdapter",
                    authors: "Castle Project Contributors",
                    licenseExpression: "Apache-2.0",
                    tags: [
                      "Castle",
                      "DynamicProxy",
                      "dynamic",
                      "proxy",
                      "dynamicproxy2",
                      "dictionaryadapter",
                      "emailsender",
                    ],
                    projectUrl: "http://www.castleproject.org/",
                  },
                },
              ],
            },
          ],
        },
      },
    ],
    [
      "https://api.nuget.org/v3/registration3/serilog/index.json",
      {
        body: {
          items: [
            {
              lower: "3.0.0",
              upper: "3.0.1",
              items: [
                {
                  catalogEntry: {
                    version: "3.0.1",
                    description:
                      "Simple .NET logging with fully-structured events",
                    authors: "Serilog Contributors",
                    licenseExpression: "Apache-2.0",
                    tags: ["serilog", "logging", "semantic", "structured"],
                    projectUrl: "https://serilog.net/",
                  },
                },
              ],
            },
          ],
        },
      },
    ],
    [
      "https://api.nuget.org/v3/registration3/sample/index.json",
      {
        body: {
          items: [
            {
              lower: "1.0.0",
              upper: "1.2.3",
              items: [
                {
                  catalogEntry: {
                    version: "1.2.3",
                    description: "Sample package for metadata tests",
                    authors: "Sample Maintainers",
                    licenseExpression: "MIT",
                    tags: ["Sample", "Demo"],
                    projectUrl: "https://example.invalid/sample",
                  },
                },
              ],
            },
          ],
        },
      },
    ],
  ]);
  const agentGet = sinon.stub().callsFake(async (url, options) => {
    assert.strictEqual(options?.responseType, "json");
    const response = responses.get(String(url));
    assert.ok(response, `unexpected NuGet request: ${url}`);
    return response;
  });
  // The nuspec of a package installed in this machine's global NuGet packages
  // folder would answer before the registry is asked, so the folder is pointed
  // somewhere empty for the duration of the run.
  const previousNugetPackages = process.env.NUGET_PACKAGES;
  process.env.NUGET_PACKAGES = "/nonexistent-nuget-packages";
  // The prefetch round added by D27 dispatches to the cdxrs subprocess when
  // the binary is present, bypassing this mock. Disable the Rust fetch path so
  // the JS batch pool runs every request through the mocked cdxgenAgent.
  const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
  const { resetBatchFetchAvailability } = await import(
    "../inventory/fetchBatch.js"
  );
  process.env.CDXGEN_RS_DISABLE = "fetch";
  resetBatchFetchAvailability();
  try {
    const { getNugetMetadata: mockedGetNugetMetadata } = await esmock(
      "./utils.js",
      {},
      {
        "../core/httpClient.js": {
          createHttpClient: sinon.stub().returns({ get: agentGet }),
        },
      },
    );
    const { pkgList, dependencies } = await mockedGetNugetMetadata(
      pkg_list,
      dep_list,
    );
    assert.deepStrictEqual(pkgList, [
      {
        author: "Castle Project Contributors",
        "bom-ref": "pkg:nuget/Castle.Core@4.4.0",
        description:
          "Castle Core, including DynamicProxy, Logging Abstractions and DictionaryAdapter",
        group: "",
        homepage: {
          url: "https://www.nuget.org/packages/Castle.Core/4.4.0/",
        },
        license: "Apache-2.0",
        name: "Castle.Core",
        repository: {
          url: "http://www.castleproject.org/",
        },
        tags: [
          "castle",
          "dynamicproxy",
          "dynamic",
          "proxy",
          "dynamicproxy2",
          "dictionaryadapter",
          "emailsender",
        ],
        version: "4.4.0",
      },
      {
        author: "Serilog Contributors",
        "bom-ref": "pkg:nuget/Serilog@3.0.1",
        description: "Simple .NET logging with fully-structured events",
        group: "",
        homepage: {
          url: "https://www.nuget.org/packages/Serilog/3.0.1/",
        },
        license: "Apache-2.0",
        name: "Serilog",
        repository: {
          url: "https://serilog.net/",
        },
        tags: ["serilog", "logging", "semantic", "structured"],
        version: "3.0.1",
      },
      {
        author: "Sample Maintainers",
        "bom-ref": "pkg:nuget/Sample@1.2.3",
        description: "Sample package for metadata tests",
        group: "",
        homepage: {
          url: "https://www.nuget.org/packages/Sample/1.2.3/",
        },
        license: "MIT",
        name: "Sample",
        // Resolving the `latest` placeholder rewrites the purl alongside the
        // bom-ref, so the two cannot disagree about the version - #4359
        purl: "pkg:nuget/Sample@1.2.3",
        repository: {
          url: "https://example.invalid/sample",
        },
        tags: ["sample", "demo"],
        version: "1.2.3",
      },
    ]);
    assert.deepStrictEqual(pkgList.length, 3);
    assert.deepStrictEqual(dependencies, [
      {
        dependsOn: [
          "pkg:nuget/Microsoft.NET.Test.Sdk@17.1.0",
          "pkg:nuget/Microsoft.NETCore.App@2.1.0",
          "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies@1.0.0",
          "pkg:nuget/NLog@4.5.0",
          "pkg:nuget/NUnit.Console@3.11.1",
          "pkg:nuget/NUnit3TestAdapter@3.16.1",
          "pkg:nuget/NUnitLite@3.13.3",
          "pkg:nuget/PublicApiGenerator@10.1.2",
          "pkg:nuget/Serilog.Sinks.TextWriter@2.0.0",
          "pkg:nuget/Serilog@3.0.1",
          "pkg:nuget/System.Net.NameResolution@4.3.0",
          "pkg:nuget/System.Net.Primitives@4.3.0",
          "pkg:nuget/System.Security.Permissions@4.7.0",
          "pkg:nuget/System.Security.Permissions@6.0.0",
          "pkg:nuget/log4net@2.0.13",
        ],
        ref: "pkg:nuget/Castle.Core@4.4.0",
      },
      {
        dependsOn: [
          "pkg:nuget/Microsoft.CSharp@4.0.1",
          "pkg:nuget/System.Collections@4.0.11",
          "pkg:nuget/System.Dynamic.Runtime@4.0.11",
          "pkg:nuget/System.Globalization@4.0.11",
          "pkg:nuget/System.Linq@4.1.0",
          "pkg:nuget/System.Reflection.Extensions@4.0.1",
          "pkg:nuget/System.Reflection@4.1.0",
          "pkg:nuget/System.Runtime.Extensions@4.1.0",
          "pkg:nuget/System.Runtime@4.1.0",
          "pkg:nuget/System.Text.RegularExpressions@4.1.0",
          "pkg:nuget/System.Threading@4.0.11",
        ],
        ref: "pkg:nuget/Serilog@3.0.1",
      },
      {
        dependsOn: ["pkg:nuget/Serilog@3.0.1"],
        ref: "pkg:nuget/Sample@1.2.3",
      },
    ]);
  } finally {
    if (previousRsDisable === undefined) {
      delete process.env.CDXGEN_RS_DISABLE;
    } else {
      process.env.CDXGEN_RS_DISABLE = previousRsDisable;
    }
    if (previousNugetPackages === undefined) {
      delete process.env.NUGET_PACKAGES;
    } else {
      process.env.NUGET_PACKAGES = previousNugetPackages;
    }
    resetBatchFetchAvailability();
  }
}, 240000);

it("nuget metadata survives an unreachable service index", async () => {
  // An installed nuspec would answer before the service is reached at all.
  const previousNugetPackages = process.env.NUGET_PACKAGES;
  process.env.NUGET_PACKAGES = "/nonexistent-nuget-packages";
  const agentGet = sinon.stub().callsFake(async (url) => {
    if (String(url) === "https://api.nuget.org/v3/index.json") {
      const err = new Error("Connect Timeout Error");
      err.code = "UND_ERR_CONNECT_TIMEOUT";
      throw err;
    }
    if (
      String(url) ===
      "https://api.nuget.org/v3/registration3/serilog/index.json"
    ) {
      return {
        body: {
          items: [
            {
              lower: "3.0.1",
              upper: "3.0.1",
              items: [
                {
                  catalogEntry: {
                    version: "3.0.1",
                    description: "Simple .NET logging",
                    licenseExpression: "Apache-2.0",
                  },
                },
              ],
            },
          ],
        },
      };
    }
    throw new Error(`unexpected NuGet request: ${url}`);
  });
  const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
  const { resetBatchFetchAvailability } = await import(
    "../inventory/fetchBatch.js"
  );
  process.env.CDXGEN_RS_DISABLE = "fetch";
  resetBatchFetchAvailability();
  try {
    const { getNugetMetadata: mockedGetNugetMetadata } = await esmock(
      "./utils.js",
      {},
      {
        "../core/httpClient.js": {
          createHttpClient: sinon.stub().returns({ get: agentGet }),
        },
      },
    );
    const { pkgList } = await mockedGetNugetMetadata(
      [
        {
          group: "",
          name: "Serilog",
          version: "3.0.1",
          "bom-ref": "pkg:nuget/Serilog@3.0.1",
        },
      ],
      [],
    );
    assert.strictEqual(pkgList.length, 1);
    assert.strictEqual(pkgList[0].description, "Simple .NET logging");
    assert.strictEqual(pkgList[0].license, "Apache-2.0");
  } finally {
    if (previousRsDisable === undefined) {
      delete process.env.CDXGEN_RS_DISABLE;
    } else {
      process.env.CDXGEN_RS_DISABLE = previousRsDisable;
    }
    if (previousNugetPackages === undefined) {
      delete process.env.NUGET_PACKAGES;
    } else {
      process.env.NUGET_PACKAGES = previousNugetPackages;
    }
    resetBatchFetchAvailability();
  }
}, 240000);

it("parsePomMetadata", async () => {
  const deps = parsePom("./test/pom.xml");
  const data = await getMvnMetadata(deps.dependencies);
  assert.deepStrictEqual(data.length, deps.dependencies.length);
});

it("parse wheel metadata", () => {
  let deps = parseBdistMetadata("./test/data/METADATA");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0], {
    name: "yamllint",
    version: "1.26.1",
    description: "A linter for YAML files.",
    author: "Adrien Vergé",
    licenses: [
      {
        license: {
          name: "GPLv3",
        },
      },
    ],
    externalReferences: [
      {
        type: "website",
        url: "https://github.com/adrienverge/yamllint",
      },
      {
        type: "documentation",
        url: "https://yamllint.readthedocs.io",
        comment: "Documentation",
      },
      {
        type: "website",
        url: "https://pypi.org/project/yamllint/#files",
        comment: "Download",
      },
      {
        type: "issue-tracker",
        url: "https://github.com/adrienverge/yamllint/issues",
        comment: "Bug Tracker",
      },
      {
        type: "vcs",
        url: "https://github.com/adrienverge/yamllint",
        comment: "Source Code",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/METADATA",
      },
      {
        name: "cdx:python:requires_python",
        value: ">=3.5.*",
      },
    ],
    homepage: {
      url: "https://github.com/adrienverge/yamllint",
    },
    publisher: "Adrien Vergé",
    repository: {
      url: "https://github.com/adrienverge/yamllint",
    },
    keywords: ["yaml", "lint", "linter", "syntax", "checker"],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/METADATA",
          },
        ],
      },
    },
    purl: "pkg:pypi/yamllint@1.26.1",
    "bom-ref": "pkg:pypi/yamllint@1.26.1",
  });
  deps = parseBdistMetadata("./test/data/dist-info/METADATA1");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0], {
    name: "pytest",
    version: "9.0.2",
    description: "pytest: simple powerful testing with Python",
    author:
      "Holger Krekel, Bruno Oliveira, Ronny Pfannschmidt, Floris Bruynooghe, Brianna Laugher, Florian Bruhin, Others (See AUTHORS)",
    licenses: [
      {
        expression: "MIT",
      },
    ],
    externalReferences: [
      {
        type: "release-notes",
        url: "https://docs.pytest.org/en/stable/changelog.html",
        comment: "Changelog",
      },
      {
        type: "website",
        url: "https://docs.pytest.org/en/stable/contact.html",
        comment: "Contact",
      },
      {
        type: "other",
        url: "https://docs.pytest.org/en/stable/sponsor.html",
        comment: "Funding",
      },
      {
        type: "website",
        url: "https://docs.pytest.org/en/latest/",
        comment: "Homepage",
      },
      {
        type: "vcs",
        url: "https://github.com/pytest-dev/pytest",
        comment: "Source",
      },
      {
        type: "issue-tracker",
        url: "https://github.com/pytest-dev/pytest/issues",
        comment: "Tracker",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/dist-info/METADATA1",
      },
      {
        name: "cdx:python:requires_python",
        value: ">=3.10",
      },
    ],
    publisher:
      "Holger Krekel, Bruno Oliveira, Ronny Pfannschmidt, Floris Bruynooghe, Brianna Laugher, Florian Bruhin, Others (See AUTHORS)",
    repository: {
      url: "https://github.com/pytest-dev/pytest",
    },
    keywords: ["test", "unittest"],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/dist-info/METADATA1",
          },
        ],
      },
    },
    purl: "pkg:pypi/pytest@9.0.2",
    "bom-ref": "pkg:pypi/pytest@9.0.2",
  });
  deps = parseBdistMetadata("./test/data/dist-info/METADATA2");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0], {
    name: "orjson",
    version: "3.11.7",
    description:
      "Fast, correct Python JSON library supporting dataclasses, datetimes, and numpy",
    author: "",
    licenses: [
      {
        expression: "MPL-2.0 AND (Apache-2.0 OR MIT)",
      },
    ],
    externalReferences: [
      {
        type: "release-notes",
        url: "https://github.com/ijl/orjson/blob/master/CHANGELOG.md",
        comment: "changelog",
      },
      {
        type: "documentation",
        url: "https://github.com/ijl/orjson",
        comment: "documentation",
      },
      {
        type: "vcs",
        url: "https://github.com/ijl/orjson",
        comment: "source",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/dist-info/METADATA2",
      },
      {
        name: "cdx:python:requires_python",
        value: ">=3.10",
      },
    ],
    repository: {
      url: "https://github.com/ijl/orjson",
    },
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/dist-info/METADATA2",
          },
        ],
      },
    },
    purl: "pkg:pypi/orjson@3.11.7",
    "bom-ref": "pkg:pypi/orjson@3.11.7",
  });
  deps = parseBdistMetadata("./test/data/dist-info/METADATA3");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0], {
    name: "dnspython",
    version: "2.8.0",
    description: "DNS toolkit",
    author: "",
    licenses: [
      {
        license: {
          name: "ISC",
        },
      },
    ],
    externalReferences: [
      {
        type: "website",
        url: "https://www.dnspython.org",
        comment: "homepage",
      },
      {
        type: "vcs",
        url: "https://github.com/rthalley/dnspython.git",
        comment: "repository",
      },
      {
        type: "documentation",
        url: "https://dnspython.readthedocs.io/en/stable/",
        comment: "documentation",
      },
      {
        type: "issue-tracker",
        url: "https://github.com/rthalley/dnspython/issues",
        comment: "issues",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/dist-info/METADATA3",
      },
      {
        name: "cdx:python:requires_python",
        value: ">=3.10",
      },
    ],
    repository: {
      url: "https://github.com/rthalley/dnspython.git",
    },
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/dist-info/METADATA3",
          },
        ],
      },
    },
    purl: "pkg:pypi/dnspython@2.8.0",
    "bom-ref": "pkg:pypi/dnspython@2.8.0",
  });
  deps = parseBdistMetadata("./test/data/mercurial-5.5.2-py3.8.egg-info");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0], {
    name: "mercurial",
    version: "5.5.2",
    description:
      "Fast scalable distributed SCM (revision control, version control) system",
    author: "Matt Mackall and many others",
    licenses: [
      {
        license: {
          name: "GNU GPLv2 or any later version",
        },
      },
    ],
    externalReferences: [
      {
        type: "website",
        url: "https://mercurial-scm.org/",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/mercurial-5.5.2-py3.8.egg-info",
      },
    ],
    homepage: {
      url: "https://mercurial-scm.org/",
    },
    publisher: "Matt Mackall and many others",
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/mercurial-5.5.2-py3.8.egg-info",
          },
        ],
      },
    },
    purl: "pkg:pypi/mercurial@5.5.2",
    "bom-ref": "pkg:pypi/mercurial@5.5.2",
  });
});

it("parse wheel", async () => {
  const metadata = await readZipEntry(
    "./test/data/appthreat_depscan-2.0.2-py3-none-any.whl",
    "METADATA",
  );
  assert.ok(metadata);
  const parsed = parseBdistMetadata(undefined, metadata);
  assert.deepStrictEqual(parsed[0], {
    name: "appthreat-depscan",
    version: "2.0.2",
    description:
      "Fully open-source security audit for project dependencies based on known vulnerabilities and advisories.",
    author: "Team AppThreat",
    licenses: [],
    externalReferences: [
      {
        type: "website",
        url: "https://github.com/appthreat/dep-scan",
      },
    ],
    properties: [
      {
        name: "cdx:python:requires_python",
        value: ">=3.8",
      },
    ],
    homepage: {
      url: "https://github.com/appthreat/dep-scan",
    },
    publisher: "Team AppThreat",
    purl: "pkg:pypi/appthreat-depscan@2.0.2",
    "bom-ref": "pkg:pypi/appthreat-depscan@2.0.2",
  });
});

it("parse wheel metadata does not keep the METADATA text in memory", () => {
  // A value cut out with substring() is a view into the text it came from.
  // The components of 16 distributions must not hold on to their 16 long
  // descriptions of 4 MiB each.
  setFlagsFromString("--expose-gc");
  const collectGarbage = runInNewContext("gc");
  const longDescription = "a".repeat(4 * 1024 * 1024);
  const pkgList = [];
  collectGarbage();
  const heapBefore = process.memoryUsage().heapUsed;
  for (let i = 0; i < 16; i++) {
    pkgList.push(
      parseBdistMetadata(
        undefined,
        `Name: sample-package-${i}\nVersion: 1.0.0.dev20260101\nSummary: A summary of package ${i}\n\n${longDescription}`,
      )[0],
    );
  }
  collectGarbage();
  const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
  assert.deepStrictEqual(pkgList[15].name, "sample-package-15");
  assert.deepStrictEqual(pkgList[15].version, "1.0.0.dev20260101");
  assert.deepStrictEqual(pkgList[15].description, "A summary of package 15");
  assert.ok(
    heapGrowth < 16 * 1024 * 1024,
    `heap growth of ${heapGrowth} bytes is under 16 MiB for 64 MiB of METADATA text`,
  );
});

it("parse wheel metadata ignores a header value of thousands of characters", () => {
  const [pkg] = parseBdistMetadata(
    undefined,
    `Name: sample\nVersion: 1.0.0\nSummary: ${"s".repeat(100000)}\nAuthor: Someone\n`,
  );
  assert.strictEqual(pkg.name, "sample");
  assert.strictEqual(pkg.description, "");
  assert.strictEqual(pkg.author, "Someone");
});

it("parse wheel metadata names the license a long License header holds", () => {
  const bsd = [
    "Copyright (c) 2020, Example Corp. All rights reserved.",
    "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:",
    "1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.",
    "2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.",
    "3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.",
    'THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.',
  ].join(" ");
  const metadataWith = (license) =>
    `Name: sample\nVersion: 1.0.0\nLicense: ${license}\nAuthor: Someone\n`;
  // The text is longer than the 8192 characters other headers may have, and
  // the licence is named before that.
  const longBsd = `${bsd} ${"Third party notices. ".repeat(1500)}`;
  assert.ok(longBsd.length > 8192 && longBsd.length < 65536);
  const [pkg] = parseBdistMetadata(undefined, metadataWith(longBsd));
  assert.deepStrictEqual(pkg.licenses, [{ license: { id: "BSD-3-Clause" } }]);
  assert.strictEqual(pkg.author, "Someone");
  // A licence name past the limit is still read from its first characters
  const [capped] = parseBdistMetadata(
    undefined,
    metadataWith(`${bsd} ${"x".repeat(100000)}`),
  );
  assert.deepStrictEqual(capped.licenses, [
    { license: { id: "BSD-3-Clause" } },
  ]);
  // Text that names no licence is kept as a name, cut at 8192 characters
  const [unknown] = parseBdistMetadata(
    undefined,
    metadataWith(`Internal use only ${"z".repeat(20000)}`),
  );
  assert.strictEqual(unknown.licenses[0].license.name.length, 8192);
  // Other headers keep the 8192 limit
  const [summary] = parseBdistMetadata(
    undefined,
    `Name: sample\nVersion: 1.0.0\nSummary: ${"s".repeat(9000)}\n`,
  );
  assert.strictEqual(summary.description, "");
});

it("parse wheel metadata PEP 639 license expressions", () => {
  // The valid License-Expression wins over the older License field and the
  // license classifiers, whichever header order the wheel uses.
  let deps = parseBdistMetadata("./test/data/dist-info/METADATA4");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0].licenses, [
    {
      expression: "MIT OR Apache-2.0",
    },
  ]);
  assert.deepStrictEqual(deps[0].purl, "pkg:pypi/samplepkg@2.4.0");
  // A LicenseRef- document reference stays an expression and is not turned
  // into a license id.
  deps = parseBdistMetadata("./test/data/dist-info/METADATA5");
  assert.deepStrictEqual(deps[0].licenses, [
    {
      expression: "LicenseRef-internal-1.0",
    },
  ]);
  // An invalid expression falls back to the free-text License field.
  deps = parseBdistMetadata("./test/data/dist-info/METADATA6");
  assert.deepStrictEqual(deps[0].licenses, [
    {
      license: {
        name: "BSD-3-Clause",
      },
    },
  ]);
});

it("pypi version solver tests", () => {
  const versionsList = [
    "1.0.0",
    "1.0.1",
    "1.1.0",
    "1.2.0.dev1+hg.5.b11e5e6f0b0b",
    "2.0.3",
    "2.0b1",
    "3.0.12-alpha.13",
    "3.0.12-alpha.12",
    "3.0.12-alpha.14",
    "4.0.0",
  ];
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "<4"),
    "3.0.12-alpha.14",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, ">1.0.0 <3.0.0"),
    "2.0.3",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "== 1.0.1"),
    "1.0.1",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "~= 1.0.1"),
    "1.0.1",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, ">= 2.0.1, == 2.8.*"),
    null,
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(
      ["2.0.0", "2.0.1", "2.4.0", "2.8.4", "2.9.0", "3.0.1"],
      ">= 2.0.1, == 2.8.*",
    ),
    "2.8.4",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "== 1.1.0; python_version < '3.8'"),
    "1.1.0",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "<3.6,>1.9,!=1.9.6,<4.0a0"),
    "3.0.12-alpha.14",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, ">=1.4.2,<2.2,!=1.5.*,!=1.6.*"),
    "2.0.3",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, ">=1.21.1,<3"),
    "2.0.3",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "<1.0.1 || >=2.0.3,<3"),
    "2.0.3",
  );
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, "@ main"),
    null,
  );
  // Environment markers are not part of the specifiers
  assert.deepStrictEqual(
    guessPypiMatchingVersion(
      versionsList,
      `<4; ${Array(100).fill("python_version != '2.7'").join(" and ")}`,
    ),
    "3.0.12-alpha.14",
  );
  // Specifiers no genuine requirement reaches are not solved
  assert.deepStrictEqual(
    guessPypiMatchingVersion(versionsList, Array(400).fill("<4").join(",")),
    null,
  );
});

it("records a jar with unreadable coordinates as a file component", async () => {
  const { extractJarArchive } = await import("./ecosystems.js");
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { execFileSync } = await import("node:child_process");

  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-unresolved-"));
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-extract-"));
  try {
    // A jar with classes but no pom.properties and a name carrying no version
    // has no readable Maven coordinates.
    const classDir = join(workDir, "com", "example");
    execFileSync("mkdir", ["-p", classDir]);
    writeFileSync(join(classDir, "A.class"), "not really bytecode");
    const jarPath = join(workDir, "mystery.jar");
    try {
      execFileSync("jar", ["cf", jarPath, "-C", workDir, "com"]);
    } catch {
      // No JDK on this machine; the behaviour is covered by the repotests.
      return;
    }

    const pkgList = await extractJarArchive(jarPath, tempDir);
    assert.strictEqual(pkgList.length, 1);
    const [component] = pkgList;
    assert.strictEqual(component.type, "file");
    assert.strictEqual(component.name, "mystery.jar");
    // Identity is asserted at zero confidence: the file is known, the package
    // it contains is not.
    assert.strictEqual(component.evidence.identity[0].confidence, 0);
    assert.strictEqual(
      component.evidence.identity[0].methods[0].technique,
      "filename",
    );
    assert.strictEqual(component.evidence.identity[0].concludedValue, jarPath);
    assert.deepStrictEqual(
      component.hashes.map((h) => h.alg),
      ["MD5", "SHA-1", "SHA-256"],
    );
    for (const hash of component.hashes) {
      assert.match(hash.content, /^[0-9a-f]{32,64}$/);
    }
    assert.ok(
      component.properties.some(
        (p) => p.name === "internal:SrcFile" && p.value === jarPath,
      ),
    );
    // The purl carries no path: the extraction directory is temporary, so a
    // location in the purl would differ between runs over the same input.
    assert.strictEqual(component.purl, "pkg:generic/mystery.jar");
  } finally {
    rmSync(workDir, { force: true, recursive: true });
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("extractJarArchive leaves the scanned directory untouched and reads a sibling POM", async () => {
  const { extractJarArchive } = await import("./ecosystems.js");
  const {
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    rmSync,
    writeFileSync,
  } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { execFileSync } = await import("node:child_process");

  const buildDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-build-"));
  const scanDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-scan-"));
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-extract-"));
  try {
    mkdirSync(join(buildDir, "com", "example"), { recursive: true });
    writeFileSync(join(buildDir, "com", "example", "Foo.class"), "x");
    const jarPath = join(scanDir, "foo-1.2.jar");
    try {
      execFileSync("jar", ["cf", jarPath, "-C", buildDir, "com"]);
    } catch {
      // No JDK on this machine; the behaviour is covered by the repotests.
      return;
    }
    // The layout that used to make cdxgen extract the jar into the scanned
    // directory and then delete that directory's META-INF.
    writeFileSync(
      join(scanDir, "foo-1.2.pom"),
      "<project><groupId>com.example</groupId><artifactId>foo</artifactId><version>1.2</version></project>",
    );
    mkdirSync(join(scanDir, "META-INF"));
    writeFileSync(
      join(scanDir, "META-INF", "MANIFEST.MF"),
      "Manifest-Version: 1.0\n",
    );
    writeFileSync(join(scanDir, "META-INF", "keep-me.txt"), "user data");

    const pkgList = await extractJarArchive(jarPath, tempDir);

    assert.strictEqual(
      readFileSync(join(scanDir, "META-INF", "keep-me.txt"), "utf-8"),
      "user data",
    );
    assert.ok(
      !existsSync(join(scanDir, "com")),
      "nothing is extracted next to the jar",
    );
    assert.deepStrictEqual(
      pkgList.map((p) => p.purl),
      ["pkg:maven/com.example/foo@1.2?type=jar"],
    );
  } finally {
    rmSync(buildDir, { force: true, recursive: true });
    rmSync(scanDir, { force: true, recursive: true });
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("extractJarArchive reads each jar in a war from its own descriptor", async () => {
  const { extractJarArchive } = await import("./ecosystems.js");
  const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = await import(
    "node:fs"
  );
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { execFileSync } = await import("node:child_process");

  const buildDir = mkdtempSync(join(tmpdir(), "cdxgen-war-build-"));
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-war-extract-"));
  try {
    const libDir = join(buildDir, "lib");
    mkdirSync(join(libDir, "META-INF", "maven", "org.lib", "libby"), {
      recursive: true,
    });
    writeFileSync(
      join(libDir, "META-INF", "maven", "org.lib", "libby", "pom.properties"),
      "groupId=org.lib\nartifactId=libby\nversion=2.0\n",
    );
    const warDir = join(buildDir, "war");
    // The war's own descriptor sorts first, which is what made the first
    // nested jar take the war's coordinates when both shared one directory.
    mkdirSync(join(warDir, "META-INF", "maven", "aaa.app", "webapp"), {
      recursive: true,
    });
    writeFileSync(
      join(warDir, "META-INF", "maven", "aaa.app", "webapp", "pom.properties"),
      "groupId=aaa.app\nartifactId=webapp\nversion=1.0\n",
    );
    mkdirSync(join(warDir, "WEB-INF", "lib"), { recursive: true });
    const warPath = join(buildDir, "app.war");
    try {
      execFileSync("jar", [
        "cf",
        join(warDir, "WEB-INF", "lib", "libby-2.0.jar"),
        "-C",
        libDir,
        "META-INF",
      ]);
      execFileSync("jar", ["cf", warPath, "-C", warDir, "."]);
    } catch {
      return;
    }

    const pkgList = await extractJarArchive(warPath, tempDir);

    assert.deepStrictEqual(
      pkgList.map((p) => p.purl),
      [
        "pkg:maven/org.lib/libby@2.0?type=jar",
        "pkg:maven/aaa.app/webapp@1.0?type=war",
      ],
    );
  } finally {
    rmSync(buildDir, { force: true, recursive: true });
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("sbt components join jar namespaces through the coordinate key", async () => {
  const jarNSMapping = {
    "pkg:maven/com.github.jwt-scala/jwt-core_3@11.0.4?type=jar": {
      jarFile: "test/data/jwt-core_3-11.0.4.jar",
      namespaces: ["jwt.core", "jwt.model"],
    },
    "pkg:maven/com.lihaoyi/upickle_sjs1_3@4.4.3?type=jar": {
      namespaces: ["upickle.implicits"],
    },
    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1?type=jar": {
      namespaces: ["org.bouncycastle.jcajce.provider"],
    },
  };
  const data = await getMvnMetadata(
    [
      {
        group: "com.github.jwt-scala",
        name: "jwt-core",
        version: "11.0.4",
        purl: "pkg:maven/com.github.jwt-scala/jwt-core@11.0.4?repository_url=https:%2F%2Frepo1.maven.org%2Fmaven2&type=jar",
      },
      {
        group: "com.lihaoyi",
        name: "upickle_sjs1",
        version: "4.4.3",
        purl: "pkg:maven/com.lihaoyi/upickle_sjs1@4.4.3?repository_url=https:%2F%2Frepo1.maven.org%2Fmaven2&type=jar",
      },
      {
        group: "com.lihaoyi",
        name: "upickle",
        version: "4.4.3",
        purl: "pkg:maven/com.lihaoyi/upickle@4.4.3?repository_url=https:%2F%2Frepo1.maven.org%2Fmaven2&type=jar",
      },
      {
        group: "org.bouncycastle",
        name: "bcprov-jdk18on",
        version: "1.78.1",
        purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1?type=jar",
      },
    ],
    jarNSMapping,
  );
  const namespacesOf = (comp) =>
    comp.properties?.find((p) => p.name === "internal:Namespaces")?.value;
  // The sbt purl of jwt-core matches the POM coordinates of jwt-core_3
  assert.strictEqual(namespacesOf(data[0]), "jwt.core\njwt.model");
  assert.strictEqual(
    data[0].evidence.identity.methods[0].value,
    "test/data/jwt-core_3-11.0.4.jar",
  );
  // The Scala.js component joins its own jar and never the plain one
  assert.strictEqual(namespacesOf(data[1]), "upickle.implicits");
  assert.strictEqual(namespacesOf(data[2]), undefined);
  // Exact purl matches keep working
  assert.strictEqual(namespacesOf(data[3]), "org.bouncycastle.jcajce.provider");
});

it("the namespace join picks the jar of the component's Scala version", async () => {
  const hash = (content) => [{ alg: "SHA-256", content }];
  const jarNSMapping = {
    "pkg:maven/com.lihaoyi/os-lib_2.13@0.11.4?type=jar": {
      jarFile: "os-lib_2.13-0.11.4.jar",
      hashes: hash("a".repeat(64)),
      namespaces: ["os.Path"],
    },
    "pkg:maven/com.lihaoyi/os-lib_3@0.11.4?type=jar": {
      jarFile: "os-lib_3-0.11.4.jar",
      hashes: hash("b".repeat(64)),
      namespaces: ["os.Path"],
    },
  };
  const component = (compilerVersion) => ({
    group: "com.lihaoyi",
    name: "os-lib",
    version: "0.11.4",
    purl: "pkg:maven/com.lihaoyi/os-lib@0.11.4?repository_url=https:%2F%2Frepo1.maven.org%2Fmaven2&type=jar",
    properties: compilerVersion
      ? [{ name: "cdx:scala:compilerVersion", value: compilerVersion }]
      : [],
  });
  const [scala3, scala213, unknown] = await getMvnMetadata(
    [component("3"), component("2.13"), component(undefined)],
    jarNSMapping,
  );
  assert.strictEqual(scala3.hashes[0].content, "b".repeat(64));
  assert.strictEqual(
    scala3.evidence.identity.methods[0].value,
    "os-lib_3-0.11.4.jar",
  );
  assert.strictEqual(scala213.hashes[0].content, "a".repeat(64));
  // Without a Scala version the jar cannot be told apart: namespaces only
  assert.ok(!unknown.hashes?.length);
  assert.strictEqual(unknown.evidence, undefined);
  assert.ok(
    unknown.properties.some(
      (p) => p.name === "internal:Namespaces" && p.value === "os.Path",
    ),
  );
  // The key drops qualifiers and binary suffixes, and the scanned project
  // spells both at will. A jar speaks for the first such purl and no other.
  const spelling = (name, qualifiers) => ({
    group: "com.lihaoyi",
    name,
    version: "0.11.4",
    purl: `pkg:maven/com.lihaoyi/${name}@0.11.4?${qualifiers}`,
    properties: [{ name: "cdx:scala:compilerVersion", value: "3" }],
  });
  const [first, ...others] = await getMvnMetadata(
    [
      spelling("os-lib", "classifier=c1&type=jar"),
      spelling("os-lib", "classifier=c2&type=jar"),
      spelling("os-lib", "type=pom"),
      spelling("os-lib_2.12", "type=jar"),
      spelling("os-lib_2.11", "type=jar"),
    ],
    jarNSMapping,
  );
  const hasNamespaces = (comp) =>
    comp.properties.some((p) => p.name === "internal:Namespaces");
  assert.ok(hasNamespaces(first));
  assert.strictEqual(first.hashes[0].content, "b".repeat(64));
  for (const other of others) {
    assert.ok(!hasNamespaces(other), other.purl);
    // A jar in this machine's own caches may add hashes of its own.
    assert.ok(
      !other.hashes?.some((h) => h.content === "b".repeat(64)),
      other.purl,
    );
    assert.strictEqual(other.evidence, undefined, other.purl);
  }
});

it("getNpmMetadata reads legacy registry licenses and keeps a license the registry lacks", async () => {
  // Issue 4466 with FETCH_LICENSE: the registry serves fuzzy 0.1.3 with the
  // legacy `licenses` array and no `license`, and used to send the lookup on
  // to the repository's license, replacing whatever the package already had.
  const registryDocuments = {
    "https://registry.npmjs.org/fuzzy": {
      name: "fuzzy",
      repository: { url: "git://github.com/mattyork/fuzzy.git" },
      versions: {
        "0.1.3": {
          licenses: [
            {
              type: "MIT",
              url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
            },
          ],
        },
      },
    },
    // A registry document that declares no license in any form.
    "https://registry.npmjs.org/bare": {
      name: "bare",
      repository: { url: "git+https://github.com/acme/bare.git" },
      versions: { "1.0.0": {} },
    },
  };
  const requested = [];
  const agentGetStub = sinon.stub().callsFake(async (url) => {
    requested.push(String(url));
    if (registryDocuments[url]) {
      return { body: registryDocuments[url] };
    }
    // A repository license that must not replace a declared one.
    return {
      body: {
        html_url: String(url),
        license: { name: "Apache License 2.0", spdx_id: "Apache-2.0" },
      },
    };
  });
  // Keep the prefetch on the JS pool, which goes through the stub; the cdxrs
  // subprocess would reach the real registry.
  const previousRsDisable = process.env.CDXGEN_RS_DISABLE;
  const { resetBatchFetchAvailability } = await import(
    "../inventory/fetchBatch.js"
  );
  process.env.CDXGEN_RS_DISABLE = "fetch";
  resetBatchFetchAvailability();
  let pkgList;
  try {
    // Mocked through ./utils.js like the other tests here: a second root for
    // the same module tree breaks their concurrently loaded mocks.
    const { getNpmMetadata } = await esmock(
      "./utils.js",
      {},
      {
        "../core/httpClient.js": {
          createHttpClient: sinon.stub().returns({ get: agentGetStub }),
        },
      },
    );
    pkgList = await getNpmMetadata([
      { group: "", name: "fuzzy", version: "0.1.3" },
      { group: "", name: "bare", version: "1.0.0", license: "BSD-3-Clause" },
    ]);
  } finally {
    resetBatchFetchAvailability();
    if (previousRsDisable === undefined) {
      delete process.env.CDXGEN_RS_DISABLE;
    } else {
      process.env.CDXGEN_RS_DISABLE = previousRsDisable;
    }
  }
  const byName = Object.fromEntries(pkgList.map((p) => [p.name, p]));
  assert.deepStrictEqual(byName.fuzzy.license, {
    type: "MIT",
    url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
  });
  assert.strictEqual(byName.bare.license, "BSD-3-Clause");
  // Neither package needed its repository's license.
  assert.deepStrictEqual(
    requested.filter((url) => url.startsWith("https://api.github.com/")),
    [],
  );
});

it("mergeExternalReferences keeps lock file hashes whichever sighting comes first", () => {
  const reference = {
    type: "distribution",
    url: "https://example.com/a.whl",
    comment: "a.whl",
  };
  const hashed = {
    ...reference,
    hashes: [{ alg: "SHA-256", content: "a".repeat(64) }],
  };
  for (const [first, second] of [
    [reference, hashed],
    [hashed, reference],
  ]) {
    const component = { externalReferences: [first] };
    mergeExternalReferences(component, [second]);
    assert.deepStrictEqual(component.externalReferences, [hashed]);
  }
});
