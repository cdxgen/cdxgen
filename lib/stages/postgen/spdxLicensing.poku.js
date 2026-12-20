import { Buffer } from "node:buffer";

import { assert, describe, it } from "poku";

import {
  createSpdxLicenseMapper,
  SPDX_HAS_CONCLUDED_LICENSE,
  SPDX_HAS_DECLARED_LICENSE,
  toSpdxLicenseExpression,
} from "./spdxLicensing.js";

const createMapper = () => {
  let counter = 0;
  return createSpdxLicenseMapper("urn:test#CreationInfo", (prefix, key) => {
    counter += 1;
    return `urn:test#${prefix}-${counter}-${key}`;
  });
};

const expressionsOf = (mapper, ids) =>
  ids.map(
    (id) =>
      mapper.elements.find((element) => element.spdxId === id)
        .simplelicensing_licenseExpression,
  );

describe("toSpdxLicenseExpression()", () => {
  it("keeps valid SPDX license expressions, in the SPDX License List case", () => {
    const valid = new Map([
      ["MIT", "MIT"],
      ["  MIT  ", "MIT"],
      ["(MIT OR Apache-2.0)", "MIT OR Apache-2.0"],
      ["mit or apache-2.0", "MIT OR Apache-2.0"],
      ["GPL-2.0+", "GPL-2.0+"],
      ["Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"],
      ["MIT WITH AdditionRef-acme", "MIT WITH AdditionRef-acme"],
      [
        "MIT AND (Apache-2.0 OR BSD-3-Clause)",
        "MIT AND (Apache-2.0 OR BSD-3-Clause)",
      ],
      ["LicenseRef-Acme-Internal OR MIT", "LicenseRef-Acme-Internal OR MIT"],
      ["DocumentRef-other:LicenseRef-x", "DocumentRef-other:LicenseRef-x"],
    ]);
    for (const [input, expected] of valid) {
      assert.strictEqual(toSpdxLicenseExpression(input), expected, input);
    }
  });

  it("rejects values that are not SPDX license expressions", () => {
    for (const input of [
      "MIT/X11",
      "MIT,Apache-2.0",
      "BSD License",
      "SEE LICENSE IN LICENSE.txt",
      // The grammar takes "AND" and "and", not "And".
      "MIT And Apache-2.0",
      "(MIT",
      "MIT OR",
      // A license database key that is not on the SPDX License List.
      "scsl-3.0",
      "Not-A-Listed-Id-1.0",
      "MIT WITH Not-An-Exception",
      // The grammar has no "+" for a license reference.
      "LicenseRef-x+",
      "NOASSERTION",
      "",
      undefined,
    ]) {
      assert.strictEqual(toSpdxLicenseExpression(input), undefined, input);
    }
  });
});

describe("createSpdxLicenseMapper()", () => {
  it("relates concluded licenses with hasConcludedLicense and the rest with hasDeclaredLicense", () => {
    const mapper = createMapper();
    const mapped = mapper.mapLicenses({
      licenses: [
        { license: { id: "Apache-2.0", acknowledgement: "declared" } },
        { license: { id: "MIT", acknowledgement: "concluded" } },
        { license: { id: "ISC" } },
      ],
    });
    assert.deepStrictEqual(
      [...mapped.keys()],
      [SPDX_HAS_DECLARED_LICENSE, SPDX_HAS_CONCLUDED_LICENSE],
    );
    assert.deepStrictEqual(
      expressionsOf(mapper, mapped.get(SPDX_HAS_DECLARED_LICENSE)),
      ["Apache-2.0", "ISC"],
    );
    assert.deepStrictEqual(
      expressionsOf(mapper, mapped.get(SPDX_HAS_CONCLUDED_LICENSE)),
      ["MIT"],
    );
  });

  it("turns names, unlisted ids and invalid expressions into LicenseRef- references", () => {
    const mapper = createMapper();
    const expressionOf = (licenses) =>
      expressionsOf(
        mapper,
        mapper.mapLicenses({ licenses }).get(SPDX_HAS_DECLARED_LICENSE),
      );
    assert.deepStrictEqual(expressionOf([{ license: { name: "MIT" } }]), [
      "LicenseRef-MIT",
    ]);
    assert.deepStrictEqual(
      expressionOf([{ license: { name: "BSD License" } }]),
      ["LicenseRef-BSD-License"],
    );
    assert.deepStrictEqual(
      expressionOf([{ license: { id: "Not-A-Listed-Id-1.0" } }]),
      ["LicenseRef-Not-A-Listed-Id-1.0"],
    );
    assert.deepStrictEqual(expressionOf([{ expression: "MIT/X11" }]), [
      "LicenseRef-MIT-X11",
    ]);
    assert.deepStrictEqual(
      expressionOf([{ license: { name: "LicenseRef-Acme-Internal" } }]),
      ["LicenseRef-Acme-Internal"],
    );
  });

  it("joins evidence licenses with the declared ones, without repetition", () => {
    const mapper = createMapper();
    const mapped = mapper.mapLicenses({
      licenses: [
        { license: { id: "BSD-2-Clause" } },
        { license: { id: "Ruby" } },
      ],
      evidence: {
        licenses: [
          { license: { id: "BSD-2-Clause" } },
          { license: { id: "MIT" } },
        ],
      },
    });
    assert.deepStrictEqual(
      expressionsOf(mapper, mapped.get(SPDX_HAS_DECLARED_LICENSE)),
      ["BSD-2-Clause", "Ruby", "MIT"],
    );
    assert.ok(!mapped.has(SPDX_HAS_CONCLUDED_LICENSE));
  });

  it("records the license text of a named license as SimpleLicensingText", () => {
    const mapper = createMapper();
    const mapped = mapper.mapLicenses({
      licenses: [
        {
          license: {
            name: "Acme EULA",
            text: {
              content: Buffer.from("Synthetic EULA text.").toString("base64"),
              contentType: "text/plain",
              encoding: "base64",
            },
          },
        },
      ],
    });
    const [expressionId] = mapped.get(SPDX_HAS_DECLARED_LICENSE);
    const expression = mapper.elements.find(
      (element) => element.spdxId === expressionId,
    );
    const text = mapper.elements.find(
      (element) => element.type === "simplelicensing_SimpleLicensingText",
    );
    assert.strictEqual(
      expression.simplelicensing_licenseExpression,
      "LicenseRef-Acme-EULA",
    );
    assert.deepStrictEqual(expression.simplelicensing_customIdToUri, [
      {
        type: "DictionaryEntry",
        key: "LicenseRef-Acme-EULA",
        value: text.spdxId,
      },
    ]);
    assert.strictEqual(text.name, "Acme EULA");
    assert.strictEqual(
      text.simplelicensing_licenseText,
      "Synthetic EULA text.",
    );
  });

  it("prefers the license text over the license URL", () => {
    const mapper = createMapper();
    const mapped = mapper.mapLicenses({
      licenses: [
        {
          license: {
            name: "Acme EULA",
            url: "https://acme.example/eula",
            text: {
              content: "Synthetic EULA text.",
              contentType: "text/plain",
            },
          },
        },
        {
          license: {
            name: "Acme Terms",
            url: "https://user:pass@acme.example/terms?sig=1#token=2",
          },
        },
      ],
    });
    const [withText, withUrl] = mapped
      .get(SPDX_HAS_DECLARED_LICENSE)
      .map((id) => mapper.elements.find((element) => element.spdxId === id));
    const text = mapper.elements.find(
      (element) => element.type === "simplelicensing_SimpleLicensingText",
    );
    assert.strictEqual(
      withText.simplelicensing_customIdToUri[0].value,
      text.spdxId,
    );
    assert.deepStrictEqual(withUrl.simplelicensing_customIdToUri, [
      {
        type: "DictionaryEntry",
        key: "LicenseRef-Acme-Terms",
        value: "https://acme.example/terms",
      },
    ]);
  });

  it("does not give a license name the reference of an input expression", () => {
    const mapper = createMapper();
    const components = [
      { licenses: [{ expression: "LicenseRef-Acme-Internal OR MIT" }] },
      { licenses: [{ license: { name: "Acme Internal" } }] },
    ];
    mapper.reserveLicenseRefs(components);
    const [named] = expressionsOf(
      mapper,
      mapper.mapLicenses(components[1]).get(SPDX_HAS_DECLARED_LICENSE),
    );
    assert.match(named, /^LicenseRef-Acme-Internal-[0-9a-f]{12}$/u);
  });

  it("shares one element per expression and skips NOASSERTION and NONE", () => {
    const mapper = createMapper();
    const first = mapper.mapLicenses({ licenses: [{ expression: "MIT" }] });
    const second = mapper.mapLicenses({
      licenses: [{ license: { id: "mit" } }, { expression: "NOASSERTION" }],
    });
    const none = mapper.mapLicenses({
      licenses: [{ license: { name: "NONE" } }],
    });
    assert.deepStrictEqual(
      first.get(SPDX_HAS_DECLARED_LICENSE),
      second.get(SPDX_HAS_DECLARED_LICENSE),
    );
    assert.strictEqual(none.size, 0);
    assert.strictEqual(mapper.elements.length, 1);
  });
});
