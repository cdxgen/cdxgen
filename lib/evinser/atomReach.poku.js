import { assert, describe, it } from "poku";

import { annotatedRoutes } from "./atomReach.js";
import { collectReachableFrames } from "./evinser.js";

const FILE = "src/main/java/demo/App.java";

const node = (label, method, line, code, tags = "", extra = {}) => ({
  label,
  parentFileName: FILE,
  parentClassName: "demo.App",
  parentMethodName: method,
  lineNumber: line,
  columnNumber: 1,
  code,
  tags,
  ...extra,
});

// Trimmed from the reachables slice atom writes for a Spring handler that
// hashes its password parameter in a helper method.
function reachables({ helperCall = "this.digest(password)" } = {}) {
  const source = node(
    "METHOD_PARAMETER_IN",
    "login",
    11,
    "String password",
    "framework-input, secret, pii",
    { name: "password" },
  );
  const digest = node(
    "CALL",
    "digest",
    17,
    "md.digest(value.getBytes())",
    "crypto, crypto-generate",
  );
  return [
    {
      flows: [
        source,
        node("IDENTIFIER", "login", 12, helperCall),
        node("METHOD_PARAMETER_IN", "digest", 15, "String value"),
        digest,
      ],
    },
    {
      flows: [
        node("LITERAL", "digest", 16, '"SHA-256"', "crypto-algorithm"),
        node(
          "CALL",
          "digest",
          16,
          'MessageDigest.getInstance("SHA-256")',
          "crypto",
        ),
        digest,
      ],
    },
  ];
}

const annotation = (name, resolvedMethod) => ({
  targetObj: { label: "ANNOTATION", name, resolvedMethod },
});

const usages = (classPrefix, types = 1) => ({
  userDefinedTypes: Array.from({ length: types }, () => ({ fileName: FILE })),
  objectSlices: [
    {
      fileName: FILE,
      fullName: "demo.App.login:byte[](java.lang.String)",
      usages: [annotation("PostMapping", '@PostMapping("/login")')],
    },
    ...(classPrefix
      ? [
          {
            fileName: FILE,
            fullName: "org.springframework.web.bind.annotation.RequestMapping",
            code: `@RequestMapping("${classPrefix}")`,
          },
        ]
      : []),
  ],
});

const reachValues = (component) =>
  component.properties
    .filter((p) => p.name !== "cdx:crypto:sourceType")
    .map((p) => p.value);

const ENTRY = { file: FILE, className: "demo.App", method: "login" };

describe("atom crypto reach", () => {
  it("states the call stack from a framework input to the crypto call", () => {
    const { cryptoComponents, cryptoEntryFunctions } = collectReachableFrames(
      "java",
      reachables(),
    );
    const [component] = cryptoComponents;
    assert.deepStrictEqual(
      component.evidence.callstack.frames.map((f) => [f.function, f.line]),
      [
        ["login", 12],
        ["digest", 17],
      ],
    );
    assert.deepStrictEqual(reachValues(component), [
      "atom-reachables",
      "function",
      "password",
    ]);
    assert.deepStrictEqual(cryptoEntryFunctions.get(component["bom-ref"]), [
      ENTRY,
    ]);
  });

  it("states no entry path when the data moves without a call", () => {
    const { cryptoComponents, cryptoEntryFunctions } = collectReachableFrames(
      "java",
      reachables({ helperCall: "this.field = password" }),
    );
    assert.strictEqual(cryptoEntryFunctions.size, 0);
    const [component] = cryptoComponents;
    assert.deepStrictEqual(reachValues(component), [
      "atom-reachables",
      "statement",
    ]);
    assert.ok(
      component.evidence.callstack.frames.every((f) => f.function === "digest"),
    );
  });

  it("names the annotated route, and none it cannot tell apart", () => {
    assert.deepStrictEqual(annotatedRoutes(usages())(ENTRY), ["POST /login"]);
    assert.deepStrictEqual(annotatedRoutes(usages("/api"))(ENTRY), [
      "POST /api/login",
    ]);
    assert.deepStrictEqual(annotatedRoutes(usages("/api", 2))(ENTRY), []);
    assert.deepStrictEqual(
      annotatedRoutes(usages())({ ...ENTRY, method: "digest" }),
      [],
    );
  });
});
