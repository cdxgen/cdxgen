/**
 * The pre-flight checks of package tools, one module per family.
 *
 * The entry modules (cdxgen, evinse and cdx-audit) import this file, which
 * imports every family module for its side effect. A family module registers
 * its checks when it loads:
 *
 *     import {
 *       PACKAGE_TOOL_FAMILIES,
 *       registerPreflight,
 *     } from "../../core/packageTools.js";
 *
 *     registerPreflight(PACKAGE_TOOL_FAMILIES.go, ({ toolArgs, cwd, policy }) =>
 *       ({ verdict: "made-safe" }));
 *
 * and is added here as `import "./go.js";`. A tool with no registered check is
 * treated as unsafe, so it is skipped unless the policy is `metadata-only`.
 * `registerPreflight` in `lib/core/packageTools.js` describes what a check is
 * given and returns.
 */
import "./gradle.js";
import "./js.js";
import "./jvmOther.js";
import "./maven.js";
import "./python.js";
import "./cargo.js";
import "./cocoapods.js";
import "./containers.js";
import "./dotnet.js";
import "./go.js";
import "./other.js";
import "./php.js";
import "./ruby.js";
import "./swift.js";
//# sourceMappingURL=index.d.ts.map