import { unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { getTmpDir, safeMkdtempSync } from "../core/fs.js";
import {
  findBannerPackages,
  MAX_MINJS_BYTES,
  readBannerVersion,
  readMinJsSource,
} from "./minjs.js";

const found = (source, fileName = "vendor.min.js") =>
  findBannerPackages(source, fileName).map(
    (pkg) => `${pkg.group ? `${pkg.group}/` : ""}${pkg.name}@${pkg.version}`,
  );

const check = (cases) => {
  for (const [source, expected, fileName] of cases) {
    assert.deepStrictEqual(found(source, fileName), expected, source);
  }
};

describe("findBannerPackages()", () => {
  it("reads every head comment style", () => {
    check([
      ["/*! foo v1.2.3 | MIT */\n!function(){}();", ["foo@1.2.3"]],
      ["/**\n * foo v1.2.3\n */", ["foo@1.2.3"]],
      ["/* foo 1.2.3,, @license MIT */", ["foo@1.2.3"]],
      ["// foo, 2.3.1, a note\n!x", ["foo@2.3.1"]],
      ["//     foo\n//     version 1.0\n", ["foo@1.0"]],
      ["\uFEFF/*!\r\n * foo v1.2.3\r\n */\r\n", ["foo@1.2.3"]],
      ["#!/usr/bin/env node\n'use strict';\n/*! foo 1.0.0 */", ["foo@1.0.0"]],
      ['"use strict";/*! foo 1.0.0 */', ["foo@1.0.0"]],
      ["!/*!\n * foo 1.0.0\n */function(){}", ["foo@1.0.0"]],
      ["/*! foo@1.2.3 */", ["foo@1.2.3"]],
      ["/** @license foo v1.2.3-beta.1\n */", ["foo@1.2.3-beta.1"]],
      ["/*! foo 1.2.3+build7: */", ["foo@1.2.3"]],
    ]);
  });

  it("takes the name from the words before the version", () => {
    check([
      ["/*! jQuery Migrate v1.4.1 | (c) OpenJS */", ["jquery-migrate@1.4.1"]],
      ["/*! Projekktor v1.2.37 - a player */", ["projekktor@1.2.37"]],
      ["/*! Foo - v1.2.3 - 2024-01-01 */", ["foo@1.2.3"]],
      ["/*! foo v 1.9.1 - 02-11-2019 */", ["foo@1.9.1"]],
      ["/*!\n * @scope/foo v2.11.8 - MIT\n */", ["@scope/foo@2.11.8"]],
      ["/*! # Some Kit - 2.5.0 */", ["some-kit@2.5.0"]],
    ]);
  });

  it("reads a version stated apart from the name", () => {
    check([
      ["/*!\n * foo\n * version : 2.0.6\n */", ["foo@2.0.6"]],
      [
        "/**\n * foo - A table thing (supports Bootstrap)\n *\n * @version v1.22.4\n */",
        ["foo@1.22.4"],
      ],
      [
        "/*!\n * Some Picker - a picker.\n * @package some-picker\n * @version v3.4.0\n */",
        ["some-picker@3.4.0"],
      ],
      ["/*! @name foo\n @version 1.0.0 */", ["foo@1.0.0"]],
      [
        "/** @license\n *\n * foo - PDF things\n * Version 2.5.1 Built on 2022-01-28\n */",
        ["foo@2.5.1"],
      ],
      // A later line may repeat the name the title already gives.
      [
        "/*!\n * https://example.org/foo\n * @license foo Copyright\n * by others\n * MIT License\n * foo: v0.35.4\n */",
        ["foo@0.35.4"],
      ],
    ]);
  });

  it("applies the alias table", () => {
    check([
      ["/*!\n * Vue.js v2.7.16\n */", ["vue@2.7.16"]],
      ["/*! DataTables 2.0.8 */", ["datatables.net@2.0.8"]],
      [
        "/*! jQuery Validation Plugin - v1.21.0 - 7/17/2024 */",
        ["jquery-validation@1.21.0"],
      ],
      [
        "/*!\n * jQuery Form Plugin\n * version: 4.6.1\n * Requires jQuery v1.7.2 or later\n */",
        ["jquery-form@4.6.1"],
      ],
      ["// https://d3js.org v7.9.0 Copyright", ["d3@7.9.0"]],
      ["// https://d3js.org/d3-array/ v2.12.1 Copyright", ["d3-array@2.12.1"]],
      ["// https://d3js.orgd3-array v2.12.1 Copyright", []],
      ["// https://d3js.org.example/d3-array v2.12.1 Copyright", []],
      ["/*! Lightbox v2.11.4 */", ["lightbox2@2.11.4"]],
      ["/*! Lightbox v5.0.0 */", []],
      ["/*!\n * typeahead.js 0.11.1\n */", ["typeahead.js@0.11.1"]],
      // The original stops at 0.11.1, and its fork keeps the banner.
      ["/*!\n * typeahead.js 1.3.3\n */", ["corejs-typeahead@1.3.3"]],
      ["/*! jQuery UI Accordion 1.13.3 */", ["jquery-ui@1.13.3"]],
      ["/*! jQuery UI Touch Punch 0.2.3 */", ["jquery-ui-touch-punch@0.2.3"]],
      // Angular 2 and later share one banner across many @angular packages.
      ["/** @license Angular v8.2.14 */", []],
    ]);
  });

  it("does not take the name of another library", () => {
    check([
      // The package ui-grid on npm is a placeholder of version 0.0.0.
      [
        "/*!\n * ui-grid - v4.10.0 - 2021-02-01\n * Copyright (c) 2021 ; License: MIT\n */",
        ["angular-ui-grid@4.10.0"],
      ],
      // Nothing tells which of the libraries called Portal this is.
      ["/* Portal v1.1.1 | (c) Someone */", []],
      // The major version tells the old package from its successor.
      ["/*! validate.js 0.13.1 */", ["validate.js@0.13.1"]],
      ["/* validate.js 2.0.1 */", ["validate-js@2.0.1"]],
    ]);
  });

  it("names a part of a library by that library", () => {
    check([
      [
        "/*! Buttons 4.1.4 for DataTables\n */",
        ["datatables.net-buttons@4.1.4"],
      ],
      ["/*! Gauges 1.2.3 for FooCharts\n */", []],
      ["/*! foo 1.2.3 for the browser */", ["foo@1.2.3"]],
    ]);
  });

  it("does not take a version for a name", () => {
    check([
      ["/** v2.14.0 | MIT Licensed */", []],
      ["/*!\n * Foo touch slider\n * v. 1.4.0 | https://example.com\n */", []],
    ]);
  });

  it("keeps the .js of a name only for packages that have it on npm", () => {
    check([
      [
        "// -- Sammy.js -- /sammy.js\n// http://sammyjs.org\n// Version: 0.7.6\n// Built: 2014-08-26 10:45:03 +0300\n(function(g,i){})",
        ["sammy@0.7.6"],
        "sammy-0.7.6.min.js",
      ],
      ["/*!\n * Chart.js v4.4.1\n */", ["chart.js@4.4.1"]],
      ["/*! decimal.js v10.4.3 */", ["decimal.js@10.4.3"]],
      ["/*! Backbone.js 1.4.0 */", ["backbone@1.4.0"]],
      ["/*! foo.js v1.2.3 */", []],
      ["/*! foo.js@1.2.3 */", []],
      ["/*! Some Kit.js v1.2.3 */", []],
    ]);
  });

  it("chooses among packages that share a banner", () => {
    check([
      [
        "/*\n AngularJS v1.8.3\n */",
        ["angular-route@1.8.3"],
        "angular-route.min.js",
      ],
      ["/*\n AngularJS v1.8.3\n */", ["angular@1.8.3"], "vendor.min.js"],
      [
        "/** @license React v16.14.0\n * react-dom.production.min.js\n */",
        ["react-dom@16.14.0"],
      ],
      [
        "/** @license React v0.20.2\n * scheduler.production.min.js\n */",
        ["scheduler@0.20.2"],
      ],
      ["/** @license React v0.1.0\n * react-unknown.min.js\n */", []],
      ["/** @license React v16.14.0 */", ["react@16.14.0"]],
    ]);
  });

  it("reports the bundled libraries a minifier keeps", () => {
    check([
      [
        "/*! foo v1.0.0 */\nvar a=1;/*!\n * @scope/bar v0.2.1\n */function b(){}",
        ["foo@1.0.0", "@scope/bar@0.2.1"],
      ],
      ["var a=1;\n/**\n * @license\n * bar 2.0.0\n */", ["bar@2.0.0"]],
      ["var a=1;/* @preserve bar 2.0.0 */", ["bar@2.0.0"]],
      ["var a=/[\"']/g,b=x/2;/*! bar 2.0.0 */", ["bar@2.0.0"]],
      // biome-ignore lint/suspicious/noTemplateCurlyInString: source under test
      ["var a=`${b?`}`:1}`;/*! bar 2.0.0 */", ["bar@2.0.0"]],
      ["var a=1;/* bar 2.0.0 */", []],
      ["var a=1;//! bar 2.0.0\n", []],
      ["/*! foo 1.0.0 */\n/*! foo 1.0.0 */\n", ["foo@1.0.0"]],
    ]);
  });

  it("ignores comment openers inside strings, templates and regexes", () => {
    check([
      ['var s="/*! foo 1.0.0 */";', []],
      ["var s='\\'/*! foo 1.0.0 */';", []],
      ["var s=1;`\n/*! foo 1.0.0 */\n`;", []],
      // biome-ignore lint/suspicious/noTemplateCurlyInString: source under test
      ["var s=1;`${a}/*! foo 1.0.0 */`;", []],
      ['x=/[/*]/;y="@license foo 1.0"', []],
      ["x=a?/\\/*! foo 1.0.0 /:0;", []],
    ]);
  });

  it("reports nothing for prose, licenses, dates and requirements", () => {
    check(
      [
        "/*! This file is auto-generated */",
        "/*! For license information please see app.min.js.LICENSE.txt */",
        "/*! @license Redistributions of source code 2.0 */",
        "/*! Based on Underscore.js 1.8.3 */",
        "/*! Apache License 2.0 */",
        "/*\n * Apache License\n * Version 2.0, January 2004\n */",
        "/*! MPL 2.0 */",
        "/*! GPL v3.0 */",
        "/*! Built 02.11.2019 */",
        "/*! released 2024.1.5 */",
        "/*! host 192.168.0.1 */",
        "/*! ECMAScript 5.1 */",
        "/*! HTTP 1.1 */",
        "/*! IE 8.0 */",
        "/*! Section 3.2 */",
        "/*! Requires jQuery v1.7 or later */",
        "/*! Bootstrap v3.3.7 required */",
        "/*!\n * A thing\n * Requires:\n * jQuery 1.7.2\n */",
        "/*! @requires jQuery 1.7 */",
        "/*! jQuery 1.7+ */",
        "/*! @license MIT */",
        "/*! Copyright 2.0 Foo */",
        "/* John Smith\n version 1.0 */",
        "/*! Version: 1.2.3 */",
        "/*! Minified by jsDelivr using Terser v5.19.2.\n * Original file: /npm/x@1.2.3/dist/x.js\n */",
        "/*! foo */",
        "/*! foo 1 */",
      ].map((source) => [source, []]),
    );
  });

  it("stays linear on hostile input", () => {
    const fill = (unit) => unit.repeat(Math.ceil((1 << 20) / unit.length));
    const inputs = [
      fill("/*"),
      `x=1;${fill("'\n")}/*!`,
      `x=1;${fill('"\\')}/*!`,
      `x=1;${fill("=/[")}/*!`,
      `x=1;${fill("`${")}/*!`,
      `x=1;${fill("@license")}`,
      fill("/*! a 1.0 */"),
      `/*! a ${fill("1.")}*/`,
      fill("//\n"),
    ];
    const started = Date.now();
    for (const input of inputs) {
      found(input);
    }
    // A quadratic scan of these takes hours, so the bound has a wide margin.
    assert.ok(Date.now() - started < 60000);
  });
});

describe("readBannerVersion()", () => {
  it("accepts dotted versions only", () => {
    for (const [word, expected] of [
      ["v1.2.3", "1.2.3"],
      ["(1.5.2).", "1.5.2"],
      ["2.0.0-rc.1,", "2.0.0-rc.1"],
      ["1", null],
      ["3.0.0pre", null],
      ["02-11-2019", null],
      ["2019.11.02", null],
      ["10.0.0.1", null],
      ["1..2", null],
      ["", null],
    ]) {
      assert.strictEqual(readBannerVersion(word), expected, word);
    }
  });
});

describe("readMinJsSource()", () => {
  it("reads a bounded amount", () => {
    const file = join(
      safeMkdtempSync(join(getTmpDir(), "minjs-")),
      "big.min.js",
    );
    writeFileSync(file, "a".repeat(MAX_MINJS_BYTES + 10));
    assert.strictEqual(readMinJsSource(file).length, MAX_MINJS_BYTES);
    unlinkSync(file);
  });
});
