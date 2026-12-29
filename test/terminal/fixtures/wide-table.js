/**
 * Prints one table that is wider than most terminals.
 */
import { table } from "../../../lib/inventory/table.js";

process.stderr.write(
  `${table(
    [
      ["Name", "Version", "Description", "Tags"],
      [
        "a-package-with-a-rather-long-name",
        "10.20.30",
        "A description of several words that needs more room than it gets",
        "framework, serialization, platform",
      ],
      ["short", "1.0.0", "Small", ""],
    ],
    { header: { alignment: "center", content: "Components" } },
  )}\n`,
);
