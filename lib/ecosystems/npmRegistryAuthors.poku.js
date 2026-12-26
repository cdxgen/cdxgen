import { createServer } from "node:http";

import { assert, describe, it } from "poku";

import { getNpmMetadata } from "./ecosystems.js";

/** Look packages up in a registry that answers with the given documents. */
async function lookup(documents, packages) {
  const server = createServer((request, response) => {
    const name = decodeURIComponent(request.url.slice(1));
    const body = documents[name];
    response.writeHead(body ? 200 : 404, {
      "content-type": "application/json",
    });
    response.end(JSON.stringify(body ? { name, ...body } : {}));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await getNpmMetadata(
      packages,
      `http://127.0.0.1:${server.address().port}/`,
      { secureMode: false },
    );
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

const version = "1.0.0";

describe("getNpmMetadata() authors", () => {
  it("records the author's name without email address and website", async () => {
    const packages = await lookup(
      {
        "author-object": {
          versions: {
            [version]: {
              author: {
                name: "Jane Doe",
                email: "jane@example.invalid",
                url: "https://example.invalid",
              },
            },
          },
        },
        "author-text": {
          author: "Jane Doe <jane@example.invalid> (https://example.invalid)",
        },
        "author-company": { author: { name: "Acme, Inc. info@acme.invalid" } },
      },
      ["author-object", "author-text", "author-company"].map((name) => ({
        name,
        version,
      })),
    );
    assert.deepStrictEqual(
      packages.map((pkg) => pkg.authors),
      [
        [{ name: "Jane Doe" }],
        [{ name: "Jane Doe" }],
        [{ name: "Acme, Inc." }],
      ],
    );
  });

  it("prefers the author of the version, then the author of the package", async () => {
    const author = { name: "Current Author" };
    const packages = await lookup(
      {
        "author-moved": {
          author,
          versions: { [version]: { author: { name: "First Author" } } },
        },
        "author-package": { author, versions: { [version]: {} } },
      },
      ["author-moved", "author-package"].map((name) => ({ name, version })),
    );
    assert.deepStrictEqual(
      packages.map((pkg) => pkg.authors),
      [[{ name: "First Author" }], [{ name: "Current Author" }]],
    );
  });

  it("keeps an author that is known already, and adds none without a name", async () => {
    const [known, email, none] = await lookup(
      {
        "author-known": { author: { name: "Registry Author" } },
        "author-email": { author: { name: "jane@example.invalid" } },
        "author-none": { author: { url: "https://example.invalid" } },
      },
      [
        { name: "author-known", version, author: "Local Author" },
        { name: "author-email", version },
        { name: "author-none", version },
      ],
    );
    assert.strictEqual(known.author, "Local Author");
    assert.strictEqual(known.authors, undefined);
    assert.strictEqual(email.authors, undefined);
    assert.strictEqual(none.authors, undefined);
  });
});
