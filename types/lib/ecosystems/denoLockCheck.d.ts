import "../core/directoryOrder.js";
/**
 * Find the Deno projects that declare external dependencies which no lock file
 * pins. The members of a Deno workspace share the lock file and the `lock`
 * setting of the workspace root, as they do in Deno, so a workspace is judged
 * as one project and named by its root.
 *
 * A project is returned only when something shows that it needs a lock file:
 * an npm:, jsr: or http(s): entry in its imports, scopes or import map, or a
 * dependency in the package.json beside its manifest. Sources may also import
 * such specifiers directly. They are not read here, so a project that declares
 * its dependencies nowhere else is missed. Nothing is known of a project whose
 * manifest, or a Deno manifest above it, cannot be parsed, so it is left out.
 *
 * These cover a project:
 * - `"lock": false` in its manifest;
 * - its deno.lock, or the file its `lock` setting names;
 * - the same at the root of the npm workspace that includes it, which Deno
 *   shares with the members;
 * - for npm packages, the lock file of another package manager beside the
 *   manifest or at the root of a workspace that includes the directory.
 *
 * @param {string[]} manifestFiles Paths of deno.json and deno.jsonc files
 * @param {string} scanRoot Directory being scanned; nothing outside it is read
 * @returns {string[]} Directories of the projects without a lock file
 */
export declare function findDenoProjectsWithoutLock(manifestFiles: string[], scanRoot: string): string[];
//# sourceMappingURL=denoLockCheck.d.ts.map