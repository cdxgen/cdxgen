# How we would like patches made

## Size and scope of a fix

Fix the root cause in the shared helper when one exists, and cover the other call sites with the same mistake in the same patch. Do not refactor, rename or reformat code that the fix does not need. A fix may have to be backported to `release/12.0.x`, so keep it easy to move.

Keep valid projects working. If a fix refuses or truncates input that was accepted before, log that it did so, and name the limit in the commit message.

Do not add or update a dependency unless the fault is in that dependency.

## Code style

In every repository, follow its `AGENTS.md` if it has one, its formatter and the style of the code around the change. The rest of this section and the test commands below are for cdxgen. The parts of its `AGENTS.md` that matter most for security fixes:

- Use `safeSpawnSync`, `safeExistsSync`, `safeMkdirSync`, `safeExtractArchive`, `hardenedGitCommand` and `cdxgenAgent` instead of the Node.js calls they wrap.
- Prefer small deterministic parsing over a large regular expression. A regular expression over untrusted text must run in linear time.
- Build package URLs with `PackageURL`, not by joining strings.
- Do not import from a higher layer. `node contrib/check-boundaries.js --strict` must pass.
- Run `pnpm run lint:check`. Biome is the formatter.
- Add a comment only where the reason for the code is not obvious. Describe the code as it is, not the bug it replaced.

## Tests

Add a regression test to the `<module>.poku.js` file next to the changed module. It must fail without the fix. Also test one valid input close to the malicious one, so that the fix is shown not to reject it.

In the other repositories, add the test next to the existing tests of the code you change.

Tests run on Linux, macOS and Windows. Use `node:path` and `os.tmpdir()` instead of fixed `/tmp` paths, and do not use the network.

Run the changed module's test file, then `pnpm test`. State which tests you ran and their result.

If an exported function or its JSDoc changes, run `pnpm run gen-types` and include the changes under `types/`. Do not edit `types/` by hand.

If the fix changes documented behaviour, an option or an environment variable, update the matching page under `docs/`, including `docs/THREAT_MODEL.md` where it describes that control.

## Branch and commit message

Make the patch against the default branch of the repository that has the fault, with paths relative to the root of that repository. If a fault needs a change in two repositories, make one patch for each and say which goes first. The subject is one plain sentence in the imperative without a prefix, for example "Refuse workspace members that are links leaving the project". The body says what was wrong, how it was reached and what the patch does. Do not add trailers. No em-dashes and no emojis.
