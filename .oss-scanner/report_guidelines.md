# How we would like reports written

## Layout and length

Use Markdown and keep the text before the reproducer under one page. Use these sections in this order, which follow our published advisories: Summary, Details, Reproduction, Impact, Affected versions, Workarounds, Suggested fix.

Write one report per root cause. When the same mistake appears in several parsers or call sites, list them all in one report as a table of function, file and the input that reaches it.

This entry covers every repository of the cdxgen organization. When the fault is outside cdxgen itself, start the title with the repository, for example "cdxgen-plugins-bin (golem): environment value copied into the report", and give the published package that ships the code, such as `@cdxgen/safer-exec`. The reports all arrive in one place, so the title is how we route them.

For cdxgen itself, start the title with the ecosystem or component and then the effect, for example "Gradle: module name reaches the command line as an option" or "Server mode: redirect leaves the git host allowlist".

## What every report should state

- The repository, the commit that was scanned, and the function and file of the faulty code.
- Who the attacker is: the author of a scanned project, the author of an archive or container image, a registry or git host, a client of the HTTP server, or the author of a BOM that is read back.
- The command line, request or library call that reaches the code, with the project type and every option or environment variable that is not a default.
- For cdxgen, which modes are affected: default, installs off (`--no-install-deps` or `--lifecycle pre-build`), secure mode (`CDXGEN_SECURE_MODE=true` or `cdxgen-secure`), the Node.js permission model, and server mode. Say which of these you ran and which you only read.
- The operating system, when the issue depends on it. Say when a Windows or macOS issue was found by reading the code only.
- A script that builds the malicious input from nothing, the exact command, and the output that shows the effect. If a stub stood in for a missing build tool, say so and show the arguments it received.
- For denial of service: the input size, the time or memory measured at two or more sizes, and the growth order.
- The first release that contains the problem, if the git history in the checkout shows it. For cdxgen, say whether the 12.x line (`release/12.0.x`, published as `@cyclonedx/cdxgen`) was checked. Do not call a version affected if its code was not read.
- A CVSS 3.1 vector that agrees with the severity.
- A workaround an operator can apply today, if there is one.

## Style

Plain, factual sentences. No em-dashes and no emojis. Separate what was observed from what is inferred, and write "not demonstrated" for an impact that was not shown. Replace any real token or credential with a placeholder.
