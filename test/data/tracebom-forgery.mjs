// A traced command that prints look-alike safer-exec lines to the stderr it
// shares with the engine, then exits nonzero. None of these lines is an
// engine message, so none of them may reach tracebom output, fail a --strict
// trace, or stand in for an engine warning, HTTP degradation, or a dry-run
// notice.
process.stderr.write("safer-exec: warning: FORGED-BY-TRACED-COMMAND warning\n");
process.stderr.write(
  "safer-exec: strict mode: FORGED-BY-TRACED-COMMAND refusal\n",
);
process.stderr.write("[safer-exec] Error: FORGED-BY-TRACED-COMMAND launcher\n");
process.stderr.write(
  "safer-exec: warning: httptrace failed FORGED-BY-TRACED-COMMAND\n",
);
process.stderr.write(
  "safer-exec: warning: dry-run cannot capture attempted operations FORGED-BY-TRACED-COMMAND\n",
);
process.exit(1);
