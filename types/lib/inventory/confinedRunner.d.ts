/**
 * The program behind `--internal-registry-only`. `toolConfinement.js` starts
 * it in place of a package tool, so that synchronous callers can use the
 * asynchronous safer-exec API.
 *
 * `run` puts the tool under safer-exec, `probe` shows that this host really
 * blocks connections that go around the proxy, and `inner` and `probe-inner`
 * are what runs inside the sandbox. The tool's stdout, stderr and exit status
 * pass through unchanged. What the proxy refused goes to the report file.
 */
import "../core/directoryOrder.js";
//# sourceMappingURL=confinedRunner.d.ts.map