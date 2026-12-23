/**
 * Pre-flight checks of the Python and conda package tools. Each reads the
 * configuration its tool would use for this invocation and shows that internal
 * names go only to trusted indexes and channels.
 *
 * pip asks every index it knows about every name, so one untrusted index is
 * enough to leak. uv asks its indexes in order until one has the package.
 * Poetry, pdm and pipenv have their own source lists.
 */
import "../../core/directoryOrder.js";
//# sourceMappingURL=python.d.ts.map