import "../core/directoryOrder.js";
/**
 * Give the local modules of a scan (the root module, other scanned modules,
 * go.work members and directory replacements) a `vcs` external reference from
 * their git checkout: the address of the origin remote, and the HEAD commit as
 * `Commit: <full commit id>` in the comment. A module qualifies only when the
 * commit holds its go.mod, in the repository of the root module. Versions stay
 * unset, and work tree files are never compared with the commit.
 *
 * @param {Object[]} components Components of the BOM, which are updated
 * @param {{component: Object, goModFile: string}[]} modules Modules read from
 *   go.mod files, the root module first
 */
export declare function addGoLocalVcsReferences(components: Object[], modules: {
    component: Object;
    goModFile: string;
}[]): void;
//# sourceMappingURL=goLocalVcs.d.ts.map