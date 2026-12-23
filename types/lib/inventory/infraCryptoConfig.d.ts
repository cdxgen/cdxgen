/**
 * Cryptography set in infrastructure code (#4966): Terraform key and TLS
 * resources, Kubernetes ingress annotations and cert-manager Certificates,
 * Envoy `tls_params`, Istio DestinationRule/MeshConfig TLS settings,
 * HAProxy bind defaults, OpenVPN directives and WireGuard peers. For most
 * services these files, not application code, decide the versions, suites
 * and key exchanges in production.
 *
 * Parsers are line/token based (HCL and config text) or a bounded YAML
 * walk; no all-in-one regular expression parses a file. Named cloud TLS
 * policies expand through data/infra-tls-policies.json, whose every row
 * cites the provider page it was taken from; a policy with no row expands
 * to its name only. Key material values are never copied: a WireGuard
 * private key or a Terraform attribute value leaves only its algorithm
 * facts behind.
 */
/**
 * The expansion of a named cloud TLS policy, or undefined when the table
 * has no row for it. A `-PQ-` policy name states the hybrid group even
 * without a row.
 *
 * @param {string} policyName Policy as configured
 * @returns {Object|undefined} {versions, cipherSuites, groups}
 */
export declare function expandInfraTlsPolicy(policyName: string): Object | undefined;
/**
 * The HAProxy settings of an unpacked root file system, from /etc/haproxy.
 *
 * @param {string} rootDir Directory holding the root file system
 * @returns {Object[]} Cryptographic-asset components
 */
export declare function collectRootfsHaproxyComponents(rootDir: string): Object[];
/**
 * Reads infrastructure cryptography from one file's text. Format is
 * `terraform`, `yaml`, `haproxy`, `openvpn` or `wireguard`.
 *
 * @param {string} format File format
 * @param {string} location File path as the BOM reports it
 * @param {string} text File content
 * @returns {Object[]} Cryptographic-asset components
 */
export declare function infraCryptoComponents(format: string, location: string, text: string): Object[];
//# sourceMappingURL=infraCryptoConfig.d.ts.map