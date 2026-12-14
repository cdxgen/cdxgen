/**
 * Database, broker and RPC client transport settings read from
 * configuration files and connection strings (#5005): Kafka
 * `security.protocol`, Postgres `sslmode`, MySQL `ssl-mode`, MongoDB
 * `tls=`, Redis `rediss://` and AMQP `amqps://` in Spring
 * application.properties/YAML, `.env` examples and Helm values. Each
 * finding becomes a `protocol` component carrying the transport fact
 * (`cdx:service:transport` = `tls` or `cleartext`) the service-transport
 * enrichment and the PQC rules read.
 *
 * A configured value is classified, never copied: a DSN carries
 * credentials, so findings keep only the scheme, the protocol family and
 * enum-like parameters (sslmode, stated minimum version). Line-based
 * tokenizing for properties/env files; a bounded recursive walk for YAML.
 */
/**
 * Transport class for every enum and boolean spelling a client states its
 * TLS mode with: Postgres `sslmode`, MySQL `ssl-mode`/`sslMode`, MongoDB
 * `tls`/`ssl`, JDBC `ssl`/`useSSL`/`encrypt` and plain booleans.
 * `opportunistic` is a mode that tries TLS but silently falls back to
 * cleartext (libpq `prefer`/`allow`, MySQL `PREFERRED`), so an active
 * attacker can still strip it.
 */
export declare const SSL_MODE_TRANSPORT: Readonly<{
    disable: "cleartext";
    disabled: "cleartext";
    false: "cleartext";
    off: "cleartext";
    no: "cleartext";
    0: "cleartext";
    allow: "opportunistic";
    prefer: "opportunistic";
    preferred: "opportunistic";
    require: "tls";
    required: "tls";
    "verify-ca": "tls";
    verify_ca: "tls";
    "verify-full": "tls";
    verify_full: "tls";
    "verify-identity": "tls";
    verify_identity: "tls";
    true: "tls";
    on: "tls";
    yes: "tls";
    1: "tls";
    mandatory: "tls";
    strict: "tls";
}>;
/**
 * Classifies one sslmode-like value against SSL_MODE_TRANSPORT.
 *
 * @param {string} value Configured mode, any case
 * @returns {string|undefined} `tls`, `opportunistic`, `cleartext` or undefined
 */
export declare function classifySslMode(value: string): string | undefined;
/**
 * Reads the parameters of a connection string: the `?a=b&c=d` query of a
 * URL and the `;a=b;c=d` attributes SQL Server JDBC URLs use. Names and
 * values are lowercased. Only the parameter section is read, so the
 * userinfo part of a DSN never reaches the result.
 *
 * @param {string} uri Connection string
 * @returns {Map<string, string>} Parameter name to value
 */
export declare function connectionParams(uri: string): Map<string, string>;
/**
 * Classifies a connection URL or DSN by scheme and stated TLS parameters.
 * Shared with the service-transport enrichment so a configuration file and
 * a service endpoint with the same URL get the same class.
 *
 * @param {string} value Connection string
 * @returns {{protocol: string, transport: string, sslMode?: string}|undefined}
 */
export declare function classifyConnectionUri(value: string): {
    protocol: string;
    transport: string;
    sslMode?: string;
} | undefined;
/**
 * Reads client transport settings from one configuration file's text.
 *
 * @param {string} format `properties`, `env` or `yaml`
 * @param {string} text File content
 * @returns {Object[]} Findings {protocol, transport, key, line, minVersion?, sslMode?}
 */
export declare function parseTransportSettings(format: string, text: string): Object[];
/**
 * Builds one `protocol` component per transport finding. The configured
 * value itself is never copied (a DSN carries credentials); only the
 * classified transport, protocol family, enum sslmode and stated minimum
 * version are recorded.
 *
 * @param {string} source Format the file was read as
 * @param {string} location File path as the BOM reports it
 * @param {Object[]} findings Output of parseTransportSettings
 * @returns {Object[]} Protocol cryptographic-asset components
 */
export declare function transportConfigComponents(source: string, location: string, findings: Object[]): Object[];
//# sourceMappingURL=transportConfig.d.ts.map