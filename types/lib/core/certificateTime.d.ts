/**
 * The end of a certificate's validity as a point in time. The audit rules and
 * the migration view both read it here, so that they agree on every BOM and in
 * every time zone.
 */
/**
 * Parse a certificate notValidAfter value: a date and time with a zone, or a
 * date alone, which is read as the end of that day in UTC. A time without a
 * zone is not read, because it would name a different moment on every machine.
 *
 * @param {*} value timestamp or date-only string
 * @returns {number|undefined} epoch milliseconds, or undefined when the value
 *   does not parse
 */
export declare function parseCertificateEndMillis(value: any): number | undefined;
//# sourceMappingURL=certificateTime.d.ts.map