/**
 * The end of a certificate's validity as a point in time. The audit rules and
 * the migration view both read it here, so that they agree on every BOM and in
 * every time zone.
 */

const FULL_TIMESTAMP_RE =
  /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/;
const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/**
 * Parse a certificate notValidAfter value: a date and time with a zone, or a
 * date alone, which is read as the end of that day in UTC. A time without a
 * zone is not read, because it would name a different moment on every machine.
 *
 * @param {*} value timestamp or date-only string
 * @returns {number|undefined} epoch milliseconds, or undefined when the value
 *   does not parse
 */
export function parseCertificateEndMillis(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const text = value.trim();
  const dateOnly = DATE_ONLY_RE.exec(text);
  if (dateOnly) {
    const [year, month, day] = dateOnly.slice(1).map(Number);
    const start = new Date(Date.UTC(year, month - 1, day));
    if (
      start.getUTCFullYear() !== year ||
      start.getUTCMonth() !== month - 1 ||
      start.getUTCDate() !== day
    ) {
      return undefined;
    }
    return start.getTime() + 24 * 60 * 60 * 1000 - 1;
  }
  if (!FULL_TIMESTAMP_RE.test(text)) {
    return undefined;
  }
  const millis = Date.parse(text);
  return Number.isNaN(millis) ? undefined : millis;
}
