import { isValidIdnEmail } from "../../parsers/email.js";
import { equal, isValidDate, isValidDateTime, isValidUri, ucs2length } from "../formats.js";
export declare const cdxgenFormats: {
    date: typeof isValidDate;
    "date-time": typeof isValidDateTime;
    uri: typeof isValidUri;
    "idn-email": typeof isValidIdnEmail;
};
export { equal, ucs2length };
export { canonicalize } from "../uniqueItems.js";
//# sourceMappingURL=runtime.d.mts.map