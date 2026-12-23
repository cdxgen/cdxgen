const tls = require("node:tls");

class Gateway {
  open(maxVersion) {
    tls.createSecureContext({ maxVersion });
  }
}

new Gateway().open("TLSv1.2");
