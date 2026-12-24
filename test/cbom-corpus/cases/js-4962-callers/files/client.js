import("node:tls").then((tls) => {
  tls.connect({ ecdhCurve: "secp521r1" });
});
