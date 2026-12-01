// Known-good signatures over MESSAGE, made once with Node.js 26 (OpenSSL 3)
// by a throwaway 1024-bit RSA key and a throwaway P-256 key, one per digest.
// signatureVerify.js verifies them with the running runtime before trusting
// that runtime's answer for the same family and digest: a runtime whose
// crypto library lacks a digest for a key family may return false for a
// valid signature instead of throwing.

export const MESSAGE = Buffer.from("cdxgen signature probe");

export const PROBE_KEYS = {
  rsa: "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDPykBRjAR3DCroH+e5Fpe2g4nCdggH06Qy/iYDXKrB8Nu0IhdEh6yjEtlzB8lT8C4RvbgW10F8eSnR0mXgpQlxKKlcTRDD/O3khdNkx5bASmTrjkimA69xRmu6jDLoXNqHMjkktNYZhPbaIqAddpAEoo8JyNzlwpsNsFM6Z7s9xQIDAQAB",
  ec: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUt6Ng1iIuOaNRh9+bh5WY+COcD1TlPhNZ/RFHNh4w8tbD6mD0xyAOzBHt6/MwjpxBeGV+0GYNQwY5ySxS5C0dQ==",
};

// family -> digest -> base64 signature. "rsa-pss" uses a salt of 20 octets.
export const PROBE_SIGNATURES = {
  rsa: {
    md5: "nAcBG8Iqe15c7y6iz2lqCXWctzhjXVqR8jnh43l9qu014eEdsmNTrXxmagPxVfXJI7fk2q6jajaaXQU5tjdz3FqU3VRTHtucUfG+88f1O9XyYERkKWirPSS/frQrEhio0jwkQY0lRlD0Y+Mdc31PX2FbkC8r45zPtD1y9FYe5VM=",
    sha1: "kDfXOtj5o+pprHWLYjYkZmcdN3FDjBaTinebB4+bx37ocxNvrHLR8uel9FuFnkEWOR86gC/eYkRRILAVi5HwbHVKeLk8+jX5jBTPN3VskC1g+2xyKi1JhPzJKSg9bMKVZAgg6Ma4xPL6yKRpBh8KRNe1/BkduB6Z9dOjCYb+nBA=",
    sha224:
      "ZVwyp4XybuwMKc5qSafQIDj73KvGxHq2rU3nmQUdlS7askV0X9c92rr4pRJVnZ7RPJNnQrhmJ+mxlARsxzC+jnzI3Aiq8DQDn3Ijfe454+3ATgyQLO4sDSa1Esl2MbJvu5KK5HXBY7L7q0/ax66wlwyqs4h3g35nTh9epvm0DCQ=",
    sha256:
      "eUV//eWW1b0UhLb5OIwDBzRzwKenLtQg3WC0AZJpSO3GTImaw1/BCqGUnqNmUCrmuCLxfuf/opHk2WtZbGIAQk46RADKd8O0rMGwZ09YcP+XPTrj1Q1QTrrJosgOm7Y7uNzwOKYlMQwiF62GGvoe/rf9HInnXChMKKpC1mR9R08=",
    sha384:
      "n0gZ8bXckJUVP6gpvcNaJ/KKL8g/gBwnjFEL4GtJgR6H1mGneCDjENYZPxGW92BthEuC9faWOe+1WvkyoQHQW0JSMqOH8R8yHpkItl2NVEnBgafx5HkXrHitfubauVHqASpzMNORwbzki7R4cNrp92Gpbn/l1vp7BoqdtHAHXAs=",
    sha512:
      "mCYIn4H1x8D2sPScJjwKzUMMxDVkJ/WZoVgC8TP4KoO1ccTXMGlyU3pXiZni+q03wFCiK7QJpgRxmoaXcGK8HQf9fliZyRoUTl7nToTQ24v+D9l0Nm5yQRGHCRkugW8AE9Hi3FIjlZ5hUZEd3CahGv35PB3dp6BudWwhCrlXUio=",
    "sha3-224":
      "OaRgq8yHTwkdFJwZyR2sBQLTvFCVbKKBFT9o8o6WRAjNhp2tIt9mbFRf17Bx1XcUI6gi2JwjtTsfspEh6aBEJo0mf4ltkFEqvCAE6P1sdCTgSlTv2Di6GuIFYwzWpVkjc9WktqlWYEvla8yaX47aiuWAYWU+z46q4PWAXvyaGJk=",
    "sha3-256":
      "KH3gNga+6TV2j6kKic7uiW+HWqSvUB5yiIYg4bwBlbIaQLCaPBkfvEaZ3Ji4AEFDIbb3JKHkeN6Cam1mLqvNmybHFgPJQvB8rp72TMIcKaN29/saXQ7B4u2ZFic++y0edniEzjgo3jqSxV5FKtCBBWQGNNzPB3PhQeykx+7DyUI=",
    "sha3-384":
      "tC4/6Z86OilJma0QzmJB5RsGg/BuCV3k8KSnvm6s6KvpiVKInpUIlOtCm+8T27M1IaY8wnCJTOVqkf4xJNNzskbMBKuGgoyy2zgwEvSFACga+ViSwvOgN/U9baNCiyw19n2pI+5k4KhSHk4hQlO/uLBHyFby7PwvOxqj1BfjHJA=",
    "sha3-512":
      "CpaRz6Xx8gx912Np0AuZawvfyCCW1urcxV9n0zsZkm8F6aRA8yspimVcVZMmH02L103Pkkxe3+pfMBHoMuIXJYgMCy/PVYCz0drl4+RNxJJADMazdF/Z9ST50WUOqcj8Kxea4jAW/faEZSKcn+1qgUYipCLVm8A0NMnvkiXi4B0=",
  },
  "rsa-pss": {
    md5: "AN4KGK2vovl45PX2llJXjGbjmMcRTBHP7vnhtJaIXap4Ed35eO6utxpRy4Fbxf+Fn1p0OXa7qJ1NnPP2yMvIIsAwQNhn0nKutbY3sMQRZ5bxVg0VSMDLwEXY9MHQEAW3RIo+u4ya/ohmMIhxErOD06y3+WDNUgv9mawIca0lJe4=",
    sha1: "lUtfQpdLLg3XGlzUV4yaNBKxMx6A9sDxQuhD3tvHXoKF6wOQtMo6m/H8ElPEpqR5uyOwUzPTfWQjoSwfF74sQ57vMwPj9df1qQyPVEs/tMRpe3yjf8p60yz1qAquUK7tcIAzatQHkO6N8DvFkZ9mKBYdPuGALQzzFYHWLtLYHw8=",
    sha224:
      "dxvQzshwo9eW0Dt0SsO+df18A36fv8ktkLfdnup3dfZcjBIUAJTjVYRCxIDiRR94m+Q9h5wBbDtfXJ0sUpRK5mTX7BwRv6Gfz6gXik7UB2o3AekMT6+RM8Lp3/HmvZo6pY3FE2eQP9jPssmrfL99idZ5K7fGmnp/rUoLloKSUCs=",
    sha256:
      "cXXob/zpCho1GoVizYDDC5g4YbX3V+IjUQemvC83vxvXVMLQ7XwEktGvDmcG1gApVH+FcsOEeX21wSvQyW/q3RyDavFxYrCcD0kfYXAQiLLvaBAm6jZbGdXERy+vrYlbmF5ODQe2wBkZdzOBA1XM58UkvqrXCzMQxSKitasaRwY=",
    sha384:
      "WkcL3yHZa6ijLq754dnOuKr2Vkcpkbhbr+2jzwFhYkJVylw7Dp8M4tnDvVv+a4eo3nz7GwY3Wbz9ZeUoourc2FRC3MYPc6GC7BWs7zP/7+ihXQGnTYGyjjvv9VSUzsPyDFdlIlsyz5MkPH8zK6Hxg0wOCxQ0CIr0FW6hoz+qRDg=",
    sha512:
      "V8QxSC4tJkKW4HUHe3Jk/NGakpF8VTnkK4VGnHPDeJ27x/BlZVM/9s4aER5XpiPVTyo+l5EqxNzXMRiL9cjJ26D6qG//QB16j/vD64PmtaspDDz1yr1fxLHZCgIxu+lnBTS9yZKpyYv+pzIYUHxRTTuvHRXCboXDnZPlKAFJm9E=",
    "sha3-224":
      "ysPmefY6JsAwbyAQAmfKKo2mqAvAymvVqOq1VyRI2oqFA8RtXSTx4UfIBrkkhmz+KFZeMjwZ4eUFDr+hlfWnvF5TZ0U2RtEeuxiyEqGNxhWlKZIgvxCvUc0TNB977xdRA1wxUMfqRJJvN6O3YQ8f6XTZ7f2jjgHrViaoyBp7Pys=",
    "sha3-256":
      "PV5eErhk1SBuzQzqF5f3Xh2RSVl5q359sBaFMMtEBkofVfDKshsv4L7Wjgyb4q3uOWML2SwNLp8axSPJIK9z1eiO6+1ml9GK28X6T6HjKxN8BB/SaixssV5kAGffYGs69CNt4q4j2X/IclbtcCB2TesiX855OmZt+vEt6VJq6xY=",
    "sha3-384":
      "asbywjEWHS4SKmJqaWUUbI//bNf6SA/UnK1BBnx/lX6d4E75G9kZMPz/CWpR7/ryMB4yiySbBWp7nPdN0UAxG13LBhcCojtpcEJouY7RBGQkWSVs9GhHtmGHMjngZPyqTSYfjZ4qnrcwz0K8AApuOdcLNj1SGbhXOKyYFjwTGI8=",
    "sha3-512":
      "kUZJvoA47BxxLz3P2OGgA8LdJexdzHJfI+T8XUpXtoN+V2OF6uMXSS3YmedhPtLzbMYqzJoN8g6K6aYjH44R9rmWqBolhUqV88sx+bhNpyFDm4bRqU4Kf7oMfSNglTq1VTEFekGqUA/Am4DvjHtcs6kIZtR5lspchPEVgwJSyPc=",
  },
  ec: {
    sha1: "MEUCIAtT0UEz4nGGfL1dMybV1uPLpaRH8sr6ANFX2orkqwwbAiEA+Gqjcns5GQlD+6E777NFS4it0Im19dhpFIYNvv6msrM=",
    sha224:
      "MEQCIBGjRNJFDbUds/9qTadYpB2LMdlFUZlho8n/bIvVb8vmAiAm7YoYUpKwWTjVtK/Uuz2Wn6acaHyZ16tsv/3uZ9ONqg==",
    sha256:
      "MEQCIDWYiD0LniNTPFHqmgfOMJP8IJxpuvKpeDJNv0UOIUPDAiByDMDz+QzZa+J58PdX84KsYGl4fpGLCcHWViGXebNtyA==",
    sha384:
      "MEYCIQC5I4/eogcxx14X6DdKhCJSmLyNgWIAMOsV4YYKtAymegIhAM5AEJ8BRkmFXjtT+JNwjZCBVzR5ZM8mXRZ6SZABl+2v",
    sha512:
      "MEUCIQDQz06A7nSeFFjxl3eEW1O95vOqJ1yaWgyei1wWRFrZEAIgavCORg1djrLktuBKcAVipHGO+FVG/5EB6gXXq0am23I=",
    "sha3-224":
      "MEUCIG8giGlGFXRNnUkaduo1Izim34xluQ0OyAWK/VZ43qVsAiEAouQ6JEgD3W7SJNHVv0oqXu49n8zhBrOY1LHpzLUikM8=",
    "sha3-256":
      "MEUCIQCwuTQgqCuxErY4Z68WJlbWT4qKTHYg52xEJLsn6GqGFwIgd9EoR4FKEJqv6xXuch0fiTip4rObsMlbUpFZF3Z97ks=",
    "sha3-384":
      "MEQCIDiALd4BcjM+h7Y6+HHaeJHFz5H0TmvQN1PPn7KpR1ziAiB/0QnMXvzdNGRaq4xsTR/NO0RIGgZQx8bbQSFdwdEXbg==",
    "sha3-512":
      "MEUCIENEANYQe9u/B7VM6WhQZ+2TboZzAekp//hH8I7/d9E0AiEAysb2V4nXu4tSq2DwHikZnFLToAJE7Z27UIKMO17negc=",
  },
};
