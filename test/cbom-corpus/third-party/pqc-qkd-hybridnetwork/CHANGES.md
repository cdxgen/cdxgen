# What this corpus takes from pqc-qkd-HybridNetwork, and what it changes

Source: https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork at commit
`b8a4e2a16d591d5262730962724735dfbae5cc6f`, directory
`services/webui-frontend/src/lib/pki/fixtures/negative-corpus-20261201`,
Apache-2.0. `LICENSE` and `NOTICE` beside this file are the upstream files of
the repository root; the notices about other material there do not apply to
the files copied here. The data was offered in
https://github.com/cdxgen/cdxgen/issues/4971#issuecomment-7396138081.

The PEM files are copied unchanged: the 12 good artifacts to
`cases/qkd-good`, and 7 of the 60 altered certificates to `cases/qkd-altered`
(d03, d05, k02, k04, c03, c04 and c07). The upstream `manifest.json` and
`lab-verdicts.json` are not copied. The labels are written for this corpus.
