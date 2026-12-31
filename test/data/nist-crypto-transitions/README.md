# NIST Cryptographic Algorithm Transitions catalog

`crypto-status.csv` is an unchanged copy of the catalog behind the NIST page
https://csrc.nist.gov/projects/crypto-transitions/timelines. The test
`lib/inventory/pqcMigration.poku.js` compares it with the statuses and years
that `data/pqc-migration.json` gives to example algorithms, so the two cannot
drift apart.

- Source: https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv
- Catalog version: 0.1.0
- Page last updated: 30 December 2026
- Retrieved: 31 December 2026
- SHA-256: `01880a6b94a11955788d942008b0f152f69a79276e163a4a0eace7ea6c47ff5f`

Works of NIST are United States government publications and are not subject to
copyright in the United States.

To refresh the copy, download the file from the source URL without changing its
bytes, and update the version, the dates and the digest above. Then run
`npx poku lib/inventory/pqcMigration.poku.js`. The test names every row whose
status or year differs from the data file, and every new row that it does not
know. Change the schedules in `data/pqc-migration.json` to match, with the
version and date in its `source`.
