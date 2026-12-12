# Licence Generator

Public development and synthetic testing only. Never add real customer records, production signing keys, activation requests or production licences here. Production issuance is not enabled.

## Run the demo

Open Actions > Synthetic licence lifecycle > Run workflow. Enter validity days (1-3650). A disposable in-memory P-256 key and synthetic devices are created each run. The test-only product is BusinessLite-DEMO. The downloadable synthetic-licence-demo artifact contains issued, renewed, revoked and replacement envelopes, the demo public key and a synthetic register. It never includes the signing private key. No state persists between runs; this is a lifecycle demonstration, not a production customer register.

Uses published Dharmu.Security.Core 0.2.0 and the existing owner-side issuer/parser from pinned SDK commit f5a4179c861c135e72d1a12e2807a2167be2e31b. Separate CI runs the existing BusinessLite 1000-customer and recovery tests. No custom cryptography.

## Persistent synthetic register

Open Actions > Synthetic customer register. Before the first manual run, create and verify an encrypted **test-only** signing key backup using [the local backup and recovery guide](docs/DEMO-KEY-RECOVERY.md), then configure repository Actions secret `DEMO_ISSUER_PRIVATE_KEY`. Never paste a production key, real names, or customer requests here. First run customer-create with a numeric synthetic customer ID and revision 0. Then run issue with that ID, validity days, revision 0 and product ID (1 or 2). Existing authenticated demo licence identities are recovered into the master. For renew/revoke/replace use the licence ID and current revision from `demo-register/REGISTER.md`. Replacement requires prior revocation; report refreshes expiry status. The workflow commits signed test ledger history before publishing the result. IDs are strings in reports to preserve 64-bit precision. One synthetic device is generated per issue/replacement. A separate acceptance workflow uses a disposable key and ten dummy customers without repository secrets. Manual runs are serialized; avoid submitting more than one pending request and verify a run's outcome before retrying. The test key must remain available to authenticate the demo ledger.

## Expiry and customer lookup

The register shows customer IDs and licence IDs as separate fields. Open `demo-register/REGISTER.md` to locate the current licence and revision. `EXPIRY.md` lists non-revoked licences expiring within 30 days or already expired; run report to refresh it. `register.tsv` is an export; import the Licence ID column as text to preserve all digits. Choose customer-report with the numeric synthetic customer ID and revision 0 for current licences and authenticated revision history in the workflow summary and CUSTOMER.md artifact. Reports use UTC and reflect the last successful run. No real customer data is supported in this public demo.

## Synthetic masters

The customer master stores numeric IDs independently of licences, with generated names only. The product master is an intentionally fixed allowlist: 1 = BusinessLite-DEMO, 2 = SecondProduct-DEMO. One customer can have both products, but duplicate issuance of the same product is rejected. Renewal and replacement preserve the signed product identity. Open CUSTOMERS.md and PRODUCTS.md after the first successful run. No real product/customer entry or production issuance is enabled.

## Automatic expiry monitoring

Open Actions > Synthetic expiry reminders > Run workflow for a fresh read-only reminder report. The scheduled trigger is daily at 03:17 UTC (08:47 IST); enable actual scheduled jobs by setting repository Actions variable `ENABLE_DEMO_EXPIRY_MONITOR` to `true`. Default is disabled to avoid unnecessary usage. It recomputes expiry bands (30, 15, 7, 1 days and expired) from the latest committed synthetic register, excludes revoked licences and exposes exact IDs and revisions in the run summary and downloadable Markdown. No signing key, customer contact or external mail service is used. The report is informational, not cryptographically verified; the issuer must authenticate ledger records before making any changes. No automatic renewal or email delivery. GitHub scheduled runs can be delayed or disabled by the platform. Review and disable this schedule before production if not needed.

## Demo key recovery

The local .NET 10 backup tool creates an encrypted PKCS#8 backup and verifies the original public-key fingerprint. It never uploads any secret. Windows and Linux CI exercise only disposable keys and do not publish backup artifacts. See [the demo key recovery guide](docs/DEMO-KEY-RECOVERY.md).

## Before production

Make the repository private and verify access, passkeys/2FA, reviewed protected workflows, least-privilege write access, signing-key creation and independent encrypted recovery, pinned public key and exact product allowlist, serialized durable ledger with conflict/retry handling, individual generation/renewal/revocation/replacement workflows, commercial distribution permission and real PC acceptance. Never put production keys into public demo workflows. Offline revocation requires delivery to the device.
