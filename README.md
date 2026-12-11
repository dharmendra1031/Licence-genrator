# Licence Generator

Public development and synthetic testing only. Never add real customer records, production signing keys, activation requests or production licences here. Production issuance is not enabled.

## Run the demo

Open Actions > Synthetic licence lifecycle > Run workflow. Enter validity days (1-3650). A disposable in-memory P-256 key and synthetic devices are created each run. The test-only product is BusinessLite-DEMO. The downloadable synthetic-licence-demo artifact contains issued, renewed, revoked and replacement envelopes, the demo public key and a synthetic register. It never includes the signing private key. No state persists between runs; this is a lifecycle demonstration, not a production customer register.

Uses published Dharmu.Security.Core 0.2.0 and the existing owner-side issuer/parser from pinned SDK commit f5a4179c861c135e72d1a12e2807a2167be2e31b. Separate CI runs the existing BusinessLite 1000-customer and recovery tests. No custom cryptography.

## Before production

Make the repository private and verify access, passkeys/2FA, reviewed protected workflows, least-privilege write access, signing-key creation and independent encrypted recovery, pinned public key and exact product allowlist, serialized durable ledger with conflict/retry handling, individual generation/renewal/revocation/replacement workflows, commercial distribution permission and real PC acceptance. Never put production keys into public demo workflows. Offline revocation requires delivery to the device.
