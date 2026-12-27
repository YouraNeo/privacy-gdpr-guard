# GDPR Engineering Checklist

Use this checklist alongside `scripts/audit_privacy.py` when preparing repositories,
exports, APIs, and internal services for GDPR privacy readiness.

> Note: This checklist is an engineering readiness reference, not legal advice.
> Consult qualified legal counsel for formal compliance determinations.

## 1. Data Minimization (Article 5(1)(c))

- Collect only personal fields strictly required for the documented feature.
- Avoid copying production customer tables into local laptops, CSV exports, or ticket attachments.
- Strip PII (`email`, `phone`, `ssn`, `card_number`, `ip_address`) before emitting structured logs.
- Use synthetic or pseudonymized fixtures inside `tests/` and `fixtures/` (e.g., RFC 2606 domains such as `example.com`).
- Reject unexpected extra fields on API payloads rather than persisting raw request bodies.

## 2. Retention & Deletion (Article 5(1)(e))

- Define explicit retention windows per dataset (e.g., `application_logs: 30 days`, `audit_logs: 365 days`, `inactive_accounts: delete after 24 months`).
- Never leave unbounded settings in configs (`retention: forever`, `retention_days: -1`, `max_age: unlimited`, `ttl: 0`).
- Document automated purge/anonymization jobs (e.g., scheduled TTL expiration or IP truncation).
- Separate financial/tax records required by law from general behavioral telemetry so the latter can expire early.
- Verify backups have a documented rotation window so deleted records naturally age out.

## 3. Consent Management (Article 6 & Article 7)

- Do not fire third-party tracking or advertising pixels (`googletagmanager`, `fbq(`, `mixpanel`, `segment`, `hotjar`, `amplitude`) before explicit user consent is granted.
- Wrap tracker initialization behind a clear consent guard (e.g., `if (hasConsent('analytics')) { ... }`).
- Serve all analytics and telemetry endpoints exclusively over `https://` -- never plain `http://`.
- Record consent timestamp, policy version, and scope (essential vs analytics vs marketing).
- Make withdrawing consent as easy as granting it, and stop tracker calls immediately upon withdrawal.

## 4. Data Subject Requests (DSR) & Right to Erasure (Articles 15-20)

- Document an accessible DSR workflow covering:
  - **Access / Data Export (Art. 15 & Art. 20):** machine-readable JSON/CSV export of the user's personal data.
  - **Rectification (Art. 16):** self-service or ticketed correction of inaccurate fields.
  - **Erasure / Delete Account (Art. 17):** cascading deletion or irreversible anonymization across primary DB, queues, search indexes, and third-party processors.
- Define SLA targets (GDPR baseline: respond within 1 calendar month).
- Verify identity before fulfilling export or deletion requests to prevent unauthorized disclosure.
- Retain only an anonymized DSR audit receipt (ticket ID, timestamp, completion status) -- not the erased payload.

## 5. Subprocessor Register (Article 28)

Maintain a living table inside `PRIVACY.md` or `docs/subprocessors.md`:

| Subprocessor | Purpose | Data Categories | Region | DPA Signed | Transfer Mechanism |
| --- | --- | --- | --- | --- | --- |
| Example Hosting | Infrastructure | App logs, account IDs | EU-Central | Yes | EU adequacy |
| Example Billing | Payments | Tokenized payment ref | US/EU | Yes | SCCs |

- Review subprocessors quarterly and remove unused SDKs or API keys.
- Notify customers before adding new subprocessors when required by contract/DPA.
- Never send raw card numbers (PANs) through internal application servers when a PCI-compliant payment processor can tokenize client-side.

## 6. Lawful Basis Register (Article 6)

For each processing activity, record one clear lawful basis:

- **Consent:** optional marketing emails, non-essential analytics cookies, session replay.
- **Contract:** account creation, billing, core service delivery, transactional receipts.
- **Legal Obligation:** tax invoices, statutory accounting, fraud/AML reporting.
- **Legitimate Interests:** security monitoring, DDoS mitigation, aggregate service reliability (requires a brief Legitimate Interests Assessment).

## 7. Repository Evidence Expected by `privacy-gdpr-guard`

- Root-level `PRIVACY.md` (or `docs/privacy.md` / explicit link in `README.md`) to satisfy `PGG-007`.
- Explicit retention, anonymization, or auto-deletion policy markers to satisfy `PGG-008`.
- Explicit DSR / data-export / right-to-erasure documentation to satisfy `PGG-010`.
- Zero unredacted payment cards (`PGG-001`), SSN-like IDs (`PGG-002`), email dumps (`PGG-003`), phone numbers (`PGG-004`), plain HTTP trackers (`PGG-005`), unguarded pixels (`PGG-006`), or logged raw IPv4 addresses (`PGG-009`).
