# PII Remediation Guide

Actionable remediation steps for every rule raised by `scripts/audit_privacy.py`.
Keep all examples and ticket notes strictly redacted (`[REDACTED]`).

## PGG-001 (`CRITICAL`): Luhn-Valid Payment Card Number

- **Immediate action:** Remove the file or record from version control and exports. If the card number is real, treat it as a potential PCI/security incident and follow your organization's breach response process.
- **Engineering fix:** Replace raw card storage with payment-processor tokens (e.g., `tok_...` or `pm_...`). Never log full request payloads on checkout routes.
- **Prevention:** Run `privacy-gdpr-guard --fail-on critical` in CI pre-merge checks.

## PGG-002 (`CRITICAL`): US SSN-Like Identifier

- **Immediate action:** Purge the file/line containing the identifier from git history/artifacts and notify your security owner if it may belong to a real individual.
- **Engineering fix:** Avoid collecting SSNs unless legally required. When required, encrypt at rest with KMS-managed keys, restrict read access via RBAC, and emit only opaque internal IDs in logs and CSV exports.
- **Testing:** Do not commit real SSNs into sample data or test suites.

## PGG-003 (`HIGH`): Exposed Email Address List / PII Dump

- **Immediate action:** Delete ad-hoc CSV/JSON/log dumps from the repository and move authorized datasets into encrypted, access-controlled storage with expiry policies.
- **Engineering fix:** In tests and docs, use reserved RFC 2606 domains (`example.com`, `example.org`, `example.net`). In application exports, mask emails (`[REDACTED]`) unless the caller has an authorized purpose.

## PGG-004 (`HIGH`): Phone Number Exposure in Logs or Exports

- **Engineering fix:** Add an allowlist-based log serializer that omits phone numbers, addresses, and full names before formatting log lines.
- **Exports:** Redact or tokenize phone fields in diagnostic dumps, bug reports, and support attachments.

## PGG-005 (`HIGH`): Plain `http://` External Analytics/Tracking Endpoint

- **Engineering fix:** Upgrade every external analytics, telemetry, beacon, or ad endpoint to `https://` to prevent plaintext interception and header tampering.
- **Verification:** Re-scan after updating configs, HTML templates, and client bundles.

## PGG-006 (`MEDIUM`): Third-Party Tracker / Ad Pixel Without Consent Guard

- **Engineering fix:** Gate initialization of `googletagmanager`, `fbq(`, `mixpanel`, `segment`, `hotjar`, or `amplitude` behind an explicit consent check:

```js
if (userConsent.hasConsent("analytics")) {
  initAnalytics();
}
```

- **Note:** Keep consent checks within the same file block (adjacent lines) so both engineers and automated auditors can verify the guard directly.

## PGG-007 (`MEDIUM`): Missing `PRIVACY.md` / Privacy-Policy Reference

- **Engineering fix:** Add `PRIVACY.md` at the repository root covering:
  - What personal data the project collects (or confirming zero personal data collection).
  - Lawful basis, subprocessors, and contact channel.
  - Links to retention and DSR procedures.

## PGG-008 (`MEDIUM`): Unbounded Log Retention / Missing Deletion Policy Marker

- **Engineering fix:** Replace unbounded retention settings (`forever`, `-1`, `unlimited`, `ttl: 0`) with explicit finite durations (e.g., `retention_days: 30`, `auto_delete: true`).
- **Documentation:** Record the retention schedule and anonymization/purge mechanism in `PRIVACY.md` or your service config.

## PGG-009 (`LOW`): Raw Non-Loopback IPv4 Logged in Config/Log Files

- **Engineering fix:** Truncate or hash client IPs before persisting logs:
  - IPv4 truncation: zero the last octet (or drop client IP entirely when not needed for abuse defense).
  - Keyed hashing: use a daily rotating HMAC salt for short-lived rate limiting.
- **Configs:** Use placeholder loopback addresses (`127.0.0.1`) or environment variable references (`${METRICS_HOST}`) in committed config files.

## PGG-010 (`INFO`): Missing Data-Export / DSR Documentation

- **Engineering fix:** Add a short "Data Subject Requests (DSR)" section to `PRIVACY.md` documenting how users can request:
  1. Data export (GDPR Article 15 / 20 portability).
  2. Data deletion / right to erasure (GDPR Article 17).
  3. Expected turnaround SLA (typically within 30 days).

## Safe Redaction Helper Pattern (Python)

```python
import re

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

def scrub_log_line(line: str) -> str:
    return EMAIL_RE.sub("[REDACTED]", line)
```
