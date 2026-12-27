# Privacy GDPR Guard

**YouraLabs** -- Offline, zero-dependency PII exposure and GDPR privacy compliance auditor for AI coding agents and CI pipelines.

- **License:** MIT (`Copyright (c) 2026 YouraLabs`)
- **Runtime:** Python 3.9+ standard library only (`network_access: none`)
- **Safety:** Auto-redacts ALL detected PII values as `[REDACTED]` across `text`, `md`, `json`, and `html` reports.

## Quick Start

```bash
# Compact terminal summary
python scripts/audit_privacy.py path/to/repo

# Markdown report for PR comments or reviews
python scripts/audit_privacy.py path/to/repo --format md

# Strict JSON with CI exit gating on HIGH or CRITICAL findings
python scripts/audit_privacy.py path/to/repo --format json --fail-on high

# Offline light-mode HTML readiness dashboard
python scripts/audit_privacy.py path/to/repo --format html --out privacy-report.html
```

## Demo Fixtures

```bash
# Inspect synthetic risky export (triggers PGG-001 through PGG-010, all PII redacted)
python scripts/audit_privacy.py assets/sample_risky_export --format md

# Inspect compliant directory (scores 100/100 with 0 flags)
python scripts/audit_privacy.py assets/sample_compliant_dir --format text
```

## Rules (`PGG-001` - `PGG-010`)

- `PGG-001` (`CRITICAL`): Luhn-valid payment card number pattern
- `PGG-002` (`CRITICAL`): US SSN-like identifier (`NNN-NN-NNNN`)
- `PGG-003` (`HIGH`): Exposed email address list / PII dump in non-fixture data
- `PGG-004` (`HIGH`): Phone number exposure in logs/exports
- `PGG-005` (`HIGH`): Plain `http://` external analytics/tracking endpoint
- `PGG-006` (`MEDIUM`): Third-party tracking/ad pixel references without consent guard
- `PGG-007` (`MEDIUM`): Missing `PRIVACY.md` / privacy-policy reference in repo root
- `PGG-008` (`MEDIUM`): Unbounded log retention / missing deletion or anonymization marker
- `PGG-009` (`LOW`): Raw non-loopback IPv4 addresses logged in config/log files
- `PGG-010` (`INFO`): Missing data-export / DSR (right-to-erasure) documentation

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Disclaimer

This tool provides automated technical checks for PII hygiene and GDPR engineering readiness. It does not constitute legal advice.
