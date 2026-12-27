---
name: privacy-gdpr-guard
description: >-
  Audit repositories, exports, configs, CSV, JSON, Markdown, and log files for
  PII exposure and GDPR privacy compliance risks using an offline,
  zero-dependency Python scanner. Detects PGG-001 to PGG-010 risks including
  Luhn-valid payment cards, SSN-like IDs, exposed emails/phones, plain HTTP
  tracking endpoints, unguarded ad pixels, unbounded retention, logged IPv4
  addresses, and missing privacy/DSR docs. Auto-redacts all detected PII values
  with [REDACTED] in every report.
license: MIT
author: YouraLabs
version: 1.0.0
compatibility:
  - claude-code
  - antigravity
  - cursor
  - codex-cli
  - gemini-cli
  - deepseek
network_access: none
---

# Privacy GDPR Guard (`YouraLabs`)

Offline, zero-dependency PII exposure and GDPR privacy readiness auditor.
Runs locally with Python 3.9+ standard library only -- **zero network calls**,
**zero third-party installs**, and **auto-redacts all detected PII values (`[REDACTED]`)**
in every report.

## When to Activate

- Auditing a repo, data export folder, config bundle, or log directory for accidental PII leaks before shipping or sharing.
- Checking GDPR readiness: privacy notice presence, retention/deletion markers, consent guards around analytics pixels, and DSR/right-to-erasure docs.
- Running CI privacy gates with strict JSON output and `--fail-on` exit codes.
- Generating executive Markdown summaries or self-contained offline HTML readiness dashboards.

## Core Workflow

1. **Run the deterministic privacy auditor:**
   ```bash
   python scripts/audit_privacy.py <dir-or-file> --format md
   ```
   Options:
   - `--format text` (compact terminal summary, default)
   - `--format md` (executive summary, rule table, and redacted findings)
   - `--format json` (strict machine-readable output for agents/CI)
   - `--format html --out privacy-report.html` (offline light-mode dashboard)
   - `--out <file>` (write UTF-8 report to disk instead of stdout)
   - `--fail-on critical|high|medium|low|info` (exit `1` when threshold is met or exceeded)

2. **Review findings strictly by severity (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW` -> `INFO`):**
   - Load `references/gdpr-checklist.md` for data minimization, retention, consent, DSR deletion, subprocessor register, and lawful basis controls.
   - Load `references/pii-remediation-guide.md` for redaction, tokenization, log scrubbing, consent gating, and incident containment steps.

3. **Remediate exposure and policy gaps, then re-run to verify:**
   ```bash
   python scripts/audit_privacy.py <dir-or-file> --fail-on high
   ```
   Report before/after Privacy Readiness Score (`0-100`), resolved `PGG-xxx` rule codes, and confirm zero raw PII appears in logs, exports, or docs.

## Privacy Rules (`PGG-001` - `PGG-010`)

| Rule | Severity | Check |
| --- | --- | --- |
| `PGG-001` | `CRITICAL` | Luhn-valid payment card number pattern (masked as `[REDACTED]`) |
| `PGG-002` | `CRITICAL` | US SSN-like identifier (`NNN-NN-NNNN`, masked as `[REDACTED]`) |
| `PGG-003` | `HIGH` | Exposed email address list / PII dump in non-fixture data |
| `PGG-004` | `HIGH` | Phone number exposure in logs/exports |
| `PGG-005` | `HIGH` | Plain `http://` external analytics/tracking endpoint |
| `PGG-006` | `MEDIUM` | Third-party tracking/ad pixel (`googletagmanager`, `fbq(`, `mixpanel`, `segment`) without consent guard |
| `PGG-007` | `MEDIUM` | Missing `PRIVACY.md` / privacy-policy reference in scanned repo root |
| `PGG-008` | `MEDIUM` | Unbounded log retention / missing deletion or anonymization policy marker |
| `PGG-009` | `LOW` | Raw non-loopback IPv4 addresses logged in config/log files |
| `PGG-010` | `INFO` | Missing data-export / DSR (right-to-erasure) documentation |

## Scoring

Privacy Readiness Score starts at `100` and deducts per finding (clamped to `0-100`):
- `CRITICAL`: `-25`
- `HIGH`: `-12`
- `MEDIUM`: `-6`
- `LOW`: `-3`
- `INFO`: `-1`

A directory with zero findings scores `100/100`.

## Rules for Agents

- **Never echo raw PII** (card numbers, SSNs, emails, phone numbers, or client IPs) in summaries, commits, or tickets; always keep `[REDACTED]`.
- Always run `scripts/audit_privacy.py` rather than eyeballing files for Luhn checks or retention gaps.
- Treat findings as technical privacy-readiness checks, not legal advice; recommend qualified legal counsel for formal GDPR determinations.
- Keep stdout and reports ASCII-safe and factual; cite exact `PGG-xxx` rule codes and file:line locations.
