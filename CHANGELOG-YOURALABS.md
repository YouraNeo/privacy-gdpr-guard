# Changelog -- YouraLabs Edition

All notable changes to `privacy-gdpr-guard` by YouraLabs.

## [1.0.0] - 2026-12-27

### Added
- **Clean-slate 100% YouraLabs-original release** under the MIT License (`Copyright (c) 2026 YouraLabs`).
- Cross-harness `SKILL.md` entrypoint (`<8 KB`, `network_access: none`) supporting `claude-code`, `antigravity`, `cursor`, `codex-cli`, `gemini-cli`, and `deepseek`.
- Zero-dependency Python 3.9+ offline privacy & PII scanner `scripts/audit_privacy.py` covering code, configs, CSV, JSON, Markdown, and log files with explicit UTF-8 file I/O and ASCII-safe stdout.
- 10 deterministic privacy compliance rules (`PGG-001` through `PGG-010`) with Luhn payment card validation and a `0-100` Privacy Readiness Score.
- Mandatory auto-redaction (`[REDACTED]`) for all detected PII values across every output format (`text`, `md`, `json`, and self-contained offline light-mode `html`).
- `--out` and `--fail-on` CI exit gating.
- Reference guides: `references/gdpr-checklist.md` and `references/pii-remediation-guide.md`.
- Synthetic demo fixtures (`assets/sample_risky_export/` and `assets/sample_compliant_dir/`) and unit test suite (`tests/test_audit_privacy.py`).
