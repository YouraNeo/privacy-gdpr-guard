#!/usr/bin/env python3
"""
audit_privacy.py -- Offline PII exposure and GDPR privacy compliance auditor.

Part of YouraLabs privacy-gdpr-guard (MIT License).
Python 3.9+ standard library only. Zero network calls.
All detected PII values are strictly auto-redacted as [REDACTED] in every
output format (text, md, json, html).
"""

import argparse
import html as html_lib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

REDACTED = "[REDACTED]"

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
}

SCAN_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".go", ".rb", ".php", ".sh",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".csv", ".tsv", ".md", ".txt", ".log", ".html", ".xml", ".sql",
}

DATA_EXTS = {".csv", ".tsv", ".json", ".log", ".txt", ".sql"}
CONFIG_LOG_EXTS = {
    ".log", ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json",
    ".env", ".toml", ".txt", ".csv", ".tsv", ".sql",
}

MAX_FILE_BYTES = 2 * 1024 * 1024

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 3,
    "INFO": 1,
}

# Regex definitions
CARD_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?![A-Za-z0-9])")
SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_US_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+1[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![A-Za-z0-9])"
)
PHONE_INTL_RE = re.compile(
    r"(?<![A-Za-z0-9])\+[1-9]\d{0,2}[\s.-]\d{1,4}[\s.-]\d{3,4}[\s.-]\d{3,4}(?![A-Za-z0-9])"
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

HTTP_ANALYTICS_RE = re.compile(
    r"http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b)"
    r"[A-Za-z0-9.-]*(?:analytics|tracking|tracker|pixel|telemetry|metrics|stats|beacon|"
    r"collect|googletagmanager|google-analytics|mixpanel|segment|hotjar|amplitude|"
    r"doubleclick|facebook\.com/tr|ads\.)[A-Za-z0-9./?=&_%-]*",
    re.IGNORECASE,
)

TRACKER_PIXEL_RE = re.compile(
    r"(?:googletagmanager|fbq\s*\(|mixpanel|cdn\.segment\.com|segment\.io|segment\.com|"
    r"analytics\.load\s*\(|window\.segment|gtag\s*\(|hotjar|amplitude)",
    re.IGNORECASE,
)

CONSENT_GUARD_RE = re.compile(
    r"(?:cookie_consent|gdpr_consent|gdprconsent|hasconsent|allowtracking|"
    r"opt_in|optin|\bconsent\b|\bcmp\b|onetrust|cookiebot|usercentrics)",
    re.IGNORECASE,
)

UNBOUNDED_RETENTION_RE = re.compile(
    r"(?:retention[_a-z]*\s*[:=]\s*[\"']?(?:forever|unlimited|never|-1|none)[\"']?|"
    r"max[_-]?age\s*[:=]\s*[\"']?(?:unlimited|forever|-1)[\"']?|"
    r"keep[_-]?logs\s*[:=]\s*[\"']?forever[\"']?|"
    r"never[_-]?delete|no[_-]?expiry|"
    r"expire\s*[:=]\s*[\"']?never[\"']?|"
    r"rotate\s*[:=]\s*[\"']?never[\"']?|"
    r"ttl[_a-z]*\s*[:=]\s*[\"']?0\b)",
    re.IGNORECASE,
)

RETENTION_POLICY_MARKERS = re.compile(
    r"(?:retention_days|retention policy|data retention|anonymiz|pseudonymiz|"
    r"auto_delete|delete_after|purge|ttl_days|log retention)",
    re.IGNORECASE,
)

DSR_DOC_MARKERS = re.compile(
    r"(?:right to erasure|right-to-erasure|data subject request|\bdsr\b|\bdsar\b|"
    r"data export|data-export|delete account|account deletion|article 17|article 15|portability)",
    re.IGNORECASE,
)

PRIVACY_FILENAMES = {
    "privacy.md",
    "privacy_policy.md",
    "privacy-policy.md",
}

RESERVED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "localhost",
}

RULE_META: Dict[str, Tuple[str, str]] = {
    "PGG-001": ("CRITICAL", "Luhn-valid payment card number pattern detected"),
    "PGG-002": ("CRITICAL", "US SSN-like identifier detected"),
    "PGG-003": ("HIGH", "Exposed email address in non-fixture data"),
    "PGG-004": ("HIGH", "Phone number exposure in logs or exports"),
    "PGG-005": ("HIGH", "Plain http:// external analytics/tracking endpoint"),
    "PGG-006": ("MEDIUM", "Third-party tracking/ad pixel without consent guard"),
    "PGG-007": ("MEDIUM", "Missing PRIVACY.md or privacy-policy reference in repo root"),
    "PGG-008": ("MEDIUM", "Unbounded log retention or missing deletion/anonymization marker"),
    "PGG-009": ("LOW", "Raw non-loopback IPv4 address logged in config/log file"),
    "PGG-010": ("INFO", "Missing data-export / DSR (right-to-erasure) documentation"),
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    recommendation: str


def luhn_valid(digits: str) -> bool:
    """Return True if digits pass the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _is_card_candidate(raw: str) -> bool:
    digits = re.sub(r"[ -]", "", raw)
    if not luhn_valid(digits):
        return False
    # Avoid flagging plain 13-digit Unix millisecond timestamps without separators
    if len(digits) == 13 and " " not in raw and "-" not in raw and digits.startswith(("16", "17")):
        return False
    return True


def _is_valid_non_loopback_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if any(n < 0 or n > 255 for n in nums):
        return False
    if nums[0] == 127:
        return False
    if ip in ("0.0.0.0", "255.255.255.255"):
        return False
    return True


def _is_reserved_email(email: str) -> bool:
    if "@" not in email:
        return False
    domain = email.rsplit("@", 1)[1].lower().strip(".")
    if domain in RESERVED_EMAIL_DOMAINS:
        return True
    if domain.endswith(".local"):
        return True
    return False


def _is_fixture_path(rel_path: str) -> bool:
    normalized = rel_path.lower().replace("\\", "/")
    parts = normalized.split("/")
    name = parts[-1]
    if any(p in ("tests", "test", "fixtures", "fixture", "mocks", "mock") for p in parts[:-1]):
        return True
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    return False


def redact_pii(text: str) -> str:
    """Strictly replace all detected PII values in text with [REDACTED]."""
    if not text:
        return text

    def _sub_card(match: re.Match) -> str:
        raw = match.group(0)
        return REDACTED if _is_card_candidate(raw) else raw

    def _sub_ip(match: re.Match) -> str:
        raw = match.group(0)
        return REDACTED if _is_valid_non_loopback_ipv4(raw) else raw

    out = CARD_RE.sub(_sub_card, text)
    out = SSN_RE.sub(REDACTED, out)
    out = EMAIL_RE.sub(REDACTED, out)
    out = PHONE_INTL_RE.sub(REDACTED, out)
    out = PHONE_US_RE.sub(REDACTED, out)
    out = IPV4_RE.sub(_sub_ip, out)
    return out


def _clean_snippet(line: str, limit: int = 160) -> str:
    redacted = redact_pii(line.strip())
    # Keep stdout/reports ASCII-safe
    ascii_safe = redacted.encode("ascii", errors="replace").decode("ascii")
    if len(ascii_safe) > limit:
        return ascii_safe[: limit - 3] + "..."
    return ascii_safe


def _iter_target_files(target: Path) -> Tuple[List[Path], bool]:
    if target.is_file():
        return [target], False
    files: List[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(target).parts):
            continue
        if path.suffix.lower() not in SCAN_EXTS and path.name.lower() not in PRIVACY_FILENAMES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    return files, True


def _has_privacy_policy(target: Path, files: Sequence[Path]) -> bool:
    for path in files:
        rel = path.relative_to(target).as_posix().lower()
        if rel in PRIVACY_FILENAMES or rel in ("docs/privacy.md", "docs/privacy-policy.md"):
            return True
    readme = target / "README.md"
    if readme.is_file():
        try:
            text = readme.read_text(encoding="utf-8", errors="replace")
            if re.search(r"(?:privacy\.md|privacy policy|privacy notice)", text, re.IGNORECASE):
                return True
        except OSError:
            pass
    return False


def scan_target(target_path: str) -> Dict[str, object]:
    """Scan a directory or file and return a structured, fully redacted audit report."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    files, is_dir = _iter_target_files(target)
    findings: List[Finding] = []
    saw_retention_marker = False
    saw_dsr_marker = False
    saw_unbounded_retention = False

    for path in files:
        rel = path.name if not is_dir else path.relative_to(target).as_posix()
        ext = path.suffix.lower()
        is_fixture = _is_fixture_path(rel)

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if RETENTION_POLICY_MARKERS.search(content):
            saw_retention_marker = True
        if DSR_DOC_MARKERS.search(content):
            saw_dsr_marker = True

        lines = content.splitlines()
        file_non_reserved_emails = []
        for idx, line in enumerate(lines, start=1):
            if not is_fixture:
                for em in EMAIL_RE.findall(line):
                    if not _is_reserved_email(em):
                        file_non_reserved_emails.append((idx, line))
                        break

        for idx, line in enumerate(lines, start=1):
            # PGG-001: Luhn-valid payment card number
            for m in CARD_RE.finditer(line):
                if _is_card_candidate(m.group(0)):
                    sev, title = RULE_META["PGG-001"]
                    findings.append(
                        Finding(
                            rule_id="PGG-001",
                            severity=sev,
                            title=title,
                            file=rel,
                            line=idx,
                            snippet=_clean_snippet(line),
                            recommendation="Remove raw card number and use payment-processor tokens.",
                        )
                    )
                    break

            # PGG-002: US SSN-like identifier
            if SSN_RE.search(line):
                sev, title = RULE_META["PGG-002"]
                findings.append(
                    Finding(
                        rule_id="PGG-002",
                        severity=sev,
                        title=title,
                        file=rel,
                        line=idx,
                        snippet=_clean_snippet(line),
                        recommendation="Purge SSN-like identifier and replace with an opaque internal ID.",
                    )
                )

            # PGG-004: Phone number exposure in logs/exports/configs
            if ext in CONFIG_LOG_EXTS or (not is_fixture and "phone" in line.lower()):
                if PHONE_INTL_RE.search(line) or PHONE_US_RE.search(line):
                    sev, title = RULE_META["PGG-004"]
                    findings.append(
                        Finding(
                            rule_id="PGG-004",
                            severity=sev,
                            title=title,
                            file=rel,
                            line=idx,
                            snippet=_clean_snippet(line),
                            recommendation="Redact or omit phone numbers from logs and diagnostic exports.",
                        )
                    )

            # PGG-005: Plain http:// external analytics/tracking endpoint
            if HTTP_ANALYTICS_RE.search(line):
                sev, title = RULE_META["PGG-005"]
                findings.append(
                    Finding(
                        rule_id="PGG-005",
                        severity=sev,
                        title=title,
                        file=rel,
                        line=idx,
                        snippet=_clean_snippet(line),
                        recommendation="Switch analytics/tracking endpoint from http:// to https://.",
                    )
                )

            # PGG-006: Third-party tracking/ad pixel without consent guard
            if TRACKER_PIXEL_RE.search(line):
                win_start = max(0, idx - 6)
                win_end = min(len(lines), idx + 5)
                window_text = "\n".join(lines[win_start:win_end])
                if not CONSENT_GUARD_RE.search(window_text):
                    sev, title = RULE_META["PGG-006"]
                    findings.append(
                        Finding(
                            rule_id="PGG-006",
                            severity=sev,
                            title=title,
                            file=rel,
                            line=idx,
                            snippet=_clean_snippet(line),
                            recommendation="Gate tracking/ad pixel behind an explicit user consent guard.",
                        )
                    )

            # PGG-008: Explicit unbounded log retention
            if UNBOUNDED_RETENTION_RE.search(line):
                saw_unbounded_retention = True
                sev, title = RULE_META["PGG-008"]
                findings.append(
                    Finding(
                        rule_id="PGG-008",
                        severity=sev,
                        title=title,
                        file=rel,
                        line=idx,
                        snippet=_clean_snippet(line),
                        recommendation="Set a finite retention window and automated deletion/anonymization job.",
                    )
                )

            # PGG-009: Raw non-loopback IPv4 logged in config/log files
            if ext in CONFIG_LOG_EXTS:
                for ip in IPV4_RE.findall(line):
                    if _is_valid_non_loopback_ipv4(ip):
                        sev, title = RULE_META["PGG-009"]
                        findings.append(
                            Finding(
                                rule_id="PGG-009",
                                severity=sev,
                                title=title,
                                file=rel,
                                line=idx,
                                snippet=_clean_snippet(line),
                                recommendation="Truncate or hash IPv4 addresses before logging or committing configs.",
                            )
                        )
                        break

        # PGG-003: Exposed email address list / PII dump in non-fixture data
        if file_non_reserved_emails and (ext in DATA_EXTS or len(file_non_reserved_emails) >= 2):
            sev, title = RULE_META["PGG-003"]
            for idx, line in file_non_reserved_emails:
                findings.append(
                    Finding(
                        rule_id="PGG-003",
                        severity=sev,
                        title=title,
                        file=rel,
                        line=idx,
                        snippet=_clean_snippet(line),
                        recommendation="Remove exposed email dumps; use RFC 2606 example.com in fixtures.",
                    )
                )

    # Repo-level documentation / policy checks (directories only)
    if is_dir:
        if not _has_privacy_policy(target, files):
            sev, title = RULE_META["PGG-007"]
            findings.append(
                Finding(
                    rule_id="PGG-007",
                    severity=sev,
                    title=title,
                    file=".",
                    line=0,
                    snippet="No PRIVACY.md or privacy-policy reference found in repo root.",
                    recommendation="Add PRIVACY.md documenting data categories, lawful basis, and subprocessors.",
                )
            )
        if not saw_retention_marker and not saw_unbounded_retention:
            sev, title = RULE_META["PGG-008"]
            findings.append(
                Finding(
                    rule_id="PGG-008",
                    severity=sev,
                    title=title,
                    file=".",
                    line=0,
                    snippet="No retention, anonymization, or deletion policy marker found.",
                    recommendation="Document explicit retention durations and deletion/anonymization rules.",
                )
            )
        if not saw_dsr_marker:
            sev, title = RULE_META["PGG-010"]
            findings.append(
                Finding(
                    rule_id="PGG-010",
                    severity=sev,
                    title=title,
                    file=".",
                    line=0,
                    snippet="No data-export or DSR (right-to-erasure) documentation found.",
                    recommendation="Add a DSR section explaining data export and account deletion procedures.",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.file, f.line))

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    penalty = 0
    for f in findings:
        counts[f.severity] += 1
        penalty += SEVERITY_PENALTY[f.severity]

    score = max(0, 100 - penalty)
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 and counts["MEDIUM"] == 0 else "WARN"
    if counts["CRITICAL"] > 0 or counts["HIGH"] > 0:
        status = "FAIL"

    return {
        "tool": "privacy-gdpr-guard",
        "version": "1.0.0",
        "target": target.name,
        "files_scanned": len(files),
        "score": score,
        "status": status,
        "redaction_token": REDACTED,
        "severity_counts": counts,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def render_text(report: Dict[str, object]) -> str:
    counts = report["severity_counts"]
    lines = [
        "Privacy GDPR Guard Report (YouraLabs)",
        f"Target: {report['target']} | Files scanned: {report['files_scanned']}",
        f"Privacy Readiness Score: {report['score']}/100 | Status: {report['status']}",
        (
            f"Findings: {report['total_findings']} "
            f"(CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} "
            f"MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFO']})"
        ),
    ]
    findings = report["findings"]
    if not findings:
        lines.append("PASS: No privacy or PII exposure risks detected.")
        return "\n".join(lines) + "\n"

    lines.append("-" * 72)
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        lines.append(f"[{f['severity']}] {f['rule_id']} {f['title']} ({loc})")
        lines.append(f"  Snippet: {f['snippet']}")
        lines.append(f"  Fix: {f['recommendation']}")
    return "\n".join(lines) + "\n"


def render_md(report: Dict[str, object]) -> str:
    counts = report["severity_counts"]
    lines = [
        "# Privacy GDPR Guard Report",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Files scanned:** {report['files_scanned']}",
        f"- **Privacy Readiness Score:** **{report['score']}/100**",
        f"- **Status:** `{report['status']}`",
        f"- **Redaction:** All detected PII masked as `{REDACTED}`",
        "",
        "## Severity Summary",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO | Total |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | "
            f"{counts['LOW']} | {counts['INFO']} | {report['total_findings']} |"
        ),
        "",
    ]
    findings = report["findings"]
    if not findings:
        lines.append("No privacy or PII exposure risks detected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "## Findings (Redacted)",
        "",
        "| Severity | Rule | Location | Finding | Snippet |",
        "| --- | --- | --- | --- | --- |",
    ])
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        safe_snip = str(f["snippet"]).replace("|", "\\|").replace("`", "'")
        lines.append(
            f"| `{f['severity']}` | `{f['rule_id']}` | `{loc}` | {f['title']} | `{safe_snip}` |"
        )
    lines.append("")
    return "\n".join(lines)


def render_json(report: Dict[str, object]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=True) + "\n"


def render_html(report: Dict[str, object]) -> str:
    esc = html_lib.escape
    counts = report["severity_counts"]
    score = int(report["score"])
    if score >= 85:
        score_color = "#15803d"
    elif score >= 60:
        score_color = "#b45309"
    else:
        score_color = "#b91c1c"

    badge_colors = {
        "CRITICAL": ("#fee2e2", "#991b1b"),
        "HIGH": ("#ffedd5", "#9a3412"),
        "MEDIUM": ("#fef3c7", "#92400e"),
        "LOW": ("#e0f2fe", "#075985"),
        "INFO": ("#f1f5f9", "#334155"),
    }

    rows_html = []
    for f in report["findings"]:
        bg, fg = badge_colors.get(f["severity"], ("#f1f5f9", "#334155"))
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        rows_html.append(
            "<tr>"
            f"<td><span class=\"badge\" style=\"background:{bg};color:{fg};\">{esc(f['severity'])}</span></td>"
            f"<td><code>{esc(f['rule_id'])}</code></td>"
            f"<td><code>{esc(loc)}</code></td>"
            f"<td>{esc(f['title'])}<div class=\"fix\">{esc(f['recommendation'])}</div></td>"
            f"<td><code>{esc(f['snippet'])}</code></td>"
            "</tr>"
        )

    findings_block = (
        "<p class=\"empty\">PASS -- No privacy or PII exposure risks detected.</p>"
        if not rows_html
        else (
            "<table><thead><tr>"
            "<th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Redacted Snippet</th>"
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table>"
        )
    )

    total_for_bar = max(1, int(report["total_findings"]))
    bars_html = []
    bar_palette = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#0284c7",
        "INFO": "#64748b",
    }
    for sev in SEVERITY_ORDER:
        val = int(counts[sev])
        pct = round((val / total_for_bar) * 100, 1) if report["total_findings"] else 0.0
        bars_html.append(
            "<div class=\"bar-row\">"
            f"<span class=\"bar-label\">{sev}</span>"
            "<div class=\"bar-track\">"
            f"<div class=\"bar-fill\" style=\"width:{pct}%;background:{bar_palette[sev]};\"></div>"
            "</div>"
            f"<span class=\"bar-count\">{val}</span>"
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Privacy GDPR Guard Report - {esc(str(report['target']))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px; margin-bottom: 18px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #1e293b; }}
  .meta {{ color: #475569; font-size: 13px; }}
  .score-row {{ display: flex; align-items: center; gap: 18px; margin-top: 12px; }}
  .score-num {{ font-size: 38px; font-weight: 700; color: {score_color}; min-width: 120px; }}
  .score-track {{ flex: 1; height: 14px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }}
  .score-fill {{ height: 100%; width: {score}%; background: {score_color}; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 6px 0; font-size: 12px; }}
  .bar-label {{ width: 70px; font-weight: 600; color: #334155; }}
  .bar-track {{ flex: 1; height: 10px; background: #f1f5f9; border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; }}
  .bar-count {{ width: 32px; text-align: right; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; color: #334155; font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 2px 4px; border-radius: 4px; word-break: break-word; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .fix {{ color: #475569; font-size: 12px; margin-top: 3px; }}
  .empty {{ color: #15803d; font-weight: 600; margin: 0; }}
  .footer {{ color: #64748b; font-size: 12px; text-align: center; margin-top: 12px; }}
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <h1>Privacy GDPR Guard Report</h1>
    <div class="meta">Target: <strong>{esc(str(report['target']))}</strong> | Files scanned: {report['files_scanned']} | Status: <strong>{esc(str(report['status']))}</strong> | Auto-redaction: <code>{REDACTED}</code></div>
    <div class="score-row">
      <div class="score-num">{score}/100</div>
      <div class="score-track"><div class="score-fill"></div></div>
    </div>
  </div>
  <div class="card">
    <h2>Severity Breakdown ({report['total_findings']} total)</h2>
    {"".join(bars_html)}
  </div>
  <div class="card">
    <h2>Findings (All PII Redacted)</h2>
    {findings_block}
  </div>
  <div class="footer">Generated offline by YouraLabs privacy-gdpr-guard v1.0.0 (MIT License). Technical readiness check, not legal advice.</div>
</div>
</body>
</html>
"""


def should_fail(report: Dict[str, object], threshold: Optional[str]) -> bool:
    if not threshold:
        return False
    sev_upper = threshold.upper()
    if sev_upper not in SEVERITY_RANK:
        return False
    max_rank = SEVERITY_RANK[sev_upper]
    counts = report["severity_counts"]
    for sev, rank in SEVERITY_RANK.items():
        if rank <= max_rank and counts.get(sev, 0) > 0:
            return True
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline PII exposure and GDPR privacy compliance scanner (YouraLabs)."
    )
    parser.add_argument("target", help="Directory or file path to audit")
    parser.add_argument(
        "--format",
        choices=["text", "md", "json", "html"],
        default="text",
        help="Output report format (default: text)",
    )
    parser.add_argument("--out", help="Write UTF-8 report to file path instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info"],
        default=None,
        help="Exit with code 1 when any finding meets or exceeds this severity",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = scan_target(args.target)
    except FileNotFoundError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    renderers = {
        "text": render_text,
        "md": render_md,
        "json": render_json,
        "html": render_html,
    }
    output = renderers[args.format](report)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    return 1 if should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
