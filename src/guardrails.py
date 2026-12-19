#!/usr/bin/env python3
"""Shift-left repository hygiene and secret-pattern scanner."""

import argparse
import re
from pathlib import Path
from typing import List, Tuple

SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"AIza[0-9A-Za-z-_]{30,38}"), "Google API Key"),
    (re.compile(r"\bsk-[a-zA-Z0-9]{32,64}"), "OpenAI API Key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub Token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub Fine-Grained PAT"),
    (re.compile(r"\btskey-[a-z]+-[A-Za-z0-9-]+\b"), "Tailscale Auth Key"),
    (re.compile(r"\bcfut_[A-Za-z0-9]{20,}\b"), "Cloudflare API Token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private Key Header"),
    (re.compile(r"https://[^/\s@]+@github\.com|https://[^/\s:@]+:[^/\s@]+@[^\s/]+"), "Authenticated HTTPS URL"),
]


def audit_file(path: Path, max_lines: int = 500) -> List[str]:
    """Audit a single file for LF endings, zero BOM, <max_lines ceiling, and secrets."""
    raw = path.read_bytes()
    errors: List[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append("UTF-8 BOM detected")
    if b"\r\n" in raw:
        errors.append("CRLF line endings detected")
    text = raw.decode("utf-8", errors="replace")
    if len(text.splitlines()) >= max_lines:
        errors.append(f"Must stay strictly under {max_lines} line modular ceiling")
    for pat, label in SECRET_PATTERNS:
        if pat.search(text):
            errors.append(f"Potential plaintext secret detected: {label}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Run shift-left hygiene guardrails.")
    parser.add_argument("paths", nargs="+", type=Path, help="Files to audit")
    args = parser.parse_args()
    failed = 0
    for path in args.paths:
        errs = audit_file(path)
        if errs:
            failed += 1
            print(f"[FAIL] {path}: {'; '.join(errs)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
