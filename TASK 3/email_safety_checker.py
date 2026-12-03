"""Flag common warning signs in email text without opening any links."""

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlparse


URGENCY_PATTERN = re.compile(
    r"\b(?:urgent|immediately|act now|as soon as possible|"
    r"within\s+\d+\s+(?:minutes?|hours?|days?)|today only|final notice|"
    r"account (?:will be|has been) suspended|avoid (?:account )?closure)\b",
    re.IGNORECASE,
)

SENSITIVE_REQUEST_PATTERN = re.compile(
    r"\b(?:send|share|provide|reply with|enter|submit|confirm|verify|update|"
    r"disclose)\b[^.!?\r\n]{0,80}\b(?:passwords?|passcodes?|PINs?|"
    r"(?:one[- ]time|verification|security|MFA|2FA) codes?|"
    r"social security numbers?|SSNs?|tax IDs?|"
    r"(?:credit|debit) card numbers?|CVVs?|bank details|"
    r"bank account details|routing numbers?)\b",
    re.IGNORECASE,
)

LINK_PATTERN = re.compile(r"\b(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
TRAILING_URL_PUNCTUATION = ".,;:!?)]}\"'"


def extract_domains(content: str) -> set[str]:
    domains = set()
    for match in LINK_PATTERN.findall(content):
        candidate = match.rstrip(TRAILING_URL_PUNCTUATION)
        url = candidate if "://" in candidate else f"https://{candidate}"
        hostname = urlparse(url).hostname
        if hostname:
            domains.add(hostname.lower().rstrip("."))
    return domains


def analyze_email(content: str, trusted_domains: list[str] | None = None) -> list[str]:
    """Return warning reasons found in the supplied email text."""
    warnings = []

    if URGENCY_PATTERN.search(content):
        warnings.append("Uses urgency or pressure language.")

    if SENSITIVE_REQUEST_PATTERN.search(content):
        warnings.append("Appears to request sensitive information.")

    domains = extract_domains(content)
    if domains:
        trusted = {
            domain.strip().lower().lstrip(".").rstrip(".")
            for domain in (trusted_domains or [])
            if domain.strip()
        }
        unknown = sorted(
            domain
            for domain in domains
            if not any(domain == allowed or domain.endswith(f".{allowed}") for allowed in trusted)
        )
        if unknown:
            warnings.append(
                "Contains links to domains not on your trusted list: "
                + ", ".join(unknown)
                + "."
            )

    return warnings


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Scan email text for common warning signs. Links are only inspected "
            "as text; they are never opened."
        )
    )
    parser.add_argument(
        "email_file",
        nargs="?",
        type=Path,
        help="UTF-8 text file to scan (reads standard input if omitted)",
    )
    parser.add_argument(
        "--trusted-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="domain to treat as trusted; may be supplied more than once",
    )
    args = parser.parse_args()

    content = args.email_file.read_text(encoding="utf-8") if args.email_file else sys.stdin.read()
    warnings = analyze_email(content, args.trusted_domain)

    if warnings:
        print("FLAGGED: This email has potentially unsafe signs.")
        for warning in warnings:
            print(f"- {warning}")
    else:
        print("No common warning signs detected. This does not guarantee the email is safe.")


if __name__ == "__main__":
    main()
