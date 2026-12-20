import argparse
import csv
import re
import shutil
import subprocess
import sys
import json
import time
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable


EMAIL_RE = re.compile(
    r"^(?=.{1,254}$)(?=.{1,64}@)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)

ROLE_PREFIXES = {
    "admin", "administrator", "billing", "careers", "contact", "finance",
    "help", "hello", "hr", "info", "legal", "marketing", "news", "office",
    "operations", "postmaster", "sales", "security", "service", "support",
    "team", "webmaster",
}

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "dispostable.com", "guerrillamail.com",
    "guerrillamail.net", "mailinator.com", "maildrop.cc", "mohmal.com",
    "tempmail.com", "temp-mail.org", "throwawaymail.com", "yopmail.com",
}

_disposable_file = os.getenv("DISPOSABLE_DOMAINS_FILE")
if _disposable_file:
    try:
        with open(_disposable_file, "r", encoding="utf-8") as domains_file:
            DISPOSABLE_DOMAINS.update(
                line.strip().lower()
                for line in domains_file
                if line.strip() and not line.startswith("#")
            )
    except OSError as exc:
        print(f"Warning: could not load disposable domains file: {exc}", file=sys.stderr)

FREE_EMAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "live.com", "icloud.com",
    "yahoo.com", "proton.me", "protonmail.com", "aol.com",
    "msn.com", "office365.com", "microsoft.com",
}

COMMON_DOMAIN_TYPOS = {
    "gmial.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gmail.con": "gmail.com",
    "outlok.com": "outlook.com",
    "outlook.con": "outlook.com",
    "hotmal.com": "hotmail.com",
    "hotmai.com": "hotmail.com",
    "yaho.com": "yahoo.com",
    "yahoo.con": "yahoo.com",
    "mirvosoft.com": "microsoft.com",
    "microsft.com": "microsoft.com",
    "microsof.com": "microsoft.com",
    "microsoft.con": "microsoft.com",
    "outlookcom": "outlook.com",
}

_mx_cache: dict[str, tuple[float, tuple[bool, list[str], str | None]]] = {}
MX_CACHE_SECONDS = 6 * 60 * 60


@dataclass
class ValidationResult:
    email: str
    valid: bool
    syntax_valid: bool
    domain: str
    disposable: bool
    role_account: bool
    mx_valid: bool | None
    mx_records: list[str]
    free_provider: bool
    domain_typo_suggestion: str | None
    catch_all: bool | None
    confidence: str
    mailbox_status: str
    opt_in_verified: bool
    reason: str


def normalize_email(email: str) -> str:
    if not isinstance(email, str):
        raise TypeError("email must be a string")
    return email.strip().lower()


def is_disposable_domain(domain: str) -> bool:
    domain = domain.rstrip(".").lower()
    return any(
        domain == disposable or domain.endswith("." + disposable)
        for disposable in DISPOSABLE_DOMAINS
    )


def check_syntax(email: str) -> bool:
    if not EMAIL_RE.fullmatch(email):
        return False
    local = email.rsplit("@", 1)[0]
    if ".." in local or local.startswith(".") or local.endswith("."):
        return False
    return True


def lookup_mx(domain: str) -> tuple[bool, list[str], str | None]:
    cached = _mx_cache.get(domain)
    if cached and time.monotonic() - cached[0] < MX_CACHE_SECONDS:
        return cached[1]

    result: tuple[bool, list[str], str | None]
    try:
        import dns.resolver

        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
        records = sorted(str(answer.exchange).rstrip(".") for answer in answers)
        result = (bool(records), records, None)
    except ImportError:
        dig = shutil.which("dig")
        if dig:
            try:
                output = subprocess.run(
                    [dig, "+short", "MX", domain],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                ).stdout.strip()
                records = sorted(
                    line.split()[-1].rstrip(".")
                    for line in output.splitlines()
                    if line.strip()
                )
                result = (bool(records), records, None)
            except (OSError, subprocess.TimeoutExpired):
                result = (False, [], "MX lookup timed out")
        else:
            result = (False, [], "MX lookup unavailable: install dnspython")
    except Exception as exc:
        result = (False, [], str(exc))

    _mx_cache[domain] = (time.monotonic(), result)
    return result


def validate_email(email: str, check_mx: bool = True) -> ValidationResult:
    if not isinstance(email, str):
        return ValidationResult(
            email="",
            valid=False,
            syntax_valid=False,
            domain="",
            disposable=False,
            role_account=False,
            mx_valid=None,
            mx_records=[],
            free_provider=False,
            domain_typo_suggestion=None,
            catch_all=None,
            confidence="high",
            mailbox_status="Likely invalid",
            opt_in_verified=False,
            reason="Email must be a string",
        )
    email = normalize_email(email)
    syntax_valid = check_syntax(email)
    domain = email.rsplit("@", 1)[1] if "@" in email else ""
    disposable = is_disposable_domain(domain)
    local = email.rsplit("@", 1)[0] if "@" in email else ""
    role_account = local.split("+", 1)[0] in ROLE_PREFIXES
    mx_valid = None
    mx_records: list[str] = []
    free_provider = domain in FREE_EMAIL_DOMAINS
    domain_typo_suggestion = COMMON_DOMAIN_TYPOS.get(domain)
    catch_all = None
    confidence = "unknown"
    mailbox_status = "Mailbox existence unknown"
    opt_in_verified = False
    reason = ""

    if not syntax_valid:
        reason = "Invalid email syntax"
        confidence = "high"
    elif disposable:
        reason = "Disposable email domain"
        confidence = "high"
    elif domain_typo_suggestion:
        reason = f"Possible domain typo; did you mean {domain_typo_suggestion}?"
        confidence = "high"
    elif check_mx:
        mx_valid, mx_records, lookup_error = lookup_mx(domain)
        if lookup_error:
            reason = lookup_error
            confidence = "unknown"
        elif not mx_valid:
            reason = "Domain has no MX records"
            confidence = "high"
        else:
            confidence = "medium"

    valid = (
        syntax_valid
        and not disposable
        and domain_typo_suggestion is None
        and (not check_mx or mx_valid is True)
    )
    if valid:
        reason = "Likely deliverable"
        mailbox_status = "Likely deliverable; mailbox existence unknown"
    elif syntax_valid and not disposable and check_mx and mx_valid is True:
        confidence = "medium"
    elif not syntax_valid:
        mailbox_status = "Likely invalid"
    elif disposable:
        mailbox_status = "Likely invalid"
    elif domain_typo_suggestion:
        mailbox_status = "Likely invalid"
    elif check_mx and mx_valid is False:
        mailbox_status = "Likely invalid"

    return ValidationResult(
        email=email,
        valid=valid,
        syntax_valid=syntax_valid,
        domain=domain,
        disposable=disposable,
        role_account=role_account,
        mx_valid=mx_valid,
        mx_records=mx_records,
        free_provider=free_provider,
        domain_typo_suggestion=domain_typo_suggestion,
        catch_all=catch_all,
        confidence=confidence,
        mailbox_status=mailbox_status,
        opt_in_verified=opt_in_verified,
        reason=reason,
    )


def validate_file(input_path: Path, output_path: Path | None = None,
                  check_mx: bool = True) -> list[dict]:
    if input_path.stat().st_size > 25 * 1024 * 1024:
        raise ValueError("Input file exceeds 25 MB")
    results = []
    seen = set()
    if input_path.suffix.lower() == ".txt":
        addresses = [
            address
            for line in input_path.read_text(encoding="utf-8-sig").splitlines()
            for address in re.split(r"[\s,;]+", line)
            if address.strip()
        ]
        for row_number, value in enumerate(addresses[:10000], start=1):
            normalized = normalize_email(value)
            result = asdict(validate_email(normalized, check_mx=check_mx))
            duplicate = bool(normalized) and normalized in seen
            seen.add(normalized)
            result.update({
                "row_number": row_number,
                "original": value,
                "duplicate": duplicate,
            })
            results.append(result)
    else:
        with input_path.open("r", newline="", encoding="utf-8-sig") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames:
                raise ValueError("CSV is empty")

            email_column = next(
                (name for name in reader.fieldnames
                 if name and name.strip().lower() in {"email", "e-mail", "email_address"}),
                reader.fieldnames[0],
            )

            for row_number, row in enumerate(reader, start=2):
                if len(results) >= 10000:
                    break
                value = row.get(email_column, "")
                normalized = normalize_email(value)
                result = asdict(validate_email(normalized, check_mx=check_mx))
                duplicate = bool(normalized) and normalized in seen
                seen.add(normalized)
                result.update({
                    "row_number": row_number,
                    "original": value,
                    "duplicate": duplicate,
                })
                results.append(result)
                if len(results) >= 10000:
                    break

    if output_path:
        with output_path.open("w", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=list(results[0]) if results else [])
            if results:
                writer.writeheader()
                writer.writerows(results)

    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Authorized-use email syntax, domain, and MX validator. "
            "Use only with permission; the user is responsible for compliance."
        )
    )
    parser.add_argument("email", nargs="*", help="One or more email addresses")
    parser.add_argument("--no-mx", action="store_true", help="Skip DNS/MX checks")
    parser.add_argument("--csv", type=Path, help="Input CSV or TXT file")
    parser.add_argument("--output", type=Path, help="Output CSV file")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.csv:
        try:
            results = validate_file(args.csv, args.output, check_mx=not args.no_mx)
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if not args.output:
            import json
            print(json.dumps(results, indent=2) if args.json else
                  "\n".join(f"{r['email']}: {r['reason']}" for r in results))
        else:
            print(f"Wrote {len(results)} results to {args.output}")
        return 0

    if not args.email:
        build_parser().print_help()
        return 1

    addresses = args.email
    if len(addresses) == 1 and ("," in addresses[0] or "\n" in addresses[0]):
        addresses = [item.strip() for item in re.split(r"[,\n]", addresses[0]) if item.strip()]

    results = [validate_email(address, check_mx=not args.no_mx) for address in addresses]
    if args.json:
        import json
        print(json.dumps([asdict(result) for result in results], indent=2))
    else:
        for result in results:
            print(f"{result.email}: {'valid' if result.valid else 'invalid'}")
            print(f"  Reason: {result.reason}")
        print(f"\nProcessed {len(results)} address(es)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

