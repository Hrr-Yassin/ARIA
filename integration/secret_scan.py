"""Fail when a tracked or new file contains something that looks like a credential.

    python -m integration.secret_scan            # whole repository
    python -m integration.secret_scan --against main   # only files changed since a revision

Prints rule, file and line only, never the value. Synthetic fixtures are allowed one exact
line at a time (digest of the line), so editing an allowed line needs a new review. Values
from a local .env are compared in memory and must not appear in any scanned file.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ALLOWED = Path(__file__).with_name('secret_scan_allowed.json')
RULES = {
    'private key': r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----',
    'openrouter key': r'sk-or-v1-[0-9a-f]{20,}', 'generic secret key': r'\bsk-[A-Za-z0-9]{20,}',
    'payment secret': r'\b[sr]k_live_[A-Za-z0-9]{16,}', 'cloud access key': r'\bAKIA[0-9A-Z]{16}\b',
    'source host token': r'\bgh[pousr]_[A-Za-z0-9]{30,}', 'chat token': r'\bxox[abprs]-[A-Za-z0-9-]{20,}',
    'json web token': r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
    'google key': r'\bAIza[0-9A-Za-z_-]{30,}', 'fernet key': r'(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}=(?![A-Za-z0-9_=-])',
    'credentials in url': r'[a-z][a-z+]*://[^/\s:@\'"{}]+:[^/\s:@\'"{}]+@[^/\s\'"]+', 'bearer token': r'[Bb]earer [A-Za-z0-9._-]{20,}',
    'assigned secret': r'(?i)\b(?:password|passwd|secret|api_key|token)\b\s*[:=]\s*[\'"][^\'"\s{}$]{12,}[\'"]',
}
BINARY = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.woff', '.woff2', '.jar', '.pdf', '.gz', '.zip'}


def line_digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode()).hexdigest()[:16]


def files(against: str | None) -> list[str]:
    run = lambda *args: subprocess.run(['git', *args], check=True, capture_output=True, text=True).stdout.splitlines()
    names = run('diff', '--name-only', '--diff-filter=d', against) if against else run('ls-files')
    return sorted({*names, *run('ls-files', '--others', '--exclude-standard')})


def environment_values() -> dict[str, str]:
    values = {}
    path = Path('.env')
    for line in path.read_text().splitlines() if path.is_file() else ():
        name, separator, value = line.partition('=')
        value = value.strip().strip('"\'')
        if (separator and len(value) >= 16 and re.search(r'KEY|TOKEN|SECRET|PASS|DATABASE_URL|REDIS_URL', name)
                and ('://' not in value or '@' in value)):  # a URL without credentials is not a secret
            values[name.strip()] = value
    return values


def scan(names: list[str]) -> list[tuple[str, str, int, str]]:
    found, private = [], environment_values()
    for name in names:
        path = Path(name)
        if path.suffix.lower() in BINARY or not path.is_file() or path.stat().st_size > 3_000_000 or path == ALLOWED:
            continue
        for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
            if len(line) > 20_000:
                continue  # minified bundles are built from scanned sources
            for rule, pattern in RULES.items():
                if re.search(pattern, line):
                    found.append((rule, name, number, line_digest(line)))
            found.extend(('environment value ' + key, name, number, '') for key, value in private.items() if value in line)
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--against')
    parser.add_argument('--record', metavar='REASON', help='allow every current finding after reviewing it (never environment values)')
    arguments = parser.parse_args()
    names = files(arguments.against)
    allowed = json.loads(ALLOWED.read_text()) if ALLOWED.is_file() else []
    known = {(item['rule'], item['file'], item['line_sha256']) for item in allowed}
    findings = [item for item in scan(names) if (item[0], item[1], item[3]) not in known]
    if arguments.record:
        for rule, name, _, digest in findings:
            if digest:
                allowed.append({'rule': rule, 'file': name, 'line_sha256': digest, 'reason': arguments.record})
        ALLOWED.write_text(json.dumps(sorted({json.dumps(i, sort_keys=True): i for i in allowed}.values(), key=lambda i: (i['file'], i['rule'], i['line_sha256'])), indent=1) + '\n')
        findings = [item for item in findings if not item[3]]
    for rule, name, number, _ in findings:
        print(f'{rule}: {name}:{number}')
    print(f'{len(names)} files scanned, {len(allowed)} reviewed synthetic lines, {len(findings)} unreviewed findings')
    return bool(findings)


if __name__ == '__main__':
    sys.exit(main())
