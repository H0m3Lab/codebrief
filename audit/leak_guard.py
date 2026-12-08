#!/usr/bin/env python3
"""Refuse to publish an audit report that contains the agents' own credentials (or anything token-shaped).

usage: leak_guard.py REPORT [CREDENTIAL_FILE_OR_DIR ...]   exit 0 = clean, 3 = withheld (reason on stdout)

The agents read repository content that someone else may have written. If that content talks an agent into
reading its login files, the values must not reach the report, which is published (email, LAN page).
"""
import json
import os
import re
import sys

MIN_LEN = 16
TOKEN_SHAPES = [
    (r"sk-ant-[A-Za-z0-9_-]{20,}", "Anthropic key/token"),
    (r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}", "OpenAI key"),
    (r"\bya29\.[A-Za-z0-9_-]{20,}", "Google OAuth token"),
    (r"\b1//[A-Za-z0-9_-]{20,}", "Google refresh token"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}", "GitHub token"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
]


def strings_in(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from strings_in(k)
            yield from strings_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings_in(v)


def secret_values(paths):
    """Every string of MIN_LEN+ characters in the credential files (JSON values, or whole lines of other files)."""
    found = set()
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in names]
        elif os.path.isfile(p):
            files.append(p)
    for f in files:
        try:
            if os.path.getsize(f) > 2_000_000:
                continue
            with open(f, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        try:
            values = list(strings_in(json.loads(text)))
        except ValueError:
            values = text.splitlines()
        found |= {v.strip() for v in values if len(v.strip()) >= MIN_LEN and not v.strip().startswith(("http", "/"))}
    return found


def check(report, secrets):
    for s in secrets:
        if s in report:
            return "contains a value from the agent's credential files"
    for pattern, what in TOKEN_SHAPES:
        if re.search(pattern, report):
            return f"contains something shaped like a {what}"
    return None


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    with open(argv[1], encoding="utf-8", errors="ignore") as fh:
        report = fh.read()
    why = check(report, secret_values(argv[2:]))
    if why:
        print(f"report withheld: it {why}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
