#!/usr/bin/env python3
"""Refuse to publish an audit report that contains the agents' own credentials (or anything token-shaped).

usage: leak_guard.py REPORT [CREDENTIAL_FILE_OR_DIR ...]   exit 0 = clean, 3 = withheld (reason on stdout)

The agents read repository content that someone else may have written. If that content talks an agent into
reading its login files, the values must not reach the report, which is published (email, LAN page).
"""
# Called by weekly-audit.sh after each agent, before the report is copied anywhere. It only reads: the report
# (untrusted) and the login files named on the command line. A match prints which kind it was, never the value.
# Proven: tests/test_leak_guard.py. Not caught: a value the agent changed first (split up, encoded).
# The text at the top of this file is also the command's help output.
import json
import os
import re
import sys

# Shorter strings ("chatgpt", an account name) are not secrets and would block normal reports.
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


# Every string inside a JSON value, names of fields included.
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


# Web addresses and paths are left out: they are in login files too, but a report may quote them. A login
# file that exists but can't be read, or is over 2 MB, withholds the report: nobody could say whether it leaked. A missing
# one is fine (that agent isn't installed). Proven: tests/test_leak_guard.py test_unreadable_login_file_withholds.
def secret_values(paths):
    """Every string of MIN_LEN+ characters in the credential files (JSON values, or whole lines of other files)."""
    found = set()
    files = []
    for p in paths:
        if os.path.isdir(p):
            def refuse(e):
                raise ValueError(f"{os.path.basename(e.filename or p)} could not be opened")
            for root, _, names in os.walk(p, onerror=refuse):
                files += [os.path.join(root, n) for n in names]
        elif os.path.isfile(p):
            files.append(p)
        elif os.path.lexists(p):
            raise ValueError(f"{os.path.basename(p)} is not a normal file")
    for f in files:
        try:
            if os.path.getsize(f) > 2_000_000:
                raise ValueError(f"{os.path.basename(f)} is too big to check")
            with open(f, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            raise ValueError(f"{os.path.basename(f)} could not be read") from None
        try:
            values = list(strings_in(json.loads(text)))
        except ValueError:
            values = text.splitlines()
        found |= {v.strip() for v in values if len(v.strip()) >= MIN_LEN and not v.strip().startswith(("http", "/"))}
    return found


# The reason to withhold the report, or None when it is clean.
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
    try:
        why = check(report, secret_values(argv[2:]))
    except ValueError as e:
        why = f"could not be checked against the agents' logins ({e})"
    if why:
        print(f"report withheld: it {why}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
