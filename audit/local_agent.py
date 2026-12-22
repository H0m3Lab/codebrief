#!/usr/bin/env python3
"""Weekly audit: the local model's turn (standard library only).

A local model usually has no file tools, so this helper sends it the code instead: each repository's text files, in
parts of at most CODEBRIEF_LOCAL_MAX_CHARS characters, to an OpenAI-compatible chat endpoint (for example Ollama's
http://<host>:11434/v1/chat/completions). The model gets no tools at all; it only sees what is sent here, and this
helper reads only regular files inside the repositories folder (never a symlink, never .git).
The answers are merged into the runner's fixed Markdown format on stdout.

  local_agent.py <repos folder> <prompt file> > report.md

Settings (environment): CODEBRIEF_LOCAL_URL (required), CODEBRIEF_LOCAL_MODEL, CODEBRIEF_LOCAL_MAX_CHARS (60000),
CODEBRIEF_LOCAL_TIMEOUT (seconds per request, 1800). Any failed request fails the run, so the week is skipped with
the reason instead of publishing a partial audit.
"""
# Called by weekly-audit.sh for the agent "local". Untrusted: every file in the repositories and the model's answer.
# The text at the top of this file is also the command's help output.
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "dist", "build", "vendor", "__pycache__", ".venv"}
SKIP_FILES = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|go\.sum|Cargo\.lock)$")
MAX_FILE = 200_000
ROW = re.compile(r"^\|\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*\|")


# Too big, binary and non-UTF-8 files are left out; `skipped` (a list) gets the names of the too big and non-UTF-8 ones. The symlink check stops a repository from pulling
# in a file from outside. Proven: tests/test_local_agent.py test_only_regular_text_files_inside_the_repo_are_sent.
def repo_files(repo, skipped=None):
    """[(relative path, text)] of the regular text files inside repo, in a stable order. Symlinks are never followed."""
    root = repo.resolve()
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink() or not p.is_file() or SKIP_FILES.search(rel):
                continue
            if not p.resolve().is_relative_to(root):
                continue
            data = p.read_bytes()[:MAX_FILE + 1]
            if b"\0" in data[:8192]:
                continue                       # binary
            if len(data) > MAX_FILE:           # too big for a part
                if skipped is not None:
                    skipped.append(rel)
                continue
            try:
                out.append((rel, data.decode("utf-8")))
            except UnicodeDecodeError:
                if skipped is not None:
                    skipped.append(rel)
    return out


def parts(files, limit):
    """Pack files into parts of at most `limit` characters; a file longer than a part is cut, saying so."""
    out, cur, size = [], [], 0
    for rel, text in files:
        block = f"----- {rel} -----\n{text}\n"
        if len(block) > limit:
            block = block[:limit - 40] + "\n[... file cut here ...]\n"
        if cur and size + len(block) > limit:
            out.append("".join(cur))
            cur, size = [], 0
        cur.append(block)
        size += len(block)
    if cur:
        out.append("".join(cur))
    return out


# One request to the model; returns its answer text. Any error is raised and ends the run in main().
def ask(url, model, system, user, timeout):
    body = {"model": model, "stream": False, "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read(5_000_000).decode("utf-8"))
    return str(data["choices"][0]["message"]["content"] or "")


# Only table rows and question bullets are kept, with a length cap, so chatter never reaches the report.
def sections(answer):
    """(finding rows, question bullets) from one answer; everything else is dropped."""
    rows, questions, where = [], [], None
    for line in answer.splitlines():
        h = line.strip().lower()
        if h.startswith("## "):
            where = "q" if h.startswith("## questions") else "f" if h.startswith("## findings") else None
            continue
        if ROW.match(line.strip()):
            rows.append(line.strip()[:2000])
        elif where == "q" and line.strip().startswith("- ") and len(line.strip()) > 2:
            questions.append(line.strip()[:1000])
    return rows, questions


# Every repo in turn, then one merged report. Nothing is printed to stdout until all requests worked.
def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    repos, prompt = Path(argv[0]), Path(argv[1]).read_text(encoding="utf-8")
    url = os.environ.get("CODEBRIEF_LOCAL_URL", "").strip()
    if not url:
        print("CODEBRIEF_LOCAL_URL is not set", file=sys.stderr)
        return 1
    model = os.environ.get("CODEBRIEF_LOCAL_MODEL", "").strip()
    limit = int(os.environ.get("CODEBRIEF_LOCAL_MAX_CHARS", "60000") or 60000)
    timeout = int(os.environ.get("CODEBRIEF_LOCAL_TIMEOUT", "1800") or 1800)
    system = prompt + ("\n\nYou have no tools. Each message gives you part of ONE repository as '----- path -----' "
                       "blocks. Audit only what you are given, and answer in the format above for that part.")
    rows, questions, clean = [], [], []
    for repo in sorted(p for p in repos.iterdir() if p.is_dir() and not p.is_symlink() and p.name not in SKIP_DIRS):
        skipped = []
        chunks = parts(repo_files(repo, skipped), limit)
        for i, chunk in enumerate(chunks, 1):
            try:
                answer = ask(url, model, system, f"Repository {repo.name}, part {i} of {len(chunks)}.\n\n{chunk}", timeout)
            except Exception as e:
                print(f"local model request failed ({repo.name} part {i}): {e}", file=sys.stderr)
                return 1
            r, q = sections(answer)
            rows += r
            questions += q
        clean.append(f"- {repo.name}: read by the local model in {len(chunks)} part(s)"
                     + (f"; NOT read (too big or not plain text): {', '.join(re.sub(r'[^ -~]|[|]', '?', s) for s in skipped[:10])}"
                        + (f" and {len(skipped) - 10} more" if len(skipped) > 10 else "") if skipped else ""))
    print("## Findings\n| Severity | Repo | File:line | Defect | Evidence (code path) | Fix |\n|---|---|---|---|---|---|")
    print("\n".join(rows))
    print("\n## Questions")
    print("\n".join(questions) or "- (none)")
    print("\n## Checked clean")
    print("\n".join(clean) or "- (no repositories)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
