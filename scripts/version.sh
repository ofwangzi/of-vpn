#!/usr/bin/env bash
# One version for the whole app. The single source of truth is `[workspace.package] version` in
# Cargo.toml; everything else is generated from it.
#
# Why this exists: the UI shows `env!("CARGO_PKG_VERSION")`, but Tauri takes the bundle/installer
# version from `src-tauri/tauri.conf.json` and the NSIS upgrade logic compares that value — the two
# files used to be edited by hand and had already drifted (package.json was still 0.0.0). A release
# built from mismatched versions installs as an "older" app and the release tag disagrees with both.
#
# Usage:
#   scripts/version.sh                 # print the version and the pinned core
#   scripts/version.sh check           # exit 1 unless every file agrees (CI, pre-commit)
#   scripts/version.sh set 0.2.0       # write 0.2.0 everywhere, add a CHANGELOG heading
#
# Preserve formatting and update only the actual package version fields.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi

"$python" - "$@" <<'PY'
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile


def usage():
    print("usage: scripts/version.sh [show|check|set <major.minor.patch>]", file=sys.stderr)
    sys.exit(2)


args = sys.argv[1:] or ["show"]
cmd = args[0]
number = r"(?:0|[1-9][0-9]*)"
pre = rf"(?:{number}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
version_pattern = rf"{number}\.{number}\.{number}(?:-{pre}(?:\.{pre})*)?"
if cmd == "set":
    if len(args) != 2 or not re.fullmatch(version_pattern, args[1]):
        usage()
elif cmd not in ("show", "check") or len(args) != 1:
    usage()


def read(path):
    with path.open(encoding="utf-8", newline="") as f:
        return f.read()


def cargo_version(text):
    # Stop at the next table, including array tables. Preserve indentation, quotes and comments.
    in_package = False
    matches = []
    for line in re.finditer(r"(?m)^[^\r\n]+", text):
        body = line[0].strip()
        if body.startswith("["):
            in_package = bool(re.fullmatch(r"\[\s*workspace\s*\.\s*package\s*\]\s*(?:#.*)?", body))
        elif in_package:
            match = re.fullmatch(r"""\s*version\s*=\s*(["'])([^"']+)\1\s*(?:#.*)?""", line[0])
            if match:
                matches.append((match[2], line.start() + match.start(2), line.start() + match.end(2)))
    if len(matches) != 1 or not re.fullmatch(version_pattern, matches[0][0]):
        sys.exit("cannot identify a unique [workspace.package] version in Cargo.toml")
    return matches[0]


def json_fields(text, start=0):
    # raw_decode skips nested arrays/objects and escaped strings as complete values.
    decoder = json.JSONDecoder()
    def skip(pos):
        return re.compile(r"[ \t\r\n]*").match(text, pos).end()
    pos = skip(start)
    if text[pos] != "{":
        raise ValueError("expected a JSON object")
    pos = skip(pos + 1)
    fields = {}
    while text[pos] != "}":
        key, end = decoder.raw_decode(text, pos)
        if key in fields:
            raise ValueError(f"duplicate JSON field {key}")
        pos = skip(skip(end) + 1)
        value, end = decoder.raw_decode(text, pos)
        fields[key] = (value, pos, end)
        pos = skip(end)
        if text[pos] == ",":
            pos = skip(pos + 1)
    return fields


def versions(path, text):
    json.loads(text)  # validate delimiters and trailing data before walking spans
    root = json_fields(text)
    yield root["version"]
    if path == lock and "packages" in root:
        packages = json_fields(text, root["packages"][1])
        yield json_fields(text, packages[""][1])["version"]


def changelog(text, version):
    heading = r"(?m)^##[ \t]+\[" + re.escape(version) + r"\](?=\s|$)"
    if re.search(heading, text):
        return text
    nl = "\r\n" if "\r\n" in text else "\n"
    head = nl.join([f"## [{version}] - {datetime.date.today().isoformat()}", "", "### Changed", "", "- ", "", ""])
    first = re.search(r"(?m)^##[ \t]+\[", text)
    if first:
        return text[:first.start()] + head + text[first.start():]
    return (text.rstrip("\r\n") + nl * 2 if text else "") + head


def replace(path, text):
    if path.is_symlink():
        raise ValueError(f"refusing to replace a symlink: {path}")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8", newline="") as f:
        temp = Path(f.name)
        try:
            f.write(text)
            f.close()
            shutil.copymode(path, temp)
            os.replace(temp, path)
        finally:
            f.close()
            if temp.exists():
                temp.unlink()


cargo = Path("Cargo.toml")
lock = Path("ui/package-lock.json")
notes = Path("CHANGELOG.md")
try:
    source = read(cargo)
    current, start, end = cargo_version(source)
    if cmd == "show":
        core = read(Path("crates/ofvpn-core/src/lib.rs"))
        match = re.search(r'(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+PINNED_SING_BOX_VERSION\s*:[^=;]+?=\s*"([^"]+)"', core)
        if not match:
            sys.exit("cannot find the pinned core version")
        print(f"app   {current}\ncore  {match[1]} (pinned, scripts/assets.lock)")
        sys.exit(0)

    want = args[1] if cmd == "set" else current
    changes = {cargo: (source, source[:start] + want + source[end:])}
    mismatch = False
    paths = [Path("src-tauri/tauri.conf.json"), Path("ui/package.json")]
    if lock.exists():
        paths.append(lock)
    for path in paths:
        text = updated = read(path)
        for got, start, end in sorted(versions(path, text), key=lambda item: -item[1]):
            if not isinstance(got, str):
                sys.exit(f"invalid version in {path}")
            if got != want:
                if cmd == "check":
                    print(f"VERSION MISMATCH: {path} is {got}, Cargo.toml says {want}", file=sys.stderr)
                    mismatch = True
                updated = updated[:start] + json.dumps(want) + updated[end:]
        changes[path] = (text, updated)
    if mismatch:
        sys.exit(f"run: scripts/version.sh set {want}")
    if cmd == "set":
        if notes.exists():
            text = read(notes)
            changes[notes] = (text, changelog(text, want))
        # Parse all inputs before writing. If a later replacement fails, restore earlier ones.
        written = []
        try:
            for path, (old, new) in changes.items():
                if new != old:
                    replace(path, new)
                    written.append(path)
            if cargo_version(read(cargo))[0] != want or any(
                value != want for path in paths for value, _, _ in versions(path, read(path))
            ):
                raise ValueError("version readback failed")
        except BaseException:
            for path in reversed(written):
                replace(path, changes[path][0])
            raise
        for path in written:
            print(f"  {path}: {want}")
    print(f"versions agree: {want}")
except (OSError, ValueError, KeyError) as error:
    sys.exit(f"version.sh: {error}")
PY
