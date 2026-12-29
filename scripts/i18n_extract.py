#!/usr/bin/env python3
"""Keep the gettext template in sync with the source string table.

The source table in src/i18n.cpp holds the stable message keys and the
English source strings (msgid). Translations live only in po/<lang>.po and
are maintained by Weblate (msgctxt = key, msgid = English, msgstr = target).

Usage:
    python3 scripts/i18n_extract.py              # check (same as --check)
    python3 scripts/i18n_extract.py --write-pot  # regenerate po/<name>.pot
    python3 scripts/i18n_extract.py --check      # CI check

--check verifies:
  * po/<name>.pot matches the source table;
  * po/zh_CN.po translates every string with the matching msgid;
  * every other po/*.po only uses known msgctxt keys with matching msgid.
"""

from __future__ import annotations

import argparse
import ast
import glob
import os
import re
import sys

NAME = "smart-http-auth"
BUGS = "https://github.com/Jianyin-Li/SmartHTTPAuth/issues"
LEGACY_LOCALE = "zh_CN"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE_PATH = os.path.join(ROOT, "src", "i18n.cpp")


def read_version() -> str:
    cmake = open(os.path.join(ROOT, "CMakeLists.txt"), encoding="utf-8").read()
    match = re.search(r"project\([^)]*?\bVERSION\s+([0-9][^\s)]*)", cmake, re.S)
    return match.group(1) if match else "0.0.0"


VERSION = read_version()
PO_DIR = os.path.join(ROOT, "po")
POT_PATH = os.path.join(PO_DIR, f"{NAME}.pot")


def cpp_escape(value: str) -> str:
    out = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def read_table(path: str) -> list[tuple[str, str]]:
    lines = open(path, encoding="utf-8").read().splitlines()
    entries: list[tuple[str, str]] = []
    inside = False
    for line in lines:
        if not inside:
            if re.search(r"\bkEntries\[\]\s*=", line) or re.search(
                r"\bkTable\[\]\s*=", line
            ):
                inside = True
            continue
        stripped = line.strip()
        if stripped.startswith("};"):
            break
        if not stripped or stripped.startswith("//"):
            continue
        match = re.fullmatch(r"\{(.*)\},", stripped)
        if not match:
            raise SystemExit(f"{path}: cannot parse table line: {line}")
        try:
            fields = ast.literal_eval(f"({match.group(1)})")
        except (SyntaxError, ValueError) as exc:
            raise SystemExit(f"{path}: cannot parse table line: {line} ({exc})")
        if (
            not isinstance(fields, tuple)
            or len(fields) != 2
            or not all(isinstance(x, str) for x in fields)
        ):
            raise SystemExit(f"{path}: unexpected table entry: {line}")
        entries.append((fields[0], fields[1]))
    if not inside or not entries:
        raise SystemExit(f"{path}: string table not found")
    return entries


def render_pot(entries: list[tuple[str, str]]) -> str:
    lines = [
        f"# {NAME} translation template.",
        f"# Copyright (C) 2026 {NAME} contributors",
        "# This file is distributed under the same license as the project.",
        "#",
        "# Generated from the source string table by scripts/i18n_extract.py.",
        "# msgctxt is the stable message key used by the code; msgid is the",
        "# English source text shown to translators. Add translations to the",
        "# po/<lang>.po files (Weblate manages those), not to this template.",
        'msgid ""',
        'msgstr ""',
        f'"Project-Id-Version: {NAME} {VERSION}\\n"',
        f'"Report-Msgid-Bugs-To: {BUGS}\\n"',
        '"POT-Creation-Date: 2026-12-29 00:00+0000\\n"',
        '"PO-Revision-Date: YEAR-MO-DA HO:MI+ZONE\\n"',
        '"Last-Translator: FULL NAME <EMAIL@ADDRESS>\\n"',
        '"Language-Team: LANGUAGE <LL@li.org>\\n"',
        '"Language: \\n"',
        '"MIME-Version: 1.0\\n"',
        '"Content-Type: text/plain; charset=UTF-8\\n"',
        '"Content-Transfer-Encoding: 8bit\\n"',
        '"Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\\n"',
        '"X-Generator: scripts/i18n_extract.py\\n"',
        "",
    ]
    for key, english in entries:
        lines.append("#: src/i18n.cpp")
        lines.append(f"msgctxt {cpp_escape(key)}")
        lines.append(f"msgid {cpp_escape(english)}")
        lines.append('msgstr ""')
        lines.append("")
    return "\n".join(lines)


def decode_po(literal: str) -> str:
    value = ast.literal_eval(literal)
    return value


def parse_po(path: str) -> dict[str, tuple[str, str]]:
    """Return msgctxt -> (msgid, msgstr), skipping fuzzy/obsolete entries."""
    entries: dict[str, tuple[str, str]] = {}
    current = {"msgctxt": "", "msgid": "", "msgstr": ""}
    field = None
    fuzzy = False
    obsolete = False
    seen: set[str] = set()

    def finish() -> None:
        nonlocal current, field, fuzzy, obsolete, seen
        if "msgid" in seen and current["msgctxt"] and not fuzzy and not obsolete:
            entries[current["msgctxt"]] = (current["msgid"], current["msgstr"])
        current = {"msgctxt": "", "msgid": "", "msgstr": ""}
        field = None
        fuzzy = False
        obsolete = False
        seen = set()

    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if line.startswith("\ufeff"):
                line = line[1:]
            stripped = line.strip()
            if not stripped:
                finish()
                continue
            if stripped.startswith("#~"):
                obsolete = True
                continue
            if stripped.startswith("#,"):
                if "fuzzy" in stripped:
                    fuzzy = True
                continue
            if stripped.startswith("#"):
                continue
            if stripped.startswith("msgctxt "):
                field = "msgctxt"
                seen.add("msgctxt")
                current["msgctxt"] += decode_po(stripped[len("msgctxt "):])
                continue
            if stripped.startswith("msgid "):
                field = "msgid"
                seen.add("msgid")
                current["msgid"] += decode_po(stripped[len("msgid "):])
                continue
            if stripped.startswith("msgstr "):
                if stripped.startswith("msgstr["):
                    field = None
                    continue
                field = "msgstr"
                seen.add("msgstr")
                current["msgstr"] += decode_po(stripped[len("msgstr "):])
                continue
            if stripped.startswith('"') and field is not None:
                current[field] += decode_po(stripped)
                continue
    finish()
    return entries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-pot", action="store_true")
    args = parser.parse_args()

    entries = read_table(TABLE_PATH)
    keys = {key for key, _ in entries}
    if len(keys) != len(entries):
        seen: set[str] = set()
        for key, _ in entries:
            if key in seen:
                raise SystemExit(f"duplicate message key in source table: {key}")
            seen.add(key)

    pot = render_pot(entries)
    if args.write_pot:
        os.makedirs(PO_DIR, exist_ok=True)
        with open(POT_PATH, "w", encoding="utf-8") as handle:
            handle.write(pot)
        print(f"{os.path.relpath(POT_PATH, ROOT)} written ({len(entries)} strings)")
        return 0

    errors: list[str] = []
    if not os.path.exists(POT_PATH):
        errors.append(f"{os.path.relpath(POT_PATH, ROOT)} does not exist")
    elif open(POT_PATH, encoding="utf-8").read() != pot:
        errors.append(
            f"{os.path.relpath(POT_PATH, ROOT)} is out of date; "
            "run python3 scripts/i18n_extract.py --write-pot"
        )

    template = {key: english for key, english in entries}
    po_files = sorted(
        path for path in glob.glob(os.path.join(PO_DIR, "*.po"))
        if os.path.basename(path) != "en.po"
    )
    if not po_files:
        errors.append("no po/*.po files found")
    for path in po_files:
        rel = os.path.relpath(path, ROOT)
        stem = os.path.splitext(os.path.basename(path))[0]
        try:
            catalog = parse_po(path)
        except (SyntaxError, ValueError) as exc:
            errors.append(f"{rel}: cannot parse: {exc}")
            continue
        for context, (msgid, msgstr) in catalog.items():
            if context not in template:
                errors.append(f"{rel}: unknown msgctxt {context!r}")
            elif msgid != template[context]:
                errors.append(
                    f"{rel}: msgid for {context!r} does not match the source "
                    f"template (run msgmerge/update from the POT)"
                )
        if stem == LEGACY_LOCALE:
            missing = sorted(keys - set(catalog))
            empty = sorted(
                key for key in keys
                if key in catalog and catalog[key][1] == ""
            )
            if missing:
                errors.append(
                    f"{rel}: {len(missing)} untranslated key(s): "
                    + ", ".join(missing[:5])
                )
            if empty:
                errors.append(
                    f"{rel}: {len(empty)} empty translation(s): "
                    + ", ".join(empty[:5])
                )
        else:
            missing = keys - set(catalog)
            if missing:
                print(
                    f"note: {rel}: {len(missing)} untranslated key(s) allowed "
                    "for a WebLate-managed locale"
                )

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"i18n check passed: {len(entries)} strings, {len(po_files)} locale(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
