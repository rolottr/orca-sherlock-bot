#!/usr/bin/env python3
"""Read-only host discovery of installed AI CLIs and recommended commit-before-compare panel assignment for Sherlock Bot."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import SUPPORTED_CLIS, UNVERIFIED_CLIS, clean_utf8, redact_text, resolve_orca_bin

CLI_FAMILIES = {
    "claude": "anthropic",
    "codex": "openai",
    "agy": "google",
    "pi": "multi",
    "gemini": "google",
    "opencode": "multi",
    "opencode2": "multi",
}

READONLY_ENFORCEMENT_NOTES = {
    "claude": "-p --restricted --strict-mcp-config --permission-mode plan",
    "codex": "exec --sandbox read-only --ephemeral --skip-git-repo-check",
    "agy": "--mode plan --sandbox --disable-slash-commands --print <prompt>",
    "pi": "-p --no-session --no-mcp --no-extensions --no-skills --no-context-files --no-approve --tools read,grep,find,ls -- @<prompt-file>",
}


def _probe_version(binary):
    try:
        p = subprocess.run(
            [binary, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        raw = (p.stdout or p.stderr or b"").decode("utf-8", errors="replace").strip()
        first = raw.splitlines()[0].strip() if raw else ""
        return redact_text(first)[:120]
    except (OSError, subprocess.TimeoutExpired):
        return ""


def recommend_panel(available_clis):
    """Choose 3 investigator slots + 1 judge slot from verified read-only CLIs maximizing family diversity."""
    verified = [c for c in available_clis if c in SUPPORTED_CLIS]
    if not verified:
        return {"investigators": [], "judge": None, "diversity": "none"}

    ordered = []
    seen_families = set()
    for cli in verified:
        fam = CLI_FAMILIES.get(cli, cli)
        if fam not in seen_families:
            ordered.append(cli)
            seen_families.add(fam)
    for cli in verified:
        if cli not in ordered:
            ordered.append(cli)

    # Avoid assigning argv-only `agy` to the 4th judge slot whenever a stdin/file-capable CLI is available
    if len(ordered) >= 4 and ordered[3] == "agy":
        ordered[2], ordered[3] = ordered[3], ordered[2]

    investigators = [ordered[i % len(ordered)] for i in range(3)]
    stream_friendly = [c for c in ordered if c != "agy"]
    if len(ordered) >= 4:
        judge = ordered[3]
    elif len(stream_friendly) >= 2:
        judge = stream_friendly[-1]
    elif stream_friendly:
        judge = stream_friendly[0]
    else:
        judge = ordered[0]

    unique_fams = len({CLI_FAMILIES.get(c, c) for c in set(investigators) | {judge}})
    diversity = "cross-family" if unique_fams >= 2 else "isolated-single-cli"
    return {"investigators": investigators, "judge": judge, "diversity": diversity}


def discover(probe_versions=True):
    orca_bin = resolve_orca_bin()
    orca_found = shutil.which(orca_bin) is not None or os.path.isfile(orca_bin)
    found = []
    for cli in SUPPORTED_CLIS:
        resolved = shutil.which(cli)
        if not resolved:
            continue
        ver = _probe_version(resolved) if probe_versions else ""
        found.append(
            {
                "cli": cli,
                "family": CLI_FAMILIES.get(cli, cli),
                "version": ver,
                "read_only_verified": True,
                "read_only_flags": READONLY_ENFORCEMENT_NOTES[cli],
            }
        )

    other = []
    for cli in UNVERIFIED_CLIS:
        resolved = shutil.which(cli)
        if not resolved:
            continue
        ver = _probe_version(resolved) if probe_versions else ""
        other.append(
            {
                "cli": cli,
                "family": CLI_FAMILIES.get(cli, cli),
                "version": ver,
                "read_only_verified": False,
                "reason": "no verified non-interactive read-only flag; excluded from auto-selection",
            }
        )

    names = [row["cli"] for row in found]
    return {
        "orca_available": orca_found,
        "installed_clis": found,
        "detected_without_verified_readonly": other,
        "recommended_panel": recommend_panel(names),
    }


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Read-only discovery of installed AI CLIs for Sherlock Bot.")
    parser.add_argument("--no-version-probe", action="store_true", help="Skip invoking `--version` on discovered CLIs")
    args = parser.parse_args(argv)
    res = clean_utf8(discover(probe_versions=not args.no_version_probe))
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
