"""Command line interface for krama."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import textwrap

from . import __version__
from .checks import ALL_CHECKS, DEFAULT_SCAN_DIRS, FAIL, PASS, SKIP, WARN, run_checks
from .fs import FS

COLORS = {PASS: "32", WARN: "33", FAIL: "1;31", SKIP: "2"}


def colour(enabled: bool, status: str, text: str) -> str:
    return f"\033[{COLORS[status]}m{text}\033[0m" if enabled else text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="krama",
        description="Audit a Linux system (or a mounted image) for common hardening gaps. "
                    "Read-only; nothing is changed.")
    p.add_argument("--root", default="/",
                   help="filesystem root to audit, e.g. /mnt/image (default /)")
    p.add_argument("--checks", default=",".join(ALL_CHECKS),
                   help="comma-separated subset of: " + ", ".join(ALL_CHECKS))
    p.add_argument("--scan-dir", action="append", dest="scan_dirs", metavar="DIR",
                   help="directory (inside --root) for world-writable/SUID scans; repeatable "
                        f"(default: {' '.join(DEFAULT_SCAN_DIRS)})")
    p.add_argument("--only-issues", action="store_true", help="hide PASS and SKIP results")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    p.add_argument("--version", action="version", version=f"krama {__version__}")
    return p


def render(results, use_color: bool, root: str, width: int = 100) -> str:
    lines = [f"krama {__version__}  root: {root}", ""]
    title_w = max((len(r.title) for r in results), default=10)
    detail_w = max(30, width - title_w - 10)
    for r in results:
        tag = colour(use_color, r.status, r.status.ljust(4))
        wrapped = textwrap.wrap(r.detail, detail_w) or [""]
        lines.append(f"{tag}  {r.title.ljust(title_w)}  {wrapped[0]}")
        for extra in wrapped[1:]:
            lines.append(" " * (8 + title_w) + extra)
    todo = [r for r in results if r.status in (FAIL, WARN) and r.remediation]
    sysctl_fixes = [re.search(r"'([^']+)'", r.remediation).group(1)
                    for r in todo if r.check.startswith("sysctl.")]
    todo = [r for r in todo if not r.check.startswith("sysctl.")]
    if todo or sysctl_fixes:
        lines += ["", "Remediation"]
        for r in todo:
            tag = colour(use_color, r.status, r.status)
            lines.append(f"  [{tag}] {r.title}")
            for piece in textwrap.wrap(r.remediation, width - 8):
                lines.append(f"        {piece}")
        if sysctl_fixes:
            lines.append("  [sysctl] add to /etc/sysctl.d/99-hardening.conf, then run 'sysctl --system':")
            lines += [f"        {fix}" for fix in sysctl_fixes]
    counts = {s: sum(r.status == s for r in results) for s in (PASS, WARN, FAIL, SKIP)}
    lines += ["", f"{counts[PASS]} pass, {counts[WARN]} warn, {counts[FAIL]} fail, "
                  f"{counts[SKIP]} skipped"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    selected = [c.strip() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in selected if c not in ALL_CHECKS]
    if unknown:
        parser.error(f"unknown check(s): {', '.join(unknown)}")
    if not os.path.isdir(args.root):
        parser.error(f"--root {args.root} is not a directory")

    fs = FS(args.root)
    scan_dirs = args.scan_dirs or DEFAULT_SCAN_DIRS
    results = run_checks(fs, selected, scan_dirs)
    shown = [r for r in results if r.status in (WARN, FAIL)] if args.only_issues else results

    if args.json:
        print(json.dumps({"root": args.root, "version": __version__,
                          "results": [r.to_dict() for r in shown]}, indent=2))
    else:
        use_color = (not args.no_color and sys.stdout.isatty()
                     and os.environ.get("NO_COLOR") is None)
        print(render(shown, use_color, args.root,
                     width=max(80, min(140, shutil.get_terminal_size((120, 24)).columns))))

    if any(r.status == FAIL for r in results):
        return 3
    if any(r.status == WARN for r in results):
        return 1
    return 0
