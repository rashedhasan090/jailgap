"""Command line interface for jailgap."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import SEVERITY_ORDER, analyze, effective, enabled_jails, load_config


def _text(cfg, findings, explain, out):
    jails = enabled_jails(cfg)
    out.write(f"jailgap {__version__}: {len(cfg.files)} file(s) in load order, "
              f"{len(jails)} enabled jail(s): {', '.join(jails) or '-'}\n")
    for i, f in enumerate(cfg.files, 1):
        out.write(f"  {i}. {os.path.relpath(f, cfg.confdir)}\n")
    if not findings:
        out.write("no findings\n")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["file"] else "-"
        jail = f"[{f['jail']}] " if f["jail"] else ""
        out.write(f"{f['severity'].upper():5} {f['rule']:<22} {loc}  {jail}{f['message']}\n")
    for j in explain:
        out.write(f"\neffective settings for [{j}]\n")
        for k, v in effective(cfg, j).items():
            val = " | ".join(v["value"].splitlines())
            out.write(f"  {k:<10} = {val}   ({v['from']} [{v['section']}])\n")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("error", "warn", "info")}
    out.write(f"\n{counts['error']} error(s), {counts['warn']} warning(s), {counts['info']} info\n")


def _md(cfg, findings, explain, out):
    out.write("# jailgap report\n\n")
    out.write("Load order: " + ", ".join(f"`{os.path.relpath(f, cfg.confdir)}`" for f in cfg.files) + "\n\n")
    out.write("Enabled jails: " + (", ".join(f"`{j}`" for j in enabled_jails(cfg)) or "none") + "\n\n")
    if findings:
        out.write("| severity | rule | where | jail | message |\n|---|---|---|---|---|\n")
        for f in findings:
            loc = f"{f['file']}:{f['line']}" if f["file"] else ""
            msg = f["message"].replace("|", "\\|")
            out.write(f"| {f['severity']} | {f['rule']} | {loc} | {f['jail'] or ''} | {msg} |\n")
    else:
        out.write("No findings.\n")
    for j in explain:
        out.write(f"\n## Effective settings for `[{j}]`\n\n| key | value | from |\n|---|---|---|\n")
        for k, v in effective(cfg, j).items():
            out.write(f"| {k} | `{' '.join(v['value'].split())}` | {v['from']} |\n")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="jailgap",
        description="Replay fail2ban's config load order offline and find jail settings that "
                    "silently do not apply.")
    ap.add_argument("confdir", nargs="?", default="/etc/fail2ban",
                    help="fail2ban config directory (default /etc/fail2ban)")
    ap.add_argument("--root", help="filesystem root used to check that logpath globs match "
                                   "(use / on the live host; omitted = skip log checks)")
    ap.add_argument("--jail", action="append", default=[], help="only report these jails")
    ap.add_argument("--explain", action="append", default=[], metavar="JAIL",
                    help="print effective settings for JAIL with the file:line each came from")
    ap.add_argument("--format", choices=("text", "json", "md"), default="text")
    ap.add_argument("--fail-on", choices=("error", "warn", "info", "never"), default="error",
                    help="exit 1 when a finding at or above this severity exists (default error)")
    ap.add_argument("--version", action="version", version=f"jailgap {__version__}")
    a = ap.parse_args(argv)

    if not os.path.isdir(a.confdir):
        sys.stderr.write(f"jailgap: {a.confdir} is not a directory\n")
        return 2
    cfg = load_config(a.confdir)
    if not cfg.files:
        sys.stderr.write(f"jailgap: no jail.conf, jail.local or jail.d/* found in {a.confdir}\n")
        return 2
    findings = analyze(cfg, root=a.root, jails=a.jail or None)
    out = sys.stdout
    if a.format == "json":
        json.dump({"version": __version__,
                   "load_order": [os.path.relpath(f, cfg.confdir) for f in cfg.files],
                   "enabled_jails": enabled_jails(cfg),
                   "findings": findings,
                   "effective": {j: effective(cfg, j) for j in a.explain}}, out, indent=2)
        out.write("\n")
    elif a.format == "md":
        _md(cfg, findings, a.explain, out)
    else:
        _text(cfg, findings, a.explain, out)
    if a.fail_on == "never":
        return 0
    th = SEVERITY_ORDER[a.fail_on]
    return 1 if any(SEVERITY_ORDER[f["severity"]] >= th for f in findings) else 0
