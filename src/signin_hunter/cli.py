from __future__ import annotations

import argparse
import html
import json
import sys
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .detect import LEVELS, Finding, Settings, by_user, hunt
from .events import LogError, SignIn, read
from .sample import make
from .term import paint

STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:28px auto;padding:0 16px;color:#1d2430}h1{font-size:1.4rem}h2{font-size:1.05rem;margin:26px 0 6px}
table{border-collapse:collapse;width:100%}td{padding:7px 10px 7px 0;border-top:1px solid #dfe3e8;vertical-align:top}small{color:#5c6672}.critical{color:#a1141c;font-weight:700}.high{color:#b4460b;font-weight:600}.medium{color:#7a6200}.low{color:#5c6672}"""


def clock(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M")


def clean(s: str) -> str:
    """Browser names and user names come from outside, so no control characters for the terminal."""
    return "".join(c if c.isprintable() else "?" for c in s)


def text_report(events: list[SignIn], found: list[Finding]) -> str:
    out = [f"{len(events):,} sign-ins of {len({e.user for e in events}):,} users, {len(found)} findings"]
    general = [f for f in found if not f.user]
    if general:
        out += ["", "Attacks on many users"] + [f"  {f.level.upper():8} {clock(f.time)}  {f.text}  [{f.attack}]\n           {f.advice}" for f in general]
    rows = by_user(found)
    if rows:
        out += ["", "Users, the most urgent first"]
    for user, points, fs in rows:
        out.append(f"\n  {clean(user)}  {points}/100")
        for f in fs:
            out.append(f"    {f.level.upper():8} {clock(f.time)}  {clean(f.text)}  [{f.attack}]")
        worst = max(fs, key=lambda f: LEVELS[f.level])
        out.append(f"    -> {worst.advice}")
    return "\n".join(out)


def html_report(events: list[SignIn], found: list[Finding]) -> str:
    e = html.escape
    line = lambda f: f'<tr><td class="{f.level}">{f.level}</td><td>{clock(f.time)}</td><td>{e(f.text)}<br><small>{e(f.advice)}</small></td><td><small>{f.attack}<br>{e(f.ip)}</small></td></tr>'
    parts = ["<h2>Attacks on many users</h2><table>" + "".join(line(f) for f in found if not f.user) + "</table>"] if any(not f.user for f in found) else []
    parts += [f"<h2>{e(u)} <small>{p}/100</small></h2><table>{''.join(map(line, fs))}</table>" for u, p, fs in by_user(found)]
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign-in report</title><style>{STYLE}</style>'
            f"<h1>Sign-in report</h1><p>{len(events):,} sign-ins of {len({x.user for x in events}):,} users, {len(found)} findings. Times are UTC.</p>{''.join(parts) or '<p>Nothing found.</p>'}</html>")


def _ui(argv: list[str]) -> int:
    from .dashboard import APP, ACTIONS
    from .webapp import serve
    p = argparse.ArgumentParser(prog="signin-hunter ui", description="Opens the dashboard in the browser.")
    p.add_argument("--port", type=int, default=0, help="default: a free one")
    p.add_argument("--no-browser", action="store_true", help="only print the address")
    a = p.parse_args(argv)
    return serve(APP, ACTIONS, a.port, not a.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["ui"]:
        return _ui(argv[1:])
    p = argparse.ArgumentParser(prog="signin-hunter", description="Finds identity attacks in sign-in logs of Entra ID, Okta or a CSV file.", epilog="'signin-hunter ui' opens the dashboard in the browser.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("files", nargs="*", help="JSON, JSON lines or CSV")
    p.add_argument("--json", action="store_true")
    p.add_argument("--html", metavar="FILE", help="write a report as a web page")
    p.add_argument("--min", choices=list(LEVELS), default="low", help="lowest level to show")
    p.add_argument("--vpn", action="append", default=[], metavar="NETWORK", help="network of the company, for example 198.51.100.0/24 (repeatable)")
    p.add_argument("--set", action="append", default=[], metavar="NAME=VALUE", help="change a limit: " + ", ".join(f.name for f in fields(Settings) if f.name != "vpn"))
    p.add_argument("--sample", metavar="FILE", help="write an invented log with attacks, to try the tool")
    a = p.parse_args(argv)
    try:
        if a.sample:
            Path(a.sample).write_text("\n".join(json.dumps(x) for x in make()[0]) + "\n", encoding="utf-8")
            print(f"wrote {a.sample}")
            return 0
        if not a.files:
            p.error("give at least one log file, or --sample FILE")
        s = Settings(vpn=a.vpn)
        for item in a.set:
            name, _, value = item.partition("=")
            if name == "vpn" or not hasattr(s, name):
                raise ValueError(f"there is no limit '{name}'")
            if float(value) <= 0:
                raise ValueError(f"{name} must be more than 0")
            setattr(s, name, float(value))
        events = [e for f in a.files for e in read(f)]
        found = [f for f in hunt(events, s) if LEVELS[f.level] >= LEVELS[a.min]]
    except (LogError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.html:
        Path(a.html).write_text(html_report(events, found), encoding="utf-8")
        print(f"wrote {a.html}", file=sys.stderr)
    if a.json:
        print(json.dumps([{**f.__dict__, "time": clock(f.time) + "Z"} for f in found], indent=2, ensure_ascii=False))
    elif not a.html:
        print(paint(text_report(events, found)))
    return 1 if any(LEVELS[f.level] >= 3 for f in found) else 0
