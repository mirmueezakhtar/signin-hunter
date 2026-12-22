"""What the dashboard shows. "signin-hunter ui" opens it."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from .detect import LEVELS, Finding, Settings, by_user, hunt
from .events import LogError, SignIn, parse, read
from .sample import make
from .webapp import UserError, uploads

APP = {
    "name": "signin-hunter", "colors": ["#4b49b6", "#b3b2ff", "#2b2972"], "icon": "key",
    "about": "Finds stolen accounts in the sign-in logs of Microsoft Entra ID and Okta, and says which user needs help first.",
    "foot": "The log stays on this computer and is not saved.",
    "tabs": [
        {"id": "hunt", "form": "bar", "icon": "target", "title": "Hunt for attacks", "looks": [["user", "Password spray and brute force"], ["warn", "MFA fatigue"], ["terminal", "Device code phishing"], ["key", "Stolen sessions"], ["globe", "Impossible travel"], ["clock", "New country and device"]], "label": "Hunt", "text": "Choose an export of your sign-in log.", "button": "Find attacks", "example": True,
         "fields": [{"name": "files", "type": "files", "many": True, "label": "Sign-in logs", "hint": "JSON or CSV from Entra ID, Okta or another system"},
                    {"name": "vpn", "type": "text", "label": "Company networks", "hint": "VPN and office, separated by commas", "placeholder": "198.51.100.0/24"},
                    {"name": "how", "type": "select", "label": "Sensitivity", "options": [["normal", "Normal"], ["more", "High, more false alarms"], ["less", "Low, only clear cases"]]}],
         "empty": ["Which accounts are in the wrong hands?", "Look for password spray, MFA fatigue, device code phishing, stolen sessions and impossible travel. The example is an invented company with 40 users and 8 attacks."]},
        {"id": "user", "form": "bar", "icon": "user", "title": "One user", "label": "One user", "text": "Show every sign-in of one person, to check a finding.", "button": "Show sign-ins",
         "fields": [{"name": "files", "type": "files", "many": True, "label": "Sign-in logs"}, {"name": "user", "type": "text", "label": "User", "hint": "A part of the name is enough", "placeholder": "ali@"}],
         "empty": ["The story of one account", "Newest first, with place, device and result."]},
    ],
}
SENSITIVITY = {"normal": {}, "more": {"spray_users": 5, "brute_tries": 6, "push_count": 3, "travel_kmh": 800}, "less": {"spray_users": 15, "brute_tries": 20, "push_count": 6, "travel_kmh": 1500}}


def _clock(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _load(q: dict) -> list[SignIn]:
    with uploads(q.get("files")) as files:
        if not files:
            raise UserError("Choose a log file first.")
        try:
            return sorted((e for f in files for e in read(f)), key=lambda e: e.time)
        except LogError as e:
            raise UserError(re.sub(r"\S*[/\\](?=[^/\\\s]+)", "", str(e)))


def _item(f: Finding) -> dict:
    return {"level": f.level, "word": f.level.capitalize(), "title": f.text[:1].upper() + f.text[1:], "text": f.advice + ".", "tags": [_clock(f.time), f.attack, f.ip]}


def _timeline(users: list, start: float, end: float) -> dict | None:
    if not users:
        return None
    step = max(1, round((end - start) / 86400 / 7))
    day = datetime.fromtimestamp(start, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    ticks = [[t, datetime.fromtimestamp(t, timezone.utc).strftime("%d %b")] for i in range(0, 400) if (t := day + i * step * 86400) <= end and t >= start]
    order = sorted(users[:12], key=lambda u: u[2][0].time)
    same = len({u.partition("@")[2] for u, _, _ in users}) == 1        # the company name in every line says nothing
    return {"type": "timeline", "title": "What happened when", "text": "One line per user, in order of the first attack. Point at a dot to read it." + (f" The 12 most urgent of {len(users)}." if len(users) > 12 else ""), "start": start, "end": end, "ticks": ticks,
            "rows": [{"label": u.partition("@")[0] if same else u, "id": u, "points": [{"t": f.time, "level": f.level, "tip": f"{_clock(f.time)}: {f.text}"} for f in sorted(fs, key=lambda f: LEVELS[f.level])]} for u, _, fs in order],
            "key": [["critical", "critical"], ["high", "high"], ["medium", "medium"]]}


def report(events: list[SignIn], settings: Settings) -> dict:
    found = hunt(events, settings)
    users = by_user(found)
    general = [f for f in found if not f.user]
    urgent = sum(any(LEVELS[f.level] >= 4 for f in fs) for _, _, fs in users)
    worst = max((LEVELS[f.level] for f in found), default=0)
    title = f"{urgent} accounts need help now" if urgent > 1 else "1 account needs help now" if urgent else f"{len(found)} things to check" if found else "Nothing found"
    text = "Start at the top. End the sessions first, then reset the password." if urgent else "No clear sign of a stolen account." if found else "No attack pattern in this log. Check that it covers enough days."
    days = (events[-1].time - events[0].time) / 86400 if events else 0
    groups = [{"title": "Attacks on many users", "note": f"{len(general)} found", "mark": "all", "level": max((f.level for f in general), key=LEVELS.get), "items": [_item(f) for f in general]}] if general else []
    groups += [{"title": u, "note": f"{len(fs)} finding{'s' if len(fs) > 1 else ''}, risk {p} of 100", "mark": str(p), "level": max((f.level for f in fs), key=LEVELS.get), "items": [_item(f) for f in fs]} for u, p, fs in users]
    return {"verdict": {"level": "bad" if worst == 4 else "warn" if worst >= 2 else "good", "title": title, "text": text},
            "stats": [[f"{len(events):,}", "sign-ins"], [len({e.user for e in events}), "users"], [f"{days:.0f}", "days"], [len(found), "findings"]], "view": "people" if groups else "list", "visual": _timeline(users, events[0].time, events[-1].time) if events else None, "groups": groups,
            "downloads": [{"label": "Save as JSON", "name": "signin-findings.json", "text": json.dumps([{**f.__dict__, "time": _clock(f.time)} for f in found], indent=2, ensure_ascii=False)}] if found else []}


def find(q: dict) -> dict:
    if q.get("example"):
        return report(parse(make()[0]), Settings())
    nets = [n for n in re.split(r"[\s,;]+", q.get("vpn", "")) if n]
    for n in nets:
        try:
            ipaddress.ip_network(n, strict=False)
        except ValueError:
            raise UserError(f"'{n}' is not a network. Write it like 198.51.100.0/24.")
    return report(_load(q), Settings(vpn=nets, **SENSITIVITY.get(q.get("how", ""), {})))


def user(q: dict) -> dict:
    name = q.get("user", "").strip().lower()
    if not name:
        raise UserError("Write the name of the user first.")
    events = [e for e in _load(q) if name in e.user]
    if not events:
        raise UserError(f"Nobody with '{name}' in this log.")
    say = {"password": "wrong password", "mfa": "MFA refused or ignored", "locked": "account locked", "mfa-needed": "password right, MFA asked", "blocked": "blocked by a rule"}
    items = [{"level": "good" if e.ok else "medium", "word": "Signed in" if e.ok else "Failed", "title": (" ".join(x for x in (e.city, e.country) if x) or "unknown place") + f", {e.ip}",
              "text": ("" if e.ok else say.get(e.reason, "other reason") + ". ") + " ".join(x for x in (e.app, e.protocol) if x), "tags": [_clock(e.time), e.agent, e.user if len({x.user for x in events}) > 1 else ""]} for e in reversed(events)]
    return {"verdict": {"level": "info", "title": f"{len(events)} sign-in" + ("s" if len(events) > 1 else ""), "text": ", ".join(sorted({e.user for e in events})[:5])},
            "stats": [[sum(e.ok for e in events), "worked"], [sum(not e.ok for e in events), "failed"], [len({e.country for e in events if e.country}), "countries"], [len({e.agent for e in events if e.agent}), "devices"]],
            "groups": [{"title": "Sign-ins", "note": "the newest first", "items": items}]}


ACTIONS = {"hunt": find, "user": user}
