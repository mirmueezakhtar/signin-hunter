"""The detections. Every one is a function that takes all events in order of time."""

from __future__ import annotations

import ipaddress
import math
from bisect import bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .events import SignIn

LEVELS = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass
class Settings:
    spray_users: int = 8            # different users from one network ...
    spray_minutes: int = 60         # ... in this time
    spray_tries: float = 5          # with at most this many tries per user, more is a normal brute force
    brute_tries: int = 10
    brute_minutes: int = 30
    push_count: int = 4             # refused or ignored MFA requests ...
    push_minutes: int = 15
    travel_kmh: float = 1000
    travel_km: float = 500
    learn_days: float = 7           # days to learn countries and devices before new ones are reported
    vpn: list[str] = field(default_factory=list)     # networks of the company


@dataclass
class Finding:
    id: str
    level: str
    user: str                       # empty when many users are hit
    time: float
    text: str
    attack: str                     # MITRE ATT&CK
    advice: str
    ip: str = ""
    users: list[str] = field(default_factory=list)


def network(ip: str) -> str:
    """Attackers change the last number of the address. IPv6 homes get a /64."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network((a, 24 if a.version == 4 else 64), strict=False))


def distance(a: SignIn, b: SignIn) -> float | None:
    if None in (a.lat, a.lon, b.lat, b.lon):
        return None
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(b.lon - a.lon) / 2) ** 2
    return 12742 * math.asin(min(1, math.sqrt(h)))


def spray(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    """One network tries a few passwords with many users, so that no account gets locked.

    In an office, many people share one address too, and all of them mistype sometimes. So a user only
    counts if the network is strange for them: no earlier success from there, and none right after the mistake.
    """
    good: dict[tuple, list[float]] = defaultdict(list)
    for e in events:
        if e.ok:
            good[e.user, network(e.ip)].append(e.time)

    def strange(e: SignIn, net: str) -> bool:
        times = good.get((e.user, net), [])
        i = bisect_right(times, e.time)
        return i == 0 and not (times and times[0] - e.time < 300)

    recent: dict[str, deque] = defaultdict(deque)
    active: dict[str, Finding] = {}
    for e in events:
        net = network(e.ip)
        q = recent[net]
        while q and e.time - q[0].time > s.spray_minutes * 60:
            q.popleft()
        if not e.ok and e.reason in ("password", "locked"):
            if not strange(e, net):
                continue
            q.append(e)
            users = {x.user for x in q}
            if len(users) >= s.spray_users and len(q) / len(users) <= s.spray_tries:
                f = active.get(net)
                if f and e.time - f.time < 86400:
                    f.users = sorted({*f.users, *users})
                else:
                    f = active[net] = Finding("password-spray", "medium", "", e.time, "", "T1110.003", "Block the network, look for a success from it, and require MFA for these users", net, sorted(users))
                    yield f
                f.text = f"{len(f.users)} users were tried from {net}"
        elif net in active and 0 <= e.time - active[net].time < 86400 and (e.ok or e.reason in ("mfa", "mfa-needed")) and e.user in active[net].users:
            # "MFA needed" means that the password was right
            yield Finding("spray-success", "critical" if e.ok else "high", e.user, e.time, f"the password spray from {net} found the password" + ("" if e.ok else ", only MFA stopped it"), "T1110.003",
                          "Reset the password and end all sessions", e.ip)


def brute_force(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    fails: dict[tuple, deque] = defaultdict(deque)
    for e in events:
        q = fails[e.user, network(e.ip)]
        while q and e.time - q[0] > s.brute_minutes * 60:
            q.popleft()
        if not e.ok and e.reason in ("password", "locked"):
            q.append(e.time)
        elif e.ok:
            if len(q) >= s.brute_tries:
                yield Finding("brute-force", "high", e.user, e.time, f"signed in after {len(q)} wrong passwords", "T1110.001", "Ask the user. If it was not them, reset the password and end all sessions", e.ip)
            q.clear()


def mfa_fatigue(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    """The attacker has the password and sends MFA requests until the user gives up and accepts one."""
    asked: dict[str, deque] = defaultdict(deque)
    told: dict[str, float] = {}
    for e in events:
        q = asked[e.user]
        while q and e.time - q[0].time > s.push_minutes * 60:
            q.popleft()
        if not e.ok and e.reason == "mfa":
            q.append(e)
            if len(q) >= s.push_count and e.time - told.get(e.user, -1e18) > 3600:
                told[e.user] = e.time
                yield Finding("mfa-fatigue", "high", e.user, e.time, f"{len(q)} MFA requests were refused or ignored in {s.push_minutes} minutes, so somebody has the password", "T1621",
                              "Reset the password and use number matching or passkeys", e.ip)
        elif e.ok and len(q) >= s.push_count and network(e.ip) in {network(x.ip) for x in q}:
            yield Finding("mfa-fatigue-success", "critical", e.user, e.time, f"accepted an MFA request after {len(q)} refused ones", "T1621", "End all sessions now, reset the password and check new MFA methods and mail rules", e.ip)
            q.clear()


def travel(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    own = [ipaddress.ip_network(n, strict=False) for n in s.vpn]
    last: dict[str, SignIn] = {}
    told: dict[str, float] = {}
    for e in events:
        if not e.ok or e.lat is None or _inside(e.ip, own):
            continue
        before = last.get(e.user)
        last[e.user] = e
        km = distance(before, e) if before else None
        if km and km > s.travel_km and before.ip != e.ip:
            hours = max((e.time - before.time) / 3600, 1 / 60)
            # the way back to the real user is the same story
            if km / hours > s.travel_kmh and e.time - told.get(e.user, -1e18) > 86400:
                told[e.user] = e.time
                same = before.agent == e.agent and bool(e.agent)
                yield Finding("impossible-travel", "medium" if same else "high", e.user, e.time,
                              f"{before.city or before.country} and {e.city or e.country}, {km:,.0f} km apart, within {_span(e.time - before.time)}" + (", same device, so it can be a VPN" if same else ""),
                              "T1078.004", "Ask the user about the trip or a VPN. Add company networks with --vpn", e.ip)


def device_code(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    """The victim types a code on the real Microsoft page and signs in the device of the attacker. MFA does not help."""
    normal: set[str] = set()
    first = events[0].time if events else 0
    for e in events:
        if e.ok and e.protocol == "deviceCode":
            if e.user not in normal:
                new = e.time - first >= s.learn_days * 86400
                yield Finding("device-code", "high" if new else "medium", e.user, e.time, f"first sign-in with a device code ({e.app or 'unknown app'}, {e.country or e.ip})", "T1528",
                              "Ask if the user connected a TV or a command line tool. If not, end all sessions and remove new devices. Block this flow in Conditional Access", e.ip)
            normal.add(e.user)


def stolen_session(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    """A session does not move to another browser. If it does, somebody has copied the cookie or token."""
    own = [ipaddress.ip_network(n, strict=False) for n in s.vpn]
    start: dict[tuple, SignIn] = {}
    told = set()
    for e in events:
        if not e.ok or not e.session:
            continue
        a = start.setdefault((e.user, e.session), e)
        if a is e or (e.user, e.session) in told or network(a.ip) == network(e.ip) or _inside(e.ip, own):
            continue
        other_agent, other_country = bool(a.agent and e.agent and _family(a.agent) != _family(e.agent)), bool(a.country and e.country and a.country != e.country)
        if other_agent or other_country:
            told.add((e.user, e.session))
            what = " and ".join(t for t, x in ((f"browser ({a.agent} -> {e.agent})", other_agent), (f"country ({a.country} -> {e.country})", other_country)) if x)
            yield Finding("stolen-session", "critical" if other_agent and other_country else "high", e.user, e.time, f"the same session moved to another {what}", "T1539",
                          "End all sessions. A new password alone does not stop a stolen session", e.ip)


def legacy(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    told = set()
    for e in events:
        if e.ok and e.protocol == "legacy" and e.user not in told:
            told.add(e.user)
            yield Finding("legacy-protocol", "medium", e.user, e.time, "signed in with an old protocol that knows no MFA", "T1078.004", "Switch off legacy authentication", e.ip)


def new_place(events: list[SignIn], s: Settings) -> Iterable[Finding]:
    known: dict[str, tuple[set, set, float]] = {}
    for e in events:
        if not e.ok or not e.country:
            continue
        if e.user not in known:
            known[e.user] = (set(), set(), e.time)
        countries, agents, since = known[e.user]
        if e.time - since > s.learn_days * 86400 and e.country not in countries and e.agent and _family(e.agent) not in agents:
            yield Finding("new-country-and-device", "medium", e.user, e.time, f"first sign-in from {e.country}, and with {e.agent}", "T1078.004", "Ask the user", e.ip)
        countries.add(e.country)
        agents.add(_family(e.agent))


def _family(agent: str) -> str:
    """Browser and system without versions, because updates are no new device."""
    return " ".join(w for w in agent.lower().split() if not any(c.isdigit() for c in w))


def _inside(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def _span(seconds: float) -> str:
    m = round(seconds / 60)
    return f"{m} min" if m < 120 else f"{m / 60:.1f} h"


ALL: list[Callable] = [spray, brute_force, mfa_fatigue, travel, device_code, stolen_session, legacy, new_place]


def hunt(events: list[SignIn], settings: Settings | None = None) -> list[Finding]:
    s = settings or Settings()
    events = sorted(events, key=lambda e: e.time)
    out = [f for fn in ALL for f in fn(events, s)]
    return sorted(out, key=lambda f: (-LEVELS[f.level], f.time))


def by_user(findings: list[Finding]) -> list[tuple[str, int, list[Finding]]]:
    """Users with the most urgent first. Several different signs for one user weigh more than one."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.user:
            groups[f.user].append(f)
    points = {"critical": 60, "high": 30, "medium": 12, "low": 4}
    rows = [(u, min(100, sum(points[lvl] for lvl in {f.id: f.level for f in fs}.values())), sorted(fs, key=lambda f: f.time)) for u, fs in groups.items()]
    return sorted(rows, key=lambda r: (-r[1], r[0]))
