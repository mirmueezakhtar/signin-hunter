"""Makes a sign-in log in the form of Entra ID with normal days and eight attacks. All names and addresses are invented."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

PLACES = {"Islamabad": ("PK", 33.68, 73.05), "Lahore": ("PK", 31.55, 74.34), "Karachi": ("PK", 24.86, 67.01), "Frankfurt": ("DE", 50.11, 8.68), "Sao Paulo": ("BR", -23.55, -46.63), "Dubai": ("AE", 25.20, 55.27)}
AGENTS = [("Chrome 143.0", "Windows 11"), ("Edge 143.0", "Windows 11"), ("Safari 19.1", "iOS 19"), ("Chrome 143.0", "Android 16")]


def make(seed: int = 7, users: int = 40, days: int = 21) -> tuple[list[dict], dict[str, set[str]]]:
    """(log, {detection: users that must be found})"""
    r = random.Random(seed)
    start = datetime(2026, 11, 30, tzinfo=timezone.utc)
    names = [f"user{i:02}@company.example" for i in range(users)]
    log: list[dict] = []

    def add(t, user, ip, city, agent, code=0, app="Office 365 Exchange Online", client="Browser", proto="none", session=""):
        c, lat, lon = PLACES[city]
        log.append({"createdDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "userPrincipalName": user, "ipAddress": ip, "appDisplayName": app, "clientAppUsed": client, "authenticationProtocol": proto,
                    "status": {"errorCode": code}, "sessionId": session, "isInteractive": True, "deviceDetail": {"browser": agent[0], "operatingSystem": agent[1]},
                    "location": {"city": city, "countryOrRegion": c, "geoCoordinates": {"latitude": lat, "longitude": lon}}})

    home = {u: (r.choice(["Islamabad", "Lahore", "Karachi"]), f"203.0.113.{i + 1}", f"10.{i}.0.9", AGENTS[i % 2], AGENTS[2 + i % 2]) for i, u in enumerate(names)}
    home = {u: (c, ip, f"198.51.{100 + i}.{7}", a, b) for i, (u, (c, ip, _, a, b)) in enumerate(home.items())}
    for d in range(days):
        for u, (city, office, mobile, pc, phone) in home.items():
            if (start + timedelta(days=d)).weekday() >= 5 and r.random() < 0.7:
                continue
            if u == names[30] and d in (10, 11):
                continue        # on a plane
            t = start + timedelta(days=d, hours=4 + r.random() * 2)
            for _ in range(r.choice([0, 0, 0, 1, 2])):          # everybody mistypes
                add(t, u, office, city, pc, 50126)
                t += timedelta(seconds=20)
            if r.random() < 0.04:
                add(t, u, office, city, pc, 500121)             # phone was not at hand
                t += timedelta(minutes=2)
            s = f"s-{u[:6]}-{d}"
            add(t, u, office, city, pc, session=s)
            add(t + timedelta(hours=3), u, office, city, pc, session=s)
            if r.random() < 0.6:
                add(t + timedelta(hours=8 + r.random() * 5), u, mobile, city, phone, session=s + "m")
    # a business trip with a real flight must not be reported as impossible
    traveller = names[30]
    t = start + timedelta(days=10, hours=20)
    add(t, traveller, "192.0.2.77", "Dubai", home[traveller][3], session="trip")

    day = lambda n, h: start + timedelta(days=n, hours=h)
    linux = ("Firefox 145.0", "Linux")
    spray_ip = lambda: f"192.0.2.{r.randint(100, 120)}"
    for i, u in enumerate(names[:25]):
        add(day(12, 1) + timedelta(seconds=90 * i), u, spray_ip(), "Frankfurt", linux, 50126, client="Other clients")
    add(day(12, 2), names[3], spray_ip(), "Frankfurt", linux, 50126)
    add(day(12, 2.1), names[3], spray_ip(), "Frankfurt", linux, 0, session="x1")
    add(day(12, 2.2), names[8], spray_ip(), "Frankfurt", linux, 50076)
    for i in range(14):
        add(day(13, 22) + timedelta(seconds=30 * i), names[11], "192.0.2.200", "Frankfurt", linux, 50126)
    add(day(13, 22.2), names[11], "192.0.2.200", "Frankfurt", linux, 0, session="x2")
    for i in range(7):
        add(day(14, 23) + timedelta(seconds=70 * i), names[15], "192.0.2.210", "Sao Paulo", linux, 500121)
    add(day(14, 23.2), names[15], "192.0.2.210", "Sao Paulo", linux, 0, session="x3")
    add(day(15, 9), names[18], "192.0.2.220", "Frankfurt", ("", ""), 0, app="Microsoft Authentication Broker", proto="deviceCode", session="x4")
    stolen = f"s-{names[21][:6]}-16"
    add(day(16, 5.9), names[21], home[names[21]][1], home[names[21]][0], home[names[21]][3], session=stolen)
    add(day(16, 7.5), names[21], "192.0.2.230", "Sao Paulo", linux, session=stolen)
    add(day(17, 3), names[24], "192.0.2.240", "Frankfurt", ("", ""), 0, client="IMAP4", session="x6")
    log.sort(key=lambda e: e["createdDateTime"])
    truth = {"password-spray": {""}, "spray-success": {names[3], names[8]}, "brute-force": {names[11]}, "mfa-fatigue": {names[15]}, "mfa-fatigue-success": {names[15]},
             "device-code": {names[18]}, "stolen-session": {names[21]}, "legacy-protocol": {names[24]}}
    return log, truth
