"""Reads sign-in logs of Microsoft Entra ID, Okta and simple CSV files into one form."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class LogError(Exception):
    pass


@dataclass
class SignIn:
    time: float
    user: str
    ip: str = ""
    ok: bool = False
    reason: str = ""        # password, mfa, locked, blocked, other (only if not ok)
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    app: str = ""
    protocol: str = ""      # deviceCode, legacy or empty
    agent: str = ""         # browser and system
    session: str = ""
    device: str = ""
    interactive: bool = True


# https://learn.microsoft.com/entra/identity-platform/reference-error-codes
ENTRA = {50126: "password", 50055: "password", 50056: "password", 50034: "password", 50053: "locked", 500121: "mfa", 50074: "mfa-needed", 50076: "mfa-needed", 50079: "mfa-needed", 50072: "mfa-needed",
         53003: "blocked", 53000: "blocked", 53001: "blocked", 50057: "blocked", 530032: "blocked"}
LEGACY = re.compile(r"imap|pop3?|smtp|exchange activesync|other clients|autodiscover|mapi|exchange web services|authenticated smtp|offline address", re.I)


def when(text: Any) -> float:
    if isinstance(text, (int, float)):
        return text / 1000 if text > 1e11 else float(text)
    s = str(text).strip().replace("Z", "+00:00")
    s = re.sub(r"\.(\d{1,6})\d*", lambda m: "." + m[1].ljust(6, "0"), s)    # Entra writes 7 digits
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        raise LogError(f"cannot read the time '{text}'")
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _get(d: Any, *path: Any) -> Any:
    for p in path:
        if isinstance(d, list) and isinstance(p, int):
            d = d[p] if p < len(d) else None
        else:
            d = d.get(p) if isinstance(d, dict) else None
    return d


def from_entra(d: dict) -> SignIn:
    # the log in a storage account or SIEM has the same fields inside of "properties"
    d = {**d, **d["properties"]} if isinstance(d.get("properties"), dict) else d
    code = int(_num(_get(d, "status", "errorCode")) or 0)
    dev, loc = d.get("deviceDetail") or {}, d.get("location") if isinstance(d.get("location"), dict) else {}
    client = str(d.get("clientAppUsed") or "")
    proto = str(d.get("authenticationProtocol") or "")
    agent = " ".join(str(x) for x in (dev.get("browser"), dev.get("operatingSystem")) if x) or str(d.get("userAgent") or "")
    return SignIn(when(d.get("createdDateTime")), str(d.get("userPrincipalName") or d.get("userId") or "").lower(), str(d.get("ipAddress") or ""), code == 0,
                  "" if code == 0 else ENTRA.get(code, "other"), str(loc.get("countryOrRegion") or ""), str(loc.get("city") or ""),
                  _num(_get(loc, "geoCoordinates", "latitude")), _num(_get(loc, "geoCoordinates", "longitude")), str(d.get("appDisplayName") or ""),
                  "deviceCode" if proto == "deviceCode" else "legacy" if LEGACY.search(client) else "", agent,
                  str(d.get("sessionId") or ""), str(dev.get("deviceId") or ""), d.get("isInteractive") is not False)


def from_okta(d: dict) -> SignIn | None:
    kind = d.get("eventType", "")
    if not kind.startswith(("user.session.start", "user.authentication", "user.mfa.okta_verify.deny_push", "app.oauth2.token.grant")):
        return None
    ok = _get(d, "outcome", "result") in ("SUCCESS", "ALLOW")
    text = f"{kind} {_get(d, 'outcome', 'reason') or ''}".lower()
    reason = "" if ok else "mfa" if re.search(r"mfa|deny_push|verify|factor", text) else "locked" if "lock" in text else "password" if re.search(r"invalid_credentials|password", text) else "other"
    if ok and "auth_via_mfa" in kind:
        return None                 # only a step, the session event follows
    geo = _get(d, "client", "geographicalContext") or {}
    return SignIn(when(d.get("published")), str(_get(d, "actor", "alternateId") or "").lower(), str(_get(d, "client", "ipAddress") or ""), ok, reason,
                  str(geo.get("country") or ""), str(geo.get("city") or ""), _num(_get(geo, "geolocation", "lat")), _num(_get(geo, "geolocation", "lon")),
                  str(_get(d, "target", 0, "displayName") or ""), "deviceCode" if "device" in str(_get(d, "debugContext", "debugData", "grantType") or "") else "",
                  " ".join(str(x) for x in (_get(d, "client", "userAgent", "browser"), _get(d, "client", "userAgent", "os")) if x),
                  str(_get(d, "authenticationContext", "externalSessionId") or ""), str(_get(d, "device", "id") or ""))


def from_row(r: dict) -> SignIn:
    r = {str(k).strip().lower(): (v or "").strip() if isinstance(v, str) else v for k, v in r.items() if k}
    ok = str(r.get("result", "")).lower() in ("success", "ok", "true", "1", "0x0")
    return SignIn(when(r["time"]), str(r["user"]).lower(), r.get("ip", ""), ok, "" if ok else str(r.get("reason") or "password"), r.get("country", ""), r.get("city", ""),
                  _num(r.get("lat")), _num(r.get("lon")), r.get("app", ""), r.get("protocol", ""), r.get("agent", ""), r.get("session", ""), r.get("device", ""))


def parse(records: Iterable[Any]) -> list[SignIn]:
    out = []
    for d in records:
        if not isinstance(d, dict):
            continue
        d = d["_source"] if isinstance(d.get("_source"), dict) else d
        if "createdDateTime" in d or "createdDateTime" in (d.get("properties") if isinstance(d.get("properties"), dict) else {}):
            e = from_entra(d)
        elif "eventType" in d and "published" in d:
            e = from_okta(d)
        elif {"time", "user"} <= {str(k).strip().lower() for k in d}:
            e = from_row(d)
        else:
            continue
        if e and e.user:
            out.append(e)
    return sorted(out, key=lambda e: e.time)


def read(path: str | Path) -> list[SignIn]:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise LogError(f"cannot read {p}: {getattr(e, 'strerror', None) or e}")
    if p.suffix.lower() == ".csv":
        rows: list = list(csv.DictReader(text.splitlines()))
    else:
        try:
            data = json.loads(text)
            rows = data if isinstance(data, list) else data.get("value", [data])      # Graph API answers have "value"
        except ValueError:
            rows = []
            for n, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except ValueError:
                        raise LogError(f"{p}, line {n} is not JSON")
    out = parse(rows)
    if rows and not out:
        raise LogError(f"{p} has {len(rows)} entries, but none looks like a sign-in of Entra ID, Okta or a CSV with time and user")
    return out
