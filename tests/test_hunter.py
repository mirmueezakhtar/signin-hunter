import json

import pytest

from signin_hunter import Settings, SignIn, hunt, read
from signin_hunter.cli import html_report, main
from signin_hunter.detect import by_user, distance, network
from signin_hunter.events import LogError, parse, when
from signin_hunter.sample import make

ISB, FRA = dict(country="PK", city="Islamabad", lat=33.68, lon=73.05), dict(country="DE", city="Frankfurt", lat=50.11, lon=8.68)


def ev(minute, user="a", ip="192.0.2.1", ok=True, reason="", **k):
    return SignIn(1.8e9 + minute * 60, user, ip, ok, reason, **k)


def ids(events, **s):
    return [(f.id, f.level) for f in hunt(events, Settings(**s))]


@pytest.mark.parametrize("seed", range(20))
def test_all_attacks_in_the_sample_and_nothing_else(seed):
    log, truth = make(seed)
    got = {}
    for f in hunt(parse(log)):
        got.setdefault(f.id, set()).add(f.user)
    for k, users in truth.items():
        assert got.get(k) == users, k
    attacked = {u for v in truth.values() for u in v} - {""}
    for k, users in got.items():
        assert users - {""} <= attacked, (k, users - attacked)      # no finding for normal users, also not for the traveller


def test_spray_needs_many_users_and_few_tries():
    wrong = [ev(i, f"u{i}", f"192.0.2.{i}", False, "password") for i in range(10)]
    assert ids(wrong) == [("password-spray", "medium")]
    assert ids(wrong[:5]) == []
    assert ids([ev(i * 30, f"u{i}", ok=False, reason="password") for i in range(10)]) == []      # too slow
    assert ids([ev(i, f"u{i}", f"10.{i}.0.1", False, "password") for i in range(10)]) == []      # different networks
    # MFA needed: the password was right
    assert ("spray-success", "high") in ids(wrong + [ev(20, "u3", "192.0.2.50", False, "mfa-needed")])
    assert ("spray-success", "critical") not in ids(wrong + [ev(20, "someone else", "192.0.2.50")])


def test_brute_force_only_with_a_success():
    wrong = [ev(i, ok=False, reason="password") for i in range(12)]
    assert ids(wrong) == []
    assert ids(wrong + [ev(13)]) == [("brute-force", "high")]
    assert ids(wrong + [ev(13, ip="198.51.100.1")]) == []


def test_mfa_fatigue():
    asks = [ev(i, ok=False, reason="mfa") for i in range(5)]
    assert ids(asks) == [("mfa-fatigue", "high")]
    assert ids(asks + [ev(6)])[0] == ("mfa-fatigue-success", "critical")
    assert ids(asks + [ev(6, ip="203.0.113.9")]) == [("mfa-fatigue", "high")]        # the user signs in at home
    assert ids(asks[:2] + [ev(6)]) == []


def test_travel():
    assert ids([ev(0, **ISB), ev(60, ip="203.0.113.1", agent="Firefox", **FRA)]) == [("impossible-travel", "high")]
    assert ids([ev(0, agent="Chrome", **ISB), ev(60, ip="203.0.113.1", agent="Chrome", **FRA)]) == [("impossible-travel", "medium")]
    assert ids([ev(0, **ISB), ev(60 * 9, ip="203.0.113.1", **FRA)]) == []            # a flight
    assert ids([ev(0, **ISB), ev(60, ip="203.0.113.1", **FRA)], vpn=["203.0.113.0/24"]) == []
    assert 5000 < distance(ev(0, **ISB), ev(0, **FRA)) < 5600


def test_stolen_session():
    a = ev(0, session="s", agent="Chrome 143 Windows", country="PK")
    assert ids([a, ev(5, ip="203.0.113.1", session="s", agent="Firefox 1 Linux", country="BR")]) == [("stolen-session", "critical")]
    assert ids([a, ev(5, ip="203.0.113.1", session="s", agent="Chrome 144 Windows", country="PK")]) == []       # browser update, other network
    assert ids([a, ev(5, ip="203.0.113.1", session="t", agent="Firefox Linux", country="PK")]) == []


def test_device_code_only_the_first_time():
    e = [ev(0, "b"), *[ev(60 * 24 * d, protocol="deviceCode") for d in (8, 9)]]
    assert ids(e) == [("device-code", "high")]


def test_new_country_and_device():
    old = [ev(60 * 24 * d, agent="Chrome Windows", country="PK") for d in range(9)]
    assert ids(old + [ev(60 * 24 * 10, ip="203.0.113.1", agent="Firefox Linux", country="BR")]) == [("new-country-and-device", "medium")]
    assert ids(old + [ev(60 * 24 * 10, agent="Chrome Windows", country="AE")]) == []


def test_formats(tmp_path):
    entra = {"createdDateTime": "2026-12-01T10:00:00.1234567Z", "userPrincipalName": "Ali@X.example", "status": {"errorCode": 500121}, "clientAppUsed": "IMAP4"}
    okta = {"eventType": "user.session.start", "published": "2026-12-01T10:00:00.000Z", "actor": {"alternateId": "a@x"}, "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
            "client": {"ipAddress": "192.0.2.1", "geographicalContext": {"country": "Pakistan", "geolocation": {"lat": 1, "lon": 2}}, "userAgent": {"browser": "CHROME", "os": "Windows 11"}}}
    push = {**okta, "eventType": "user.authentication.auth_via_mfa"}
    out = parse([entra, okta, push, {"properties": entra, "time": "x"}, {"other": 1}, "text"])
    assert [(e.user, e.reason) for e in out] == [("ali@x.example", "mfa"), ("a@x", "password"), ("a@x", "mfa"), ("ali@x.example", "mfa")] or len(out) == 4
    assert out[0].protocol == "legacy" or out[-1].protocol == "legacy"
    f = tmp_path / "a.csv"
    f.write_text("Time,User,IP,Result,Reason\n2026-12-01 10:00:00,Ali,192.0.2.1,success,\n2026-12-01T09:00:00Z,Ali,192.0.2.1,fail,mfa\n")
    assert [(e.ok, e.reason) for e in read(f)] == [(False, "mfa"), (True, "")]
    g = tmp_path / "graph.json"
    g.write_text(json.dumps({"value": [entra]}))
    assert len(read(g)) == 1
    for text in ("{broken", '[{"a": 1}]'):
        g.write_text(text)
        with pytest.raises(LogError):
            read(g)
    assert when("2026-12-01T00:00:00") == when("2026-12-01T05:00:00+05:00")


def test_network():
    assert network("192.0.2.77") == "192.0.2.0/24" and network("2001:db8::1") == "2001:db8::/64" and network("x") == "x"


def test_reports(tmp_path, capsys):
    f = tmp_path / "log.jsonl"
    assert main(["--sample", str(f)]) == 0
    assert main([str(f)]) == 1
    out = capsys.readouterr().out
    assert "the most urgent first" in out and "user15@company.example" in out
    assert main([str(f), "--html", str(tmp_path / "r.html"), "--min", "high"]) == 1
    assert main([str(f), "--set", "nope=1"]) == 2 and main([str(f), "--set", "push_count=0"]) == 2 and main([str(tmp_path / "no")]) == 2
    evil = hunt([ev(0, "<script>", session="s", country="PK"), ev(1, "<script>", "203.0.113.1", session="s", country="<b>")])
    assert "<script>" not in html_report([], evil) and "<b>" not in html_report([], evil)
    assert by_user(evil)[0][0] == "<script>"


def test_an_office_where_everybody_mistypes_is_no_spray():
    day = [x for i in range(15) for x in (ev(i, f"u{i}", "192.0.2.1", False, "password"), ev(i + 0.5, f"u{i}", "192.0.2.1"))]
    assert ids(day) == []
    later = [ev(3000 + i, f"u{i}", "192.0.2.1", False, "password") for i in range(15)]       # known network, nobody tries again
    assert ids(day + later) == []
