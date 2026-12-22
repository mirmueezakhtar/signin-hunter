# signin-hunter

![tests](https://github.com/mirmueezakhtar/signin-hunter/actions/workflows/tests.yml/badge.svg)

Finds identity attacks in the sign-in logs of Microsoft Entra ID, Okta or a simple CSV file, and says which user needs help first.

![The dashboard of signin-hunter](docs/demo.gif)

**Why?** Attackers often do not break in any more, they sign in. The Microsoft Digital Defense Report 2026 lists phishing kits that steal sessions, abuse of OAuth apps and password spray as standard methods of criminals and states ([summary](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-DDR-Exec-Summary.pdf)). These attacks leave no malware, but they do leave traces in the sign-in log.

```
$ signin-hunter --sample log.jsonl
$ signin-hunter log.jsonl
Attacks on many users
  MEDIUM   2026-12-12 01:10  25 users were tried from 192.0.2.0/24  [T1110.003]
           Block the network, look for a success from it, and require MFA for these users

Users, the most urgent first

  user15@company.example  100/100
    HIGH     2026-12-14 23:03  4 MFA requests were refused or ignored in 15 minutes, so somebody has the password  [T1621]
    CRITICAL 2026-12-14 23:12  accepted an MFA request after 7 refused ones  [T1621]
    HIGH     2026-12-14 23:12  Lahore and Sao Paulo, 14,196 km apart, within 8.0 h  [T1078.004]
    MEDIUM   2026-12-14 23:12  first sign-in from BR, and with Firefox 145.0 Linux  [T1078.004]
    -> End all sessions now, reset the password and check new MFA methods and mail rules
```

## Features

- Reads exports of Microsoft Entra ID and Okta, and simple CSV files
- Finds password spray, brute force, MFA fatigue, device code phishing, stolen sessions, impossible travel and old protocols
- Gives each user a risk from 0 to 100, so you know where to start
- Tells the story of each account in order of time, with the next step
- Knows that an office with many typing mistakes is no attack

**Who is it for?** Admins of small companies, SOC teams and students who learn threat hunting.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/signin-hunter
```

Every [release](https://github.com/mirmueezakhtar/signin-hunter/releases) also has the whole program as one file. Start it with `python signin-hunter.pyz`. It needs Python 3.10 or newer and no other libraries.

## Dashboard

```bash
signin-hunter ui
```

Choose the log, name your company networks and set the sensitivity. **One user** shows all sign-ins of one person, to check a finding.

The page runs on your computer, and only your computer can open it.

## Screenshots

### Hunt

At the top the result and a timeline of all attacked users. Below, choose a user on the left and read what happened on the right.

![Hunt](docs/screen-hunt.png)

### One user

All sign-ins of one person with place, device and result, to check a finding.

![One user](docs/screen-user.png)

### Dark colors and phone

<img src="docs/dark.png" width="640" alt="Dark colors"> <img src="docs/phone.png" width="190" alt="On a phone">

## How it works

```mermaid
flowchart LR
  A[Entra ID, Okta or CSV] --> B[Same form for all]
  B --> C[Nine detections]
  C --> D[Group by user]
  D --> E[Risk 0 to 100]
  E --> F[List with the most urgent first]
```

## What it finds

| Attack | How it shows | ATT&CK |
|---|---|---|
| Password spray | one network tries a few passwords with 8 or more users it has never signed in | T1110.003 |
| Spray that worked | a success from this network, or a request for MFA, which means that the password was right | T1110.003 |
| Brute force | 10 or more wrong passwords and then a success | T1110.001 |
| MFA fatigue | 4 refused requests in 15 minutes, worse if one is accepted at last | T1621 |
| Device code phishing | first sign-in of a user with a device code | T1528 |
| Stolen session | the same session goes on in another browser or country | T1539 |
| Impossible travel | faster than 1,000 km/h | T1078.004 |
| Old protocols | IMAP, POP, SMTP, which know no MFA | T1078.004 |
| New country and new device together | after a week of learning | T1078.004 |

## Use

```bash
signin-hunter signins.json                                  # from the Graph API or an export
signin-hunter okta.jsonl --html report.html
signin-hunter log.csv --vpn 198.51.100.0/24 --min high
signin-hunter log.json --set push_count=3 --set spray_users=15
```

A CSV needs the columns `time` and `user`, and can have `ip`, `result`, `reason` (password, mfa, locked), `country`, `city`, `lat`, `lon`, `app`, `protocol`, `agent`, `session` and `device`. Exit code 1 means that there is a high or critical finding.

## How it avoids false alarms

- **Offices:** 40 people behind one address mistype their passwords every morning. That looks like a password spray. So a user only counts if this network was never used by them with success, and if they do not sign in right after the mistake.
- **VPNs:** company networks can be named with `--vpn`. Impossible travel with the same browser is only *medium*.
- **Updates:** a new browser version is no new device.
- **Changing addresses:** attackers use many addresses of one provider, so the /24 network counts (/64 for IPv6).

## Is it any good?

The tests make 20 different logs with 40 users and 3 weeks, normal days with typing mistakes, phones and a business trip, plus 8 kinds of attacks. All attacks are found, and there is no finding for a normal user. But these logs are invented, and real ones are messier. Run it on a month of your own logs first and change the limits.

## Limitations

- It reads files. It is no replacement for a SIEM that watches all the time.
- A phishing kit that uses an address in the same country and the same browser as the victim is hard to see in a sign-in log.
- Some fields, like the session, are only in newer or paid versions of the logs. Without them these detections stay silent.
- Coordinates come from the log and can be wrong, most of all for mobile networks.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT. The font of the dashboard is [Archivo](https://github.com/Omnibus-Type/Archivo), under the SIL Open Font License.
