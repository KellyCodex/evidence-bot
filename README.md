# Evidence Bot

[![Tests](https://github.com/KellyCodex/evidence-bot/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/KellyCodex/evidence-bot/actions/workflows/tests.yml)

You have the logs. Did anyone get in?

Evidence Bot reads Okta and AWS CloudTrail exports, puts them on one timeline, and writes a one-page finding: what points to a break-in, what the logs can't tell you, and what to do next.

![Report showing strong signs of a break-in, with who, where, how, what was downloaded and what is still open](docs/report.png)

- **Your logs stay on your computer.** Nothing is uploaded, and no AI is used.
- **It follows the attacker.** It starts at the suspicious sign-in and tracks the address and any access keys it created.
- **It admits what it can't see.** Missing logs, unreadable files and times when logging was off are listed next to the findings.
- **It never declares a breach, or the lack of one.** Quiet logs get "No known signs in these logs", not an all-clear.
- **It keeps a chain of custody.** Every file is fingerprinted when it's added and checked again on every run.

## Try it

You need Python 3.10 or newer, and nothing else.

**Windows:** double-click `1 - Try the demo.bat`. **Any system:** run `python -m evidencebot demo`.

The demo is a made-up break-in at a made-up company. Someone is worn down by MFA prompts, 240 files are downloaded, a new admin user appears and logging is turned off.

![Timeline of what the attacker did, with a marked gap where logging was off](docs/timeline.png)

## Check a real case

1. Export the logs.
   - **Okta:** in the admin console, open **Reports**, then **System Log**, choose the dates and click **Download CSV**. JSON from the API works too.
   - **AWS:** copy the CloudTrail files from their S3 bucket (`.json.gz`). JSON from Event history or `aws cloudtrail lookup-events` works too, but doesn't include file downloads.
2. Double-click `2 - Check a case.bat`, or run `python -m evidencebot case`.
3. Enter a case name and your name. Put **copies** of the logs in the folder it opens, then press Enter.

To check a case again after adding logs, use the same case name. Get a few weeks of logs from before the incident if you can, so normal activity is there to compare against.

Each case gets its own folder in `cases`:

| File | What it is |
|---|---|
| `report/report.html` | The finding. A button copies a short summary for the incident channel |
| `report/timeline.csv` | Every event in time order, in UTC, with the file and row it came from |
| `report/findings.json` | The findings, for other tools |
| `custody.jsonl` | Who added each file, when, and its SHA-256 |

### In Docker

The container has no network and no admin rights, and it can read the original logs but not change them.

```
docker compose up --build demo
docker compose cp demo:/app/cases/Demo/report ./demo-report
```

For a real case, put the logs in `cases/SIR-12/evidence`, then:

```
# Windows PowerShell
$env:CASE="SIR-12"; $env:BY="Your name"; docker compose run --rm --build case

# Mac or Linux
CASE=SIR-12 BY="Your name" RUN_AS="$(id -u):$(id -g)" docker compose run --rm --build case
```

The report lands in `cases/SIR-12/report`. With no network, it can't check the attacker's addresses against known-bad lists, and the report says so.

## What it looks for

| Sign | Threshold | ATT&CK |
|---|---|---|
| Password guessed | 5 failed sign-ins, then a success from the same address, within an hour | T1110 |
| Worn down by MFA prompts | 3 denied, then one approved, within an hour | T1621 |
| Sign-ins too far apart | 500 km or more, faster than a passenger jet | T1078.004 |
| MFA device added or removed | Any. High if the address is new for that account | T1098.005, T1556.006 |
| Admin rights given | Okta admin, or AWS AdministratorAccess | T1098.003 |
| New users, keys and tokens | Any | T1136.003, T1098.001 |
| Logging turned off | CloudTrail, GuardDuty, AWS Config or flow logs | T1685.002 |
| Many files downloaded | 50 by one account in an hour | T1530 |
| Many secrets read | 3 different ones in an hour | T1555.006 |
| Many refused requests | 10 in 10 minutes | T1580 |
| Data shared or made public | Storage and snapshots | T1537 |
| AWS root used, or sign-in without MFA | Any | T1078.004 |
| Someone reported suspicious activity | Any | |

Every finding also says what innocent thing could explain it and how to check. The rules are in `evidencebot/rules.py`, with the thresholds at the top. Attack IDs are from MITRE ATT&CK 20.2.

If the report finds a suspicious sign-in, it checks the addresses against free lists of known-bad ones from the Tor Project, Feodo Tracker and Spamhaus. The lists are downloaded and compared on your computer. Use `--offline` to skip this.

## Security built in

Logs can contain text an attacker wrote, so the bot treats every one as hostile:

- The report can't run anything hidden in a log, or load or send anything over the internet.
- Text that Excel would run as a formula is made harmless in `timeline.csv`.
- Evidence is only opened for reading, and files over 1 GB unpacked are refused.
- It has no keys, no AI and no packages to poison. GitHub Actions are locked to exact versions.
- A file named `PAUSED` in this folder stops it.

## Limits

- It covers Okta and AWS only. It doesn't read laptops, email, Microsoft 365 or other apps, and it doesn't do disk or memory forensics.
- It finds the signs in the table. A careful attacker can avoid them.
- It follows an attacker only after a suspicious sign-in. If someone used a stolen AWS key and never touched Okta, you'll still see findings, but they won't be joined into one story.
- An address used by three or more accounts is treated as an office or VPN and isn't followed.
- Locations come from Okta and can be wrong. VPNs and phone networks cause false alarms.
- Custody starts when a file is added here. It can't show what happened to a file before that, and the record is only as safe as the computer it's on. For a legal case, keep the originals somewhere write-protected and follow counsel's process.
- It's a prototype that has been tested on made-up logs, not a real incident.

Nothing is deleted automatically. Decide how long to keep it, and check with legal before you delete anything from a real incident.

## Development

```
python -m unittest discover -v
```

| File | Job |
|---|---|
| `readers.py` | Reads the exports |
| `rules.py` | The signs it looks for |
| `analysis.py` | Joins findings into one story and lists the unknowns |
| `custody.py` | Fingerprints files and keeps the record |
| `feeds.py` | Checks addresses against known-bad lists |
| `report.py` | Writes the report, timeline and summary |
| `demo.py` | Makes the demo logs |

## License

[MIT](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).
