"""Commands: demo, case and run. Every case is a folder in 'cases'."""
import argparse
import os
import re
import sys
import webbrowser
from pathlib import Path

from . import analysis, custody, demo, feeds, readers, report, safety

CASES = Path("cases")


def folder_name(text):
    """A safe folder name, so a case called ../x can't land somewhere else."""
    return re.sub(r"[^\w\- ]+", "", text).strip()[:60]


def check(name, by, offline=False, show=True):
    if not name or not by.strip():
        sys.exit("A case name and your name are both needed.")
    case = CASES / name
    if not (case / "evidence").is_dir():
        sys.exit(f"There's no case called {name}. Its logs should be in {case / 'evidence'}.")
    if not any(p.is_file() for p in (case / "evidence").rglob("*")):
        sys.exit(f"There are no files in {case / 'evidence'} yet.")
    print("Fingerprinting the evidence...")
    log, problems = custody.check(case, by)
    print("Reading the logs...")
    events, files = readers.read(case / "evidence")
    r = analysis.run(events, files, problems)
    if r["trail"]["ips"] and offline:
        r["unknown"].append("The attacker's addresses weren't checked against known-bad lists, because this ran offline.")
    elif r["trail"]["ips"]:
        r["lists"], failed = feeds.check(r["trail"]["ips"])
        if failed:
            r["unknown"].append(f"These address lists couldn't be reached: {', '.join(failed)}.")
    report.write(case / "report", name, r, log)
    title, sub = report.VERDICT[r["verdict"]]
    print(f"\n{title}. {sub}\n{report.NOT_A_BREACH}\n")
    for f in r["found"]:
        if f["level"] == "High":
            print(f"  {f['title']}: {f['user']}")
    print(f"\nReport: {case / 'report' / 'report.html'}")
    if show:
        webbrowser.open((case / "report" / "report.html").resolve().as_uri())
    return r


def run_demo(a):
    demo.write(CASES / "Demo" / "evidence")
    (CASES / "Demo" / "custody.jsonl").unlink(missing_ok=True)
    print("This is a made-up break-in at a made-up company.\n")
    check("Demo", "Demo", a.offline, not a.quiet)


def new_case(a):
    name = folder_name(input("Case name, such as SIR-12: "))
    if not name:
        sys.exit("A case needs a name.")
    by = input("Your name, for the custody record: ").strip()
    if not by:
        sys.exit("The custody record needs a name.")
    evidence = CASES / name / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    print(f"\nPut copies of the logs in: {evidence.resolve()}")
    if hasattr(os, "startfile"):
        os.startfile(evidence.resolve())
    input("Press Enter when they're in there. ")
    check(name, by, a.offline, not a.quiet)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    p = argparse.ArgumentParser(prog="evidencebot", description="Turns Okta and AWS logs into a timeline and a one-page finding.")
    p.add_argument("--offline", action="store_true", help="don't download the lists of known-bad addresses")
    p.add_argument("--quiet", action="store_true", help="don't open the report")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="try it on a made-up break-in").set_defaults(go=run_demo)
    sub.add_parser("case", help="start or reopen a case").set_defaults(go=new_case)
    r = sub.add_parser("run", help="check a case that already has its logs")
    r.add_argument("name")
    r.add_argument("--by", required=True, help="your name, for the custody record")
    r.set_defaults(go=lambda a: check(folder_name(a.name), a.by, a.offline, not a.quiet))
    a = p.parse_args(argv)
    if safety.paused():
        sys.exit("Evidence Bot is paused. Resume it from Master of Puppets, or delete the PAUSED file.")
    a.go(a)
