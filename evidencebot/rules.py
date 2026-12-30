"""The signs of a break-in this bot looks for. Every rule can be read, tested and changed.

Each finding says what was seen, what innocent thing could explain it, and how to find out.
Attack IDs are from MITRE ATT&CK 20.2.
"""
import datetime as dt
import math
from collections import defaultdict

GUESSES = 5            # failed sign-ins before a success
PUSHES = 3             # denied MFA pushes before an approval
FAST = 900             # km/h, about the speed of a passenger jet
FAR = 500              # km, ignores nearby places and rough locations
DOWNLOADS = 50         # files one account downloads within an hour
DENIED = 10            # refused AWS requests within 10 minutes
SECRETS = 3            # different secrets read within an hour
HOUR = dt.timedelta(hours=1)

PUSH = "user.authentication.auth_via_mfa"
SIGN_IN = {"user.session.start", "ConsoleLogin"}
LOGGING_OFF = {"StopLogging": "CloudTrail", "DeleteTrail": "CloudTrail", "DeleteDetector": "GuardDuty",
               "StopConfigurationRecorder": "AWS Config", "DeleteFlowLogs": "network flow logs"}
EXPOSE = {"PutBucketPolicy", "PutBucketAcl", "DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock",
          "ModifySnapshotAttribute", "ModifyDBSnapshotAttribute", "ModifyImageAttribute"}


def finding(level, title, attack, events, what, innocent, check, entry=0, suspect=None):
    """entry: how well this explains the way in, 0 for not at all. suspect: the event to follow, if not the last."""
    return {"level": level, "title": title, "attack": attack, "events": events, "user": events[-1]["user"],
            "ips": sorted({e["ip"] for e in events if e["ip"]}), "start": events[0]["t"], "end": events[-1]["t"],
            "what": what, "innocent": innocent, "check": check, "entry": entry, "suspect": suspect or events[-1]}


def by_user(events):
    out = defaultdict(list)
    for e in events:
        out[e["user"]].append(e)
    return out


def distance(a, b):
    """Kilometres between two events."""
    la, lb = math.radians(a["lat"]), math.radians(b["lat"])
    dlon = math.radians(b["lon"] - a["lon"])
    h = math.sin((lb - la) / 2) ** 2 + math.cos(la) * math.cos(lb) * math.sin(dlon / 2) ** 2
    return 12742 * math.asin(min(1, math.sqrt(h)))


def busiest(events, span):
    """The busiest stretch of this length."""
    best, start = (0, 0), 0
    for end, e in enumerate(events):
        while e["t"] - events[start]["t"] > span:
            start += 1
        if end + 1 - start > best[1] - best[0]:
            best = (start, end + 1)
    return events[best[0]:best[1]]


def guessed_password(events):
    for user, mine in by_user(events).items():
        failed = []
        for e in mine:
            if e["action"] not in SIGN_IN:
                continue
            failed = [f for f in failed if e["t"] - f["t"] <= HOUR]
            if e["ok"] is False:
                failed.append(e)
            elif e["ok"] and len(failed) >= GUESSES:
                if e["ip"] in {f["ip"] for f in failed}:
                    yield finding("High", "A password may have been guessed", "T1110", failed + [e],
                                  f"{len(failed)} failed sign-ins, then a success from the same address.",
                                  "The person forgot their password.", f"Ask {user} if they signed in then.", entry=2)
                failed = []


def push_fatigue(events):
    denied_push = lambda e: e["action"] == "user.mfa.okta_verify.deny_push" or \
        e["action"] == PUSH and e["ok"] is False and "PUSH" in e["factor"].upper()
    for user, mine in by_user(events).items():
        denied = []
        for e in mine:
            denied = [d for d in denied if e["t"] - d["t"] <= HOUR]
            if denied_push(e):
                denied.append(e)
            elif e["action"] == PUSH and e["ok"] and len(denied) >= PUSHES:
                yield finding("High", "Someone was worn down by MFA prompts", "T1621", denied + [e],
                              f"{len(denied)} MFA prompts were denied, then one was approved.",
                              "The person tapped the wrong button on their own sign-in.",
                              f"Ask {user} by phone, not email or chat, whether those prompts were theirs.", entry=2)
                denied = []


def impossible_travel(events):
    for user, mine in by_user(events).items():
        last, first = None, {}
        for e in mine:
            if e["action"] not in SIGN_IN or not e["ok"] or e["lat"] is None or e["lon"] is None:
                continue
            first.setdefault(e["ip"], e["t"])
            if last and last["ip"] != e["ip"]:
                km, hours = distance(last, e), max((e["t"] - last["t"]).total_seconds() / 3600, 1 / 60)
                if km >= FAR and km / hours > FAST:
                    odd = max(last, e, key=lambda x: first[x["ip"]])  # the address this account started using most recently
                    took = f"{round(hours * 60)} minutes" if hours < 2 else f"{hours:.1f} hours"
                    yield finding("High", "Sign-ins too far apart to be one person", "T1078.004", [last, e],
                                  f"{last['place'] or last['ip']}, then {e['place'] or e['ip']} {took} later, "
                                  f"{round(km):,} km away.",
                                  "A VPN or phone network can make someone appear somewhere else.",
                                  f"Ask {user} where they were, and check whether {odd['ip']} is a company VPN.", entry=1, suspect=odd)
            last = e


def mfa_changes(events):
    first = {}  # when each account was first seen at each address
    for e in events:
        if e["ok"] is not False and e["ip"]:
            first.setdefault(e["user"], {}).setdefault(e["ip"], e["t"])
        if e["action"] not in ("user.mfa.factor.activate", "user.mfa.factor.deactivate", "user.mfa.factor.reset_all") or e["ok"] is False:
            continue
        seen = first.get(e["user"], {})
        strange = len(seen) > 1 and e["t"] - seen.get(e["ip"], e["t"]) < 24 * HOUR
        added = e["action"].endswith(".activate")
        yield finding("High" if strange else "Low", "An MFA device was added" if added else "MFA was removed",
                      "T1098.005" if added else "T1556.006", [e],
                      e["text"] + (" from an address first seen less than a day before." if strange else "."),
                      "A new phone.", f"Ask {e['user']} if the change was theirs. Undo it if it wasn't.")


def new_admin(events):
    for e in events:
        if e["ok"] is False:
            continue
        p = e["extra"].get("params", {})
        if e["action"] in ("user.account.privilege.grant", "group.privilege.grant"):
            yield finding("Medium", "Someone was given Okta admin rights", "T1098.003", [e], f"For: {e['target'] or 'not recorded'}.",
                          "A normal access request.", "Match it to a ticket.")
        elif e["action"] in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and \
                "administratoraccess" in str(p.get("policyArn", "")).lower():
            yield finding("High", "Someone was given full control of AWS", "T1098.003", [e],
                          f"AdministratorAccess went to {e['target']}.", "A planned change by the cloud team.",
                          "Match it to a ticket. Remove the permission if there isn't one.")


def new_credentials(events):
    for e in events:
        if e["ok"] is False:
            continue
        if e["action"] == "system.api_token.create":
            yield finding("Medium", "An Okta API token was created", "T1098.001", [e], f"Name: {e['target'] or 'not recorded'}.",
                          "A new integration.", "Ask who owns it. Revoke it if nobody does.")
        elif e["action"] == "CreateUser":
            yield finding("Medium", "A new AWS user was created", "T1136.003", [e], f"Name: {e['target']}.",
                          "A planned service account.", "Match it to a ticket.")
        elif e["action"] == "CreateAccessKey":
            key = (e["extra"]["answer"].get("accessKey") or {}).get("accessKeyId", "")
            yield finding("Medium", "A new AWS access key was created", "T1098.001", [e],
                          f"Key {key or 'ID not recorded'} for {e['target'] or e['user']}. Keys keep working after a password reset.",
                          "A planned key rotation.", "Find out who holds it. Turn it off if nobody claims it.")
        elif e["action"] == "CreateLoginProfile":
            yield finding("Medium", "An AWS user was given a console password", "T1098.001", [e], f"For: {e['target']}.",
                          "New staff access.", "Match it to a ticket.")


def logging_off(events):
    for e in events:
        if e["action"] in LOGGING_OFF and e["ok"]:
            yield finding("High", "Security logging was turned off", "T1685.002", [e],
                          f"{LOGGING_OFF[e['action']]}{': ' + e['target'] if e['target'] else ''}. Anything done while it was off may not be recorded.",
                          "Planned maintenance or a trail being replaced.", "Match it to a change record, and turn it back on.")


def root_and_no_mfa(events):
    for e in events:
        if e["action"] != "ConsoleLogin" or not e["ok"]:
            continue
        if e["extra"].get("who") == "Root":
            yield finding("Medium", "The AWS root account was used", "T1078.004", [e], "Root can do anything and is rarely needed.",
                          "A billing or account task that needs root.", "Ask the account owner.")
        elif e["extra"].get("who") == "IAMUser" and e["extra"]["more"].get("MFAUsed") == "No":
            yield finding("Medium", "Someone signed in to AWS without MFA", "T1078.004", [e], "A stolen password would be enough here.",
                          "MFA was never set up for this user.", f"Ask {e['user']} if it was them.")


def downloads(events):
    for user, mine in by_user(e for e in events if e["action"] == "GetObject" and e["ok"]).items():
        if user == "AWS service":
            continue
        burst = busiest(mine, HOUR)
        if len(burst) >= DOWNLOADS:
            buckets = sorted({e["target"].split("/")[0] for e in burst})
            yield finding("High", "A large number of files were downloaded", "T1530", burst,
                          f"{len(burst):,} files from {', '.join(buckets[:3])} in under an hour.",
                          "A backup, a report or a data job.", f"Ask the owner of {', '.join(buckets[:3])} what's in it and who should be reading it.")


def secrets(events):
    for user, mine in by_user(e for e in events if e["action"] == "GetSecretValue" and e["ok"]).items():
        burst = busiest(mine, HOUR)
        names = sorted({e["target"] for e in burst})
        if len(names) >= SECRETS and user != "AWS service":
            yield finding("Medium", "Several saved passwords or keys were read", "T1555.006", burst,
                          f"{len(names)} secrets: {', '.join(names[:5])}.", "An app starting up.",
                          f"Change these secrets if this wasn't an app you know: {', '.join(names[:5])}.")


def probing(events):
    for user, mine in by_user(e for e in events if e["source"] == "AWS" and e["ok"] is False
                              and ("AccessDenied" in e["reason"] or "Unauthorized" in e["reason"])).items():
        burst = busiest(mine, HOUR / 6)
        if len(burst) >= DENIED:
            yield finding("Medium", "An account tried many things it isn't allowed to do", "T1580", burst,
                          f"{len(burst)} requests refused within 10 minutes.", "A broken script or missing permission.",
                          f"Ask {user} what they were running.")


def exposed(events):
    for e in events:
        if e["action"] not in EXPOSE or not e["ok"]:
            continue
        p = str(e["extra"]["params"]).lower().replace(" ", "")
        public = "'aws':'*'" in p or "'principal':'*'" in p or '"principal":"*"' in p or '"aws":"*"' in p or "allusers" in p \
            or "'group':'all'" in p or "publicaccessblock" in e["action"].lower()
        shared = "'userid':" in p
        if public or shared:
            yield finding("High" if public else "Medium", "Data may have been shared outside the company", "T1537", [e],
                          f"{e['text']}: {e['target']}" + (", open to the public." if public else ", shared with another account."),
                          "A public website, or a partner you work with.", "Undo the change if nobody can explain it.")


def reported(events):
    for e in events:
        if e["action"] == "user.account.report_suspicious_activity_by_enduser":
            yield finding("Medium", "A user reported suspicious activity", "", [e], f"{e['user']} told Okta something wasn't them.",
                          "A sign-in they forgot about.", f"Call {e['user']} and ask what they saw.")


RULES = [guessed_password, push_fatigue, impossible_travel, mfa_changes, new_admin, new_credentials, logging_off,
         root_and_no_mfa, downloads, secrets, probing, exposed, reported]


def run(events):
    found = [f for rule in RULES for f in rule(events)]
    return sorted(found, key=lambda f: (["High", "Medium", "Low"].index(f["level"]), f["start"]))
