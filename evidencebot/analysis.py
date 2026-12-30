"""Joins the findings into one story: who, from where, what they touched, and what we can't see."""
import datetime as dt
import ipaddress

from . import rules

SHARED = 3  # an address used by this many accounts is probably an office or VPN
DAY = dt.timedelta(days=1)


def public(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False  # AWS puts a service name here for its own calls


def follow(events, found):
    """Every event tied to a suspicious sign-in: same address, or a key that address created."""
    people = {}
    for e in events:
        if e["ip"] and e["ok"] is not False:
            people.setdefault(e["ip"], set()).add(e["user"])
    started = {}  # address -> when it became suspicious
    for f in found:
        if f["entry"] and f["level"] == "High":
            ip, t = f["suspect"]["ip"], min(e["t"] for e in f["events"] if e["ip"] == f["suspect"]["ip"])
            if public(ip) and len(people.get(ip, ())) < SHARED:
                started[ip] = min(started.get(ip, t), t)
    ids, keys, users = set(), {}, {}
    grew = bool(started)
    while grew:
        grew = False
        for n, e in enumerate(events):
            by_key = e["key"] in keys and e["t"] >= keys[e["key"]]
            if n in ids or not (by_key or e["ip"] in started and e["t"] >= started[e["ip"]]):
                continue
            ids.add(n)
            grew = True
            if by_key and public(e["ip"]) and len(people.get(e["ip"], ())) < SHARED:
                started.setdefault(e["ip"], e["t"])
            if e["ok"] is not False:
                users.setdefault(e["user"], e["t"])
                if e["action"] == "CreateAccessKey":
                    made = (e["extra"]["answer"].get("accessKey") or {}).get("accessKeyId")
                    if made:
                        keys[made] = e["t"]
    return {"events": [events[n] for n in sorted(ids)], "ips": started, "keys": keys, "users": users}


def blind(events):
    """Times when CloudTrail was off."""
    out, off = [], None
    for e in events:
        if e["action"] in ("StopLogging", "DeleteTrail") and e["ok"] and not off:
            off = e["t"]
        elif e["action"] == "StartLogging" and e["ok"] and off:
            out.append((off, e["t"]))
            off = None
    return out + ([(off, None)] if off else [])


def still_open(events, trail):
    """Ways back in that the logs don't show being closed."""
    out = []
    closed = {}
    for e in events:
        if e["ok"] is False or e["source"] != "AWS":
            continue
        p = e["extra"]["params"]
        if e["action"] == "DeleteAccessKey" or e["action"] == "UpdateAccessKey" and p.get("status") == "Inactive":
            closed[p.get("accessKeyId")] = True
        if e["action"] == "DeleteUser":
            closed[p.get("userName")] = True
    for k in trail["keys"]:
        used = [e["t"] for e in trail["events"] if e["key"] == k]
        if k not in closed:
            out.append(f"AWS access key {k}" + (f" (last used {clock(used[-1])})" if used else ""))
    out += [f"AWS user {e['target']}" for e in trail["events"] if e["action"] == "CreateUser" and e["ok"] and e["target"] not in closed]
    out += [f"MFA device added to {e['user']}" for e in trail["events"] if e["action"] == "user.mfa.factor.activate" and e["ok"] is not False
            and not any(x["action"] in ("user.mfa.factor.deactivate", "user.mfa.factor.reset_all") and x["t"] > e["t"]
                        and e["user"] in (x["user"], *x["target"].lower().split(", ")) and x["ip"] not in trail["ips"] for x in events)]
    out += [f"Okta API token {e['target']}".strip() for e in trail["events"] if e["action"] == "system.api_token.create" and e["ok"]]
    return out


def clock(t):
    return f"{t:%b} {t.day}, {t:%H:%M} UTC"


def unknowns(events, files, trail, problems):
    """What these logs can't tell us. Shown as prominently as the findings."""
    out = list(problems)
    sources = {e["source"] for e in events}
    for f in files:
        if f["problem"] and "Digest" not in f["problem"]:
            out.append(f"{f['file']}: {f['problem'].lower() if f['problem'].startswith('No ') else f['problem']}. It isn't part of this result.")
        elif f["bad"]:
            out.append(f"{f['file']}: {f['bad']:,} row{'s' if f['bad'] > 1 else ''} couldn't be read.")
    off = blind(events)
    for start, end in off:
        out.append(f"CloudTrail was off from {clock(start)} " + (f"to {clock(end)}" if end else "and wasn't turned back on in these logs")
                   + ". AWS activity in that window may be missing.")
    if "Okta" not in sources:
        out.append("There are no Okta logs, so we can't see how anyone signed in.")
    if "AWS" not in sources:
        out.append("There are no CloudTrail logs, so we can't see what happened in AWS.")
    elif not any(e["action"] in ("GetObject", "HeadObject", "PutObject") for e in events):
        out.append("CloudTrail isn't recording file downloads here, so we can't tell whether files were taken.")
    elif any(e["action"] == "GetObject" for e in trail["events"]):
        out.append("The logs show which files were downloaded, but not what was in them or where they went next.")
    for source in sorted(sources):
        times = [e["t"] for e in events if e["source"] == source]
        for a, b in zip(times, times[1:]):
            if b - a > DAY and not any(s <= b and (x is None or x >= a) for s, x in off):
                out.append(f"There are no {source} events between {clock(a)} and {clock(b)}. That could be a quiet day or a missing file.")
    out.append("These logs don't cover laptops, email or other apps.")
    return out


def next_steps(found, trail, events, opened):
    """What to do, in order. Keep the evidence before closing anything."""
    if not events:
        return ["Check that these are Okta or CloudTrail exports, and that they open on this computer. Then run the case again."]
    out = []
    if trail["events"]:
        out.append("Save a copy of these logs, and export anything newer, before you change accounts. Some fixes erase evidence.")
        people = [u for u in trail["users"] if "@" in u]
        if people:
            out.append(f"End all sessions and reset the password and MFA for {', '.join(people)}.")
        if opened:
            out.append(f"Close what they left open: {'; '.join(opened)}.")
        out.append(f"Block and search every other log for {', '.join(trail['ips'])}.")
    if any(e["source"] == "AWS" for e in events):
        out.append("Run \"aws cloudtrail validate-logs\" to prove the AWS log files weren't changed after AWS wrote them.")
    if blind(events):
        out.append("For the time CloudTrail was off, check Event history in each AWS region. It keeps 90 days of account changes on its own.")
    seen = set()
    for f in found:
        if f["level"] == "Low" or f["check"] in seen or len(out) >= 12:
            continue
        if f["tied"] and not f["entry"] and f["attack"] not in ("T1530", "T1555.006"):
            continue  # already covered by closing what they left open
        seen.add(f["check"])
        out.append(f["check"] if f["tied"] else f"{f['title']} ({f['user']}, {clock(f['start'])}). {f['check']}")
    return out


def tidy(events):
    """Folds repeats, so 240 downloads are one line."""
    out = []
    for e in events:
        last = out[-1] if out else None
        if last and all(last["first"][k] == e[k] for k in ("user", "ip", "action", "ok")):
            last["count"] += 1
            last["last"] = e
        else:
            out.append({"first": e, "last": e, "count": 1})
    return out


def run(events, files, problems):
    found = rules.run(events)
    trail = follow(events, found)
    tied = {id(e) for e in trail["events"]}
    for f in found:
        f["tied"] = any(id(e) in tied for e in f["events"])
        if f["tied"] and f["level"] != "High":
            f["level"] = "High"  # a new key matters more when the suspicious address made it
    found.sort(key=lambda f: (["High", "Medium", "Low"].index(f["level"]), not f["tied"], f["start"]))
    high = [f for f in found if f["level"] == "High"]
    after = [f for f in high if f["tied"] and not f["entry"]]
    if after:
        verdict = "strong"
    elif high:
        verdict = "possible"
    elif any(f["level"] == "Medium" for f in found):
        verdict = "review"
    else:
        verdict = "none" if events else "empty"
    files_taken = [e for e in trail["events"] if e["action"] == "GetObject" and e["ok"]]
    opened = still_open(events, trail)
    return {"events": events, "files": files, "found": found, "trail": trail, "verdict": verdict, "taken": files_taken,
            "bytes": sum(int(e["extra"]["more"].get("bytesTransferredOut") or 0) for e in files_taken),
            "open": opened, "unknown": unknowns(events, files, trail, problems), "next": next_steps(found, trail, events, opened),
            "timeline": tidy(trail["events"]), "blind": blind(events), "problems": problems, "lists": {}}
