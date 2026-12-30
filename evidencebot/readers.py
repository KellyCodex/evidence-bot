"""Reads Okta System Log and AWS CloudTrail exports into one list of events.

Okta: the CSV from the admin console, or JSON from the API.
CloudTrail: files from S3 (.json or .json.gz), or JSON from Event history or the AWS CLI.
Evidence is only ever opened for reading.
"""
import csv
import datetime as dt
import gzip
import io
import json
import re

MAX_BYTES = 1 << 30  # stop reading a file that unpacks to more than 1 GB
csv.field_size_limit(1 << 24)

OKTA = {
    "user.session.start": "Signed in to Okta",
    "user.authentication.auth_via_mfa": "Answered an MFA prompt",
    "user.mfa.okta_verify.deny_push": "Denied an MFA push",
    "system.push.send_factor_verify_push": "Was sent an MFA push",
    "user.mfa.factor.activate": "Added an MFA device",
    "user.mfa.factor.deactivate": "Removed an MFA device",
    "user.mfa.factor.reset_all": "Reset all MFA devices",
    "user.account.privilege.grant": "Gave someone admin rights",
    "group.privilege.grant": "Gave a group admin rights",
    "group.user_membership.add": "Added someone to a group",
    "system.api_token.create": "Created an Okta API token",
    "user.account.report_suspicious_activity_by_enduser": "Reported suspicious activity",
    "user.authentication.sso": "Opened an app",
    "policy.rule.update": "Changed a sign-in rule",
    "policy.rule.deactivate": "Turned off a sign-in rule",
    "policy.lifecycle.deactivate": "Turned off a policy",
    "user.account.reset_password": "Reset a password",
    "user.account.update_password": "Changed a password",
}
AWS = {
    "ConsoleLogin": "Signed in to the AWS console",
    "AssumeRoleWithSAML": "Entered AWS through single sign-on",
    "GetCallerIdentity": "Checked which AWS account this is",
    "ListBuckets": "Listed storage buckets",
    "ListUsers": "Listed AWS users",
    "ListRoles": "Listed AWS roles",
    "ListSecrets": "Listed saved secrets",
    "GetSecretValue": "Read a saved secret",
    "GetObject": "Downloaded a file",
    "PutObject": "Uploaded a file",
    "CreateUser": "Created an AWS user",
    "CreateAccessKey": "Created an access key",
    "CreateLoginProfile": "Created a console password",
    "AttachUserPolicy": "Gave an AWS user permissions",
    "StopLogging": "Turned off CloudTrail logging",
    "StartLogging": "Turned CloudTrail logging on",
}


def when(text):
    """ISO time to UTC. A time with no zone is taken as UTC, which both exports use."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(text or "").strip()).replace("Z", "+00:00")
    text = re.sub(r"\.(\d{1,5})(?=\D|$)", lambda m: "." + m[1].ljust(6, "0"), text)  # Python 3.10 wants 6 digits
    t = dt.datetime.fromisoformat(text)
    return t.replace(tzinfo=dt.timezone.utc) if t.tzinfo is None else t.astimezone(dt.timezone.utc)


def number(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def plain(key):
    return re.sub(r"[^a-z0-9]", "", key.lower())


def flatten(value, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            flatten(v, prefix + plain(str(k)), out)
    elif isinstance(value, list):
        for n, v in enumerate(value[:10]):
            flatten(v, f"{prefix}{n}", out)
    elif value is not None:
        out[prefix] = value
    return out


def okta(row):
    """One Okta event. JSON and CSV name the same fields differently, so both are reduced to plain keys."""
    f = flatten(row)
    get = lambda *names: next((f[n] for n in names if f.get(n) not in (None, "")), "")
    kind = str(get("eventtype"))
    result = str(get("outcomeresult")).upper()
    targets = [str(f[k]) for n in range(10) for k in (f"target{n}alternateid", f"target{n}displayname")
               if f.get(k) and str(f[k]).lower() != "unknown"]
    return {"t": when(get("published", "timestamp")), "source": "Okta", "action": kind,
            "user": str(get("actoralternateid", "actordisplayname") or "unknown").lower(), "ip": str(get("clientipaddress")),
            "ok": result in ("SUCCESS", "ALLOW") if result in ("SUCCESS", "ALLOW", "FAILURE", "DENY") else None,
            "text": OKTA.get(kind) or str(get("displaymessage")) or kind, "target": ", ".join(dict.fromkeys(targets))[:300],
            "place": ", ".join(str(x) for x in (get("clientgeographicalcontextcity"), get("clientgeographicalcontextcountry")) if x),
            "lat": number(get("clientgeographicalcontextgeolocationlat", "clientgeographicalcontextgeolocationlatitude")),
            "lon": number(get("clientgeographicalcontextgeolocationlon", "clientgeographicalcontextgeolocationlongitude")),
            "agent": str(get("clientuseragentrawuseragent")), "reason": str(get("outcomereason")),
            "factor": str(get("debugcontextdebugdatafactor")), "key": "", "extra": {}, "id": str(get("uuid"))}


def aws_user(who):
    kind = who.get("type")
    if kind == "Root":
        return "AWS root account"
    if kind == "AWSService":
        return "AWS service"
    if who.get("userName"):
        return str(who["userName"]).lower()
    session = str(who.get("arn") or who.get("principalId") or "unknown")
    last = re.split(r"[/:]", session)[-1]
    return last.lower() if last else "unknown"


def cloudtrail(r):
    who, params, answer = r.get("userIdentity") or {}, r.get("requestParameters") or {}, r.get("responseElements") or {}
    params, answer = (x if isinstance(x, dict) else {} for x in (params, answer))
    more = r.get("additionalEventData") if isinstance(r.get("additionalEventData"), dict) else {}
    name = str(r["eventName"])
    ok = not r.get("errorCode")
    if name == "ConsoleLogin":
        ok = answer.get("ConsoleLogin") == "Success"
    target = next((params[k] for k in ("bucketName", "secretId", "userName", "roleName", "name", "groupName", "keyId", "snapshotId",
                                       "trailName", "detectorId") if params.get(k)), "")
    if isinstance(target, str) and params.get("key") and name in ("GetObject", "PutObject", "DeleteObject"):
        target = f"{target}/{params['key']}"
    ip = str(r.get("sourceIPAddress") or "")
    return {"t": when(r["eventTime"]), "source": "AWS", "action": name, "user": aws_user(who), "ip": ip, "ok": ok,
            "text": AWS.get(name) or re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name), "target": str(target)[:300],
            "place": "", "lat": None, "lon": None, "agent": str(r.get("userAgent") or ""), "reason": str(r.get("errorCode") or ""),
            "factor": "", "key": str(who.get("accessKeyId") or ""), "id": str(r.get("eventID") or ""),
            "extra": {"who": who.get("type"), "params": params, "answer": answer, "more": more,
                      "region": r.get("awsRegion"), "service": str(r.get("eventSource") or "")}}


def limited(fh):
    """Reads in small pieces. Asking for the whole limit at once can use that much memory for a tiny file."""
    raw = bytearray()
    while piece := fh.read(1 << 20):
        raw += piece
        if len(raw) > MAX_BYTES:
            raise ValueError("it's larger than 1 GB")
    return bytes(raw)


def text_of(path):
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rb") as fh:
        raw = limited(fh)
    return raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")


def records(text):
    """The raw rows in a file, whatever wrapper they came in."""
    start = text.lstrip()[:1]
    if start not in ("{", "["):
        return list(csv.DictReader(io.StringIO(text)))
    try:
        data = json.loads(text)
    except ValueError:
        data = [json.loads(x) for x in text.splitlines() if x.strip()]  # one event per line
    if isinstance(data, dict):
        data = data.get("Records") or data.get("Events") or data.get("events") or [data]
    return [json.loads(x["CloudTrailEvent"]) if isinstance(x, dict) and "CloudTrailEvent" in x else x for x in data]


def read(folder):
    """Returns (events in time order, a note on each file)."""
    events, files, seen = [], [], set()
    for path in sorted(p for p in folder.rglob("*") if p.is_file() and not p.is_symlink()):
        name = path.relative_to(folder).as_posix()
        note = {"file": name, "source": "", "events": 0, "repeats": 0, "bad": 0, "problem": ""}
        files.append(note)
        if "cloudtrail-digest" in name.lower():
            note["problem"] = "Digest file. It's kept as evidence, but holds no events"
            continue
        try:
            rows = records(text_of(path))
        except Exception as e:
            note["problem"] = f"Couldn't read it ({type(e).__name__})"
            continue
        for n, row in enumerate(rows, 1):
            try:
                if "eventName" in row and "eventTime" in row:
                    event = cloudtrail(row)
                elif any(plain(k) == "eventtype" for k in row if k):
                    event = okta(row)
                else:
                    raise ValueError
            except Exception:
                note["bad"] += 1
                continue
            key = (event["source"], event["id"]) if event["id"] else None
            if key and key in seen:
                note["repeats"] += 1
                continue
            seen.add(key)
            event.update(file=name, row=n)
            events.append(event)
            note["events"] += 1
            note["source"] = event["source"]
        if not note["events"] and not note["repeats"]:
            note["problem"] = "No Okta or CloudTrail events found in it"
    events.sort(key=lambda e: e["t"])
    return events, files
