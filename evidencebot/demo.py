"""A made-up break-in at a made-up company, in the same formats Okta and AWS export.

The addresses are reserved for examples, so they don't belong to anyone.
"""
import csv
import datetime as dt
import gzip
import json
import random
import shutil
import uuid

OFFICE, HOME, BAD, LATER = "192.0.2.10", "192.0.2.77", "203.0.113.45", "198.51.100.23"
PLACES = {OFFICE: ("Chicago", "United States", 41.88, -87.63), HOME: ("Milwaukee", "United States", 43.04, -87.91),
          BAD: ("Bucharest", "Romania", 44.43, 26.10), LATER: ("Bucharest", "Romania", 44.43, 26.10)}
VICTIM, ADMIN = "jordan.lee@company-a.example", "sam.ortiz@company-a.example"
STAFF = [VICTIM, ADMIN, "priya.nair@company-a.example", "chris.wong@company-a.example", "dana.reed@company-a.example"]
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
BUCKET = "company-a-customer-exports"


def write(folder, today=None):
    """Fills the folder with an Okta CSV and CloudTrail files."""
    rng = random.Random(7)
    night = dt.datetime.combine((today or dt.date.today()) - dt.timedelta(days=1), dt.time(2, 0), dt.timezone.utc)
    okta, aws = [], []
    uid = lambda: str(uuid.UUID(int=rng.getrandbits(128), version=4))
    at = lambda minutes: night + dt.timedelta(minutes=minutes)
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")

    def o(t, user, ip, kind, result="SUCCESS", reason="", target="", factor="", message=""):
        city, country, lat, lon = PLACES[ip]
        okta.append({"timestamp": stamp(t), "uuid": uid(), "event_type": kind, "display_message": message, "severity": "INFO",
                     "outcome.result": result, "outcome.reason": reason, "actor.alternate_id": user, "client.ip_address": ip,
                     "client.user_agent.raw_user_agent": BROWSER, "client.geographical_context.city": city,
                     "client.geographical_context.country": country, "client.geographical_context.geolocation.lat": lat,
                     "client.geographical_context.geolocation.lon": lon, "debug_context.debug_data.factor": factor,
                     "target0.alternate_id": target})

    def a(t, user, ip, name, service, params=None, answer=None, error=None, key="ASIA-EXAMPLE-SESSION", more=None, kind="AssumedRole"):
        who = {"type": kind, "accessKeyId": key}
        who.update({"userName": user} if kind == "IAMUser" else {"arn": f"arn:aws:sts::111122223333:assumed-role/Analyst/{user}"})
        aws.append({"eventVersion": "1.11", "userIdentity": who, "eventTime": stamp(t), "eventSource": f"{service}.amazonaws.com",
                    "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip, "userAgent": "aws-cli/2.22.0", "eventID": uid(),
                    "requestParameters": params, "responseElements": answer, **({"errorCode": error} if error else {}),
                    **({"additionalEventData": more} if more else {})})

    # Four ordinary days
    for day in range(-4, 1):
        for n, user in enumerate(STAFF):
            t = at(day * 1440 + 12 * 60 + n * 11 + rng.randrange(30))
            ip = HOME if user == VICTIM and day % 2 else OFFICE
            o(t, user, ip, "user.session.start")
            o(t + dt.timedelta(seconds=20), user, ip, "user.authentication.auth_via_mfa", factor="OKTA_VERIFY_PUSH")
            o(t + dt.timedelta(minutes=2), user, ip, "user.authentication.sso", target="AWS")
            for k in range(rng.randrange(4, 9)):
                a(t + dt.timedelta(minutes=3 + 17 * k), user, ip, "GetObject", "s3", {"bucketName": "company-a-reports", "key": f"daily/{day + 5}-{k}.csv"},
                  key=f"ASIA-EXAMPLE-STAFF-{n}", more={"bytesTransferredOut": rng.randrange(20000, 90000)})
    # Something normal that looks odd: a planned access change and one person's typos
    o(at(-1440 * 2 + 900), ADMIN, OFFICE, "user.account.privilege.grant", target="priya.nair@company-a.example")
    for k in range(2):
        o(at(-1440 + 700 + k), "dana.reed@company-a.example", OFFICE, "user.session.start", "FAILURE", "INVALID_CREDENTIALS")
    # The night of the break-in
    o(at(-70), VICTIM, HOME, "user.session.start")
    for k in range(6):
        o(at(k * 2), VICTIM, BAD, "user.authentication.auth_via_mfa", "FAILURE", "INVALID_CREDENTIALS", factor="OKTA_VERIFY_PUSH")
    o(at(13), VICTIM, BAD, "user.authentication.auth_via_mfa", factor="OKTA_VERIFY_PUSH")
    o(at(13.2), VICTIM, BAD, "user.session.start")
    o(at(16), VICTIM, BAD, "user.mfa.factor.activate", target=VICTIM)
    o(at(18), VICTIM, BAD, "user.authentication.sso", target="AWS")
    for k, (name, service) in enumerate((("GetCallerIdentity", "sts"), ("ListBuckets", "s3"), ("ListUsers", "iam"), ("ListSecrets", "secretsmanager"))):
        a(at(19 + k), VICTIM, BAD, name, service)
    for k, name in enumerate(("prod/crm-api-key", "prod/email-api-key", "prod/reporting-db")):
        a(at(24 + k), VICTIM, BAD, "GetSecretValue", "secretsmanager", {"secretId": name})
    for k in range(240):
        a(at(29 + k * 0.05), VICTIM, BAD, "GetObject", "s3", {"bucketName": BUCKET, "key": f"2026/customers-{k + 1:03d}.csv"},
          more={"bytesTransferredOut": rng.randrange(1_500_000, 2_500_000)})
    a(at(43), VICTIM, BAD, "CreateUser", "iam", {"userName": "svc-backup"})
    a(at(44), VICTIM, BAD, "AttachUserPolicy", "iam", {"userName": "svc-backup", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    a(at(45), VICTIM, BAD, "CreateAccessKey", "iam", {"userName": "svc-backup"},
      {"accessKey": {"accessKeyId": "AKIA-EXAMPLE-BACKUP", "userName": "svc-backup", "status": "Active"}})
    a(at(47), VICTIM, BAD, "StopLogging", "cloudtrail", {"name": "company-a-trail"})
    a(at(255), ADMIN, OFFICE, "StartLogging", "cloudtrail", {"name": "company-a-trail"}, key="ASIA-EXAMPLE-STAFF-1")
    a(at(300), "svc-backup", LATER, "ListBuckets", "s3", key="AKIA-EXAMPLE-BACKUP", kind="IAMUser")

    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    okta.sort(key=lambda r: r["timestamp"], reverse=True)  # Okta lists the newest first
    with open(folder / "okta-system-log.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, okta[0])
        w.writeheader()
        w.writerows(okta)
    aws.sort(key=lambda r: r["eventTime"])
    days = {}
    for r in aws:
        days.setdefault(r["eventTime"][:10], []).append(r)
    for day, rows in days.items():
        with gzip.open(folder / f"111122223333_CloudTrail_us-east-1_{day}.json.gz", "wt", encoding="utf-8") as fh:
            json.dump({"Records": rows}, fh)
