import datetime as dt
import gzip
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from evidencebot import analysis, cli, custody, demo, feeds, readers, report

T = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)
CITY = {"Chicago": (41.88, -87.63), "Paris": (48.86, 2.35), "Milwaukee": (43.04, -87.91)}


def okta(minute, kind, user="kim@a.example", ip="192.0.2.1", ok=True, city="Chicago", **more):
    lat, lon = CITY[city]
    return {"published": (T + dt.timedelta(minutes=minute)).isoformat(), "eventType": kind, "uuid": f"{minute}{kind}{ip}{user}",
            "actor": {"alternateId": user}, "outcome": {"result": "SUCCESS" if ok else "FAILURE"},
            "client": {"ipAddress": ip, "geographicalContext": {"city": city, "geolocation": {"lat": lat, "lon": lon}}}, **more}


def aws(minute, name, user="kim@a.example", ip="192.0.2.1", **more):
    return {"eventTime": (T + dt.timedelta(minutes=minute)).isoformat(), "eventName": name, "sourceIPAddress": ip, "eventID": f"{minute}{name}{user}",
            "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::1:assumed-role/R/{user}", "accessKeyId": more.pop("key", "ASIA1")}, **more}


PUSH = "user.authentication.auth_via_mfa"
FACTOR = {"debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.case = Path("cases/X")
        (self.case / "evidence").mkdir(parents=True)

    def run_on(self, *rows):
        (self.case / "evidence/log.json").write_text(json.dumps(list(rows)))
        return analysis.run(*readers.read(self.case / "evidence"), [])

    def titles(self, r, level=None):
        return [f["title"] for f in r["found"] if level in (None, f["level"])]


class Demo(Base):
    def test_the_whole_story_is_found(self):
        demo.write(self.case / "evidence", dt.date(2026, 12, 30))
        r = analysis.run(*readers.read(self.case / "evidence"), [])
        self.assertEqual(r["verdict"], "strong")
        self.assertEqual(set(r["trail"]["ips"]), {demo.BAD, demo.LATER})
        self.assertEqual(len(r["taken"]), 240)
        self.assertIn("last used Dec 29, 07:00", str(r["open"]))
        self.assertIn("CloudTrail was off from Dec 29, 02:47 UTC to Dec 29, 06:15 UTC", str(r["unknown"]))
        self.assertIn("6 MFA prompts were denied", dict(report.facts(r))["How they got in"])
        self.assertNotIn(demo.ADMIN, r["trail"]["users"])
        self.assertNotIn("dana.reed", str([f["user"] for f in r["found"]]))

    def test_command_writes_every_file(self):
        with mock.patch("builtins.print"):
            cli.main(["--offline", "--quiet", "demo"])
        for name in ("report.html", "summary.txt", "timeline.csv", "findings.json"):
            self.assertTrue(Path("cases/Demo/report", name).exists())
        self.assertIn("ran offline", Path("cases/Demo/report/report.html").read_text(encoding="utf-8"), "a skipped check is reported")


class Rules(Base):
    def test_quiet_logs_are_never_called_clean(self):
        r = self.run_on(okta(0, "user.session.start"))
        self.assertEqual(r["verdict"], "none")
        text = report.summary("X", r)
        self.assertIn("No known signs in these logs", text)
        self.assertIn("no CloudTrail logs", text)
        self.assertIn("hasn't been determined to be a breach", text)

    def test_password_guessing_needs_a_success(self):
        fails = [okta(n, "user.session.start", ok=False) for n in range(6)]
        self.assertEqual(self.titles(self.run_on(*fails)), [])
        self.assertIn("A password may have been guessed", self.titles(self.run_on(*fails, okta(7, "user.session.start"))))

    def test_old_and_new_okta_push_denials(self):
        classic = [okta(n, "user.mfa.okta_verify.deny_push") for n in range(3)]
        engine = [okta(n, PUSH, ok=False, **FACTOR) for n in range(3)]
        for denied in (classic, engine):
            self.assertIn("Someone was worn down by MFA prompts", self.titles(self.run_on(*denied, okta(5, PUSH, **FACTOR))))
            self.assertEqual(self.titles(self.run_on(*denied[:2], okta(5, PUSH, **FACTOR))), [])

    def test_travel(self):
        start = "user.session.start"
        far = self.run_on(okta(0, start), okta(60, start, ip="192.0.2.9", city="Paris"))
        self.assertIn("Sign-ins too far apart to be one person", self.titles(far))
        self.assertEqual(self.titles(self.run_on(okta(0, start), okta(900, start, ip="192.0.2.9", city="Paris"))), [])
        self.assertEqual(self.titles(self.run_on(okta(0, start), okta(5, start, ip="192.0.2.9", city="Milwaukee"))), [])

    def test_the_real_person_is_not_blamed_for_signing_in_after_the_attacker(self):
        start = "user.session.start"
        r = self.run_on(okta(0, start), okta(5000, start, ip="192.0.2.9", city="Paris"), okta(5030, start))
        self.assertEqual(list(r["trail"]["ips"]), ["192.0.2.9"])

    def test_a_shared_office_address_is_not_followed(self):
        start = "user.session.start"
        office = [okta(n, start, user=f"p{n}@a.example", ip="192.0.2.9", city="Paris") for n in range(3)]
        r = self.run_on(okta(0, start), *office, okta(60, start, ip="192.0.2.9", city="Paris"))
        self.assertEqual(r["trail"]["events"], [])
        self.assertEqual(r["verdict"], "possible")

    def test_logging_left_off_is_a_gap(self):
        r = self.run_on(aws(0, "StopLogging", requestParameters={"name": "t"}))
        self.assertIn("wasn't turned back on", str(r["unknown"]))
        self.assertIn("Security logging was turned off", self.titles(r, "High"))
        refused = self.run_on(aws(0, "StopLogging", errorCode="AccessDenied"))
        self.assertEqual((self.titles(refused), refused["blind"]), ([], []))

    def test_missing_download_logs_are_said_out_loud(self):
        self.assertIn("can't tell whether files were taken", str(self.run_on(aws(0, "ListBuckets"))["unknown"]))

    def test_public_bucket(self):
        policy = {"bucketName": "b", "bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*"}]}}
        self.assertIn("Data may have been shared outside the company", self.titles(self.run_on(aws(0, "PutBucketPolicy", requestParameters=policy)), "High"))
        policy["bucketPolicy"]["Statement"][0]["Principal"] = {"Service": "cloudtrail.amazonaws.com"}
        self.assertEqual(self.titles(self.run_on(aws(0, "PutBucketPolicy", requestParameters=policy))), [])


class Reading(Base):
    def test_every_cloudtrail_wrapper_and_no_double_counting(self):
        row, folder = aws(0, "ListBuckets"), self.case / "evidence"
        with gzip.open(folder / "a.json.gz", "wt") as fh:
            json.dump({"Records": [row]}, fh)
        (folder / "b.json").write_text(json.dumps({"Events": [{"CloudTrailEvent": json.dumps(row)}]}))
        (folder / "c.json").write_text(json.dumps(aws(1, "ListUsers")) + "\n" + json.dumps(aws(2, "ListRoles")))
        events, files = readers.read(folder)
        self.assertEqual([e["action"] for e in events], ["ListBuckets", "ListUsers", "ListRoles"])
        self.assertEqual([f["repeats"] for f in files], [0, 1, 0])

    def test_unreadable_files_are_reported(self):
        (self.case / "evidence/broken.json").write_text("{nope")
        (self.case / "evidence/notes.txt").write_text("hello")
        r = self.run_on(okta(0, "user.session.start"), {"eventType": "x"})
        for part in ("broken.json", "notes.txt", "1 row couldn't be read"):
            self.assertIn(part, str(r["unknown"]))

    def test_small_files_do_not_reserve_a_gigabyte(self):
        class File:
            sizes, data = [], [b"abc", b""]

            def read(self, size):
                self.sizes.append(size)
                return self.data.pop(0)
        self.assertEqual(readers.limited(File()), b"abc")
        self.assertLessEqual(max(File.sizes), 1 << 20)
        with mock.patch.object(readers, "MAX_BYTES", 2), self.assertRaisesRegex(ValueError, "larger"):
            File.data = [b"abc", b""]
            readers.limited(File())

    def test_times(self):
        for text in ("2026-12-01T12:00:00Z", "2026-12-01T12:00:00.1234567Z", "2026-12-01T06:00:00-06:00", "2026-12-01 12:00:00", "2026-12-01T12:00:00.1Z"):
            self.assertEqual(readers.when(text).replace(microsecond=0), T)

    def test_log_text_cannot_run_in_the_report_or_in_excel(self):
        r = self.run_on(okta(0, "user.session.start", user="=cmd|x"), okta(1, "user.account.privilege.grant", target=[{"alternateId": "<script>x</script>"}]))
        report.write(self.case / "report", "X", r, [])
        self.assertNotIn("<script>x", (self.case / "report/report.html").read_text())
        self.assertIn("'=cmd|x", (self.case / "report/timeline.csv").read_text(encoding="utf-8-sig"))


class Custody(Base):
    def test_changed_missing_and_edited(self):
        file = self.case / "evidence/a.csv"
        file.write_text("one")
        self.assertEqual(custody.check(self.case, "Kelly")[1], [])
        self.assertEqual(custody.check(self.case, "Kelly")[1], [])
        file.write_text("two")
        self.assertIn("changed after it was added", str(custody.check(self.case, "Kelly")[1]))
        file.unlink()
        self.assertIn("gone now", str(custody.check(self.case, "Kelly")[1]))
        log = self.case / "custody.jsonl"
        log.write_text(log.read_text().replace("Kelly", "Someone else", 1))
        self.assertIn("log itself was changed", str(custody.check(self.case, "Kelly")[1]))

    def test_evidence_is_never_written_to(self):
        demo.write(self.case / "evidence")
        before = {p: custody.sha256(p) for p in (self.case / "evidence").iterdir()}
        with mock.patch("builtins.print"):
            cli.check("X", "Kelly", offline=True, show=False)
        self.assertEqual(before, {p: custody.sha256(p) for p in (self.case / "evidence").iterdir()})

    def test_case_names_stay_in_the_cases_folder(self):
        self.assertEqual(cli.folder_name("../../etc/SIR-12"), "etcSIR-12")


class Safety(Base):
    def test_paused_and_locked_down(self):
        Path("PAUSED").write_text("")
        with self.assertRaisesRegex(SystemExit, "paused"):
            cli.main(["demo"])
        self.assertIn("default-src 'none'", report.page("X", self.run_on(okta(0, "user.session.start")), []))


class Lists(Base):
    def test_addresses_are_matched_here_and_failures_are_named(self):
        def download(url):
            if "torproject" in url:
                raise OSError
            return '{"cidr":"203.0.113.0/24"}\n{"type":"metadata"}' if "drop" in url else "# note\n198.51.100.1"
        with mock.patch.object(feeds, "download", side_effect=download):
            hits, failed = feeds.check(["203.0.113.45", "2001:db8::1"])
        self.assertEqual(list(hits), ["203.0.113.45"])
        self.assertEqual(failed, ["Tor exit"])


if __name__ == "__main__":
    unittest.main()
