"""Chain of custody: who added each file, when, and proof it hasn't changed since.

Each line in custody.jsonl includes the hash of the line before it, so an edited or
deleted line shows up. It proves nothing about the time before a file was added here.
"""
import datetime as dt
import hashlib
import json

START = "0" * 64


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def seal(entry):
    return hashlib.sha256(json.dumps({k: v for k, v in entry.items() if k != "seal"}, sort_keys=True).encode()).hexdigest()


def read(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


def intact(log):
    """True if no line was edited or removed from the middle."""
    before = START
    for entry in log:
        if entry.get("before") != before or entry.get("seal") != seal(entry):
            return False
        before = entry["seal"]
    return True


def check(case, by):
    """Records new files and re-checks known ones. Returns (log, problems)."""
    path, folder = case / "custody.jsonl", case / "evidence"
    try:
        log = read(path)
        problems = [] if intact(log) else ["The custody log itself was changed after it was written."]
    except ValueError:
        return [], ["The custody log can't be read, so earlier records can't be trusted."]
    known = {}
    for entry in log:
        if entry["action"] == "added":
            known[entry["file"]] = entry["sha256"]
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    found = {}
    for p in sorted(folder.rglob("*")):
        if p.is_file() and not p.is_symlink():
            found[p.relative_to(folder).as_posix()] = (sha256(p), p.stat().st_size)
    new = []
    for name, (digest, size) in found.items():
        if name not in known:
            new.append(("added", name, digest, size))
        elif known[name] != digest:
            new.append(("changed", name, digest, size))
            problems.append(f"{name} changed after it was added. Don't rely on it until you know why.")
        else:
            new.append(("checked, no change", name, digest, size))
    for name in known.keys() - found.keys():
        new.append(("missing", name, known[name], 0))
        problems.append(f"{name} was added to this case but is gone now.")
    with open(path, "a", encoding="utf-8") as fh:
        for action, name, digest, size in new:
            entry = {"when": now, "by": by, "action": action, "file": name, "sha256": digest, "size": size,
                     "before": log[-1]["seal"] if log else START}
            entry["seal"] = seal(entry)
            log.append(entry)
            fh.write(json.dumps(entry) + "\n")
    return log, problems
