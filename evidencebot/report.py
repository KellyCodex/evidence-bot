"""Writes the one-page finding, the timeline and the custody record."""
import csv
import datetime as dt
import html
import json

from .analysis import clock
from .safety import CSP

VERDICT = {
    "strong": ("Strong signs of a break-in", "A suspicious sign-in was followed by actions that fit an attack."),
    "possible": ("A break-in is possible", "Something serious needs a person to check it."),
    "review": ("Nothing conclusive", "A few things need a quick check."),
    "none": ("No known signs in these logs", "That isn't proof that nothing happened. See what we can't tell below."),
    "empty": ("No logs could be read", "Nothing was checked."),
}
NOT_A_BREACH = "This hasn't been determined to be a breach. That's a decision for legal once the facts are confirmed."
e = lambda x: html.escape(str(x), quote=True)


def size(n):
    for unit, step in (("GB", 1 << 30), ("MB", 1 << 20)):
        if n >= step:
            return f"{n / step:.1f} {unit}"
    return f"{n:,} bytes"


def plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def facts(r):
    """The questions everyone asks first."""
    trail = r["trail"]
    entry = max((f for f in r["found"] if f["entry"] and f["tied"]), key=lambda f: f["entry"], default=None)
    if not trail["events"]:
        return []
    taken = sorted({x["target"].split("/")[0] for x in r["taken"]})
    first, last = trail["events"][0], trail["events"][-1]
    return [("Who", ", ".join(trail["users"]) or "Not known"),
            ("From where", ", ".join(dict.fromkeys(
                ip + next((f" ({x['place']})" for x in trail["events"] if x["ip"] == ip and x["place"]), "") for ip in trail["ips"]))),
            ("First and last seen", f"{clock(first['t'])} to {clock(last['t'])}"),
            ("How they got in", entry["what"] if entry else "Not known"),
            ("What was downloaded", f"{plural(len(r['taken']), 'file')}" + (f", {size(r['bytes'])}" if r["bytes"] else "")
             + f" from {', '.join(taken)}" if taken else "Nothing seen"),
            ("Still open", "; ".join(r["open"]) or "Nothing seen")]


def summary(name, r):
    """Plain text for the incident channel or ticket."""
    out = [f"Evidence summary: {name}", VERDICT[r["verdict"]][0] + ".", NOT_A_BREACH, ""]
    out += [f"{k}: {v}" for k, v in facts(r)]
    out += ["", "What we can't tell yet:"] + [f"- {x}" for x in r["unknown"]]
    out += ["", "Next:"] + [f"{n}. {x}" for n, x in enumerate(r["next"], 1)]
    return "\n".join(out)


def cards(found):
    out = ""
    for f in found:
        attack = (f'<a href="https://attack.mitre.org/techniques/{f["attack"].replace(".", "/")}/" target="_blank" rel="noopener">'
                  f'{e(f["attack"])}</a>') if f["attack"] else ""
        span = clock(f["start"]) + (f" to {f['end']:%H:%M}" if f["end"] - f["start"] >= dt.timedelta(minutes=1) else "")
        where = f["events"][-1]
        out += (f'<article class="{f["level"].lower()}"><div class="tag">{f["level"]}</div><div><h3>{e(f["title"])}</h3><p>{e(f["what"])}</p>'
                f'<p class="meta">{e(f["user"])} &nbsp; {e(", ".join(f["ips"][:3]))} &nbsp; {e(span)} &nbsp; {attack}</p>'
                f'<p><b>Could be innocent:</b> {e(f["innocent"])} <b>To check:</b> {e(f["check"])}</p>'
                f'<p class="meta">Evidence: {e(where["file"])}, row {where["row"]}'
                + (f" and {len(f['events']) - 1:,} more" if len(f["events"]) > 1 else "") + "</p></div></article>")
    return out


def gap(start, end):
    return (f'<tr class="gap"><td class="t">{start:%b} {start.day} {start:%H:%M:%S}</td><td colspan="3"><b>No CloudTrail logs '
            f'{"until " + clock(end) if end else "from here on"}.</b> Anything done in AWS during this time may be missing.</td></tr>')


def page(name, r, log):
    title, sub = VERDICT[r["verdict"]]
    grid = "".join(f"<div><dt>{e(k)}</dt><dd>{e(v)}</dd></div>" for k, v in facts(r))
    urgent = [f for f in r["found"] if f["level"] == "High"]
    others = [f for f in r["found"] if f["level"] != "High"]
    rows = ""
    off = list(r["blind"])
    for x in r["timeline"]:
        a, z = x["first"], x["last"]
        while off and off[0][0] < a["t"]:
            rows += gap(*off.pop(0))
        many = x["count"] > 1
        rows += (f'<tr><td class="t">{a["t"]:%b} {a["t"].day} {a["t"]:%H:%M:%S}</td><td class="t">{e(a["source"])}</td><td><b>{e(a["text"])}</b>'
                 + (f' &times;{x["count"]:,}' if many else "") + (" <i>refused</i>" if a["ok"] is False else "")
                 + (f'<br><small>{e(a["target"])}{" to " + e(z["target"]) if many and z["target"] != a["target"] else ""}</small>' if a["target"] else "")
                 + f'</td><td>{e(a["user"])}<br><small>{e(a["ip"])}</small></td></tr>')
    rows += "".join(gap(*x) for x in off) if rows else ""
    bad = "".join(f"<li>{e(ip)} is on {e(', '.join(lists))}</li>" for ip, lists in r["lists"].items())
    added = {x["file"]: x for x in log if x["action"] == "added"}
    kept = "".join(f'<tr><td>{e(f["file"])}</td><td>{f["events"]:,}</td><td>{e(added[f["file"]]["by"])}<br><small>{e(added[f["file"]]["when"][:16].replace("T", " "))} UTC</small></td>'
                   f'<td class="hash">{e(added[f["file"]]["sha256"])}</td></tr>' for f in r["files"] if f["file"] in added)
    custody = "No file has changed since it was added." if not r["problems"] else "Something changed. See what we can't tell."
    span = f"{clock(r['events'][0]['t'])} to {clock(r['events'][-1]['t'])}" if r["events"] else "none"
    li = lambda xs: "".join(f"<li>{e(x)}</li>" for x in xs)
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">{CSP}<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>Evidence report: {e(name)}</title><style>{CSS}</style></head><body><main>"
            f'<header class="{r["verdict"]}"><p>Evidence report: {e(name)}</p><h1>{title}</h1><p>{sub}</p><p class="not">{NOT_A_BREACH}</p></header>'
            f'<div class="bar"><span>{plural(len(r["events"]), "event")} checked, {e(span)}. All times are UTC.</span>'
            '<button type="button" id="copy">Copy summary for the incident channel</button></div>'
            + (f"<dl>{grid}</dl>" if grid else "")
            + (f"<h2>What points to a break-in</h2>{cards(urgent)}" if urgent else "")
            + f'<div class="two"><section><h2>What we can\'t tell yet</h2><ul>{li(r["unknown"])}</ul></section>'
            f'<section><h2>What to do next</h2><ol>{li(r["next"])}</ol></section></div>'
            + (f"<h2>Known bad addresses</h2><ul>{bad}</ul>" if bad else "")
            + (f'<h2>What the suspected attacker did, in order</h2><div class="scroll"><table><thead><tr><th>Time</th><th>Log</th><th>Action</th><th>Account and address</th></tr></thead><tbody>{rows}</tbody></table></div>' if rows else "")
            + (f"<details><summary>{plural(len(others), 'smaller item')} to check</summary>{cards(others)}</details>" if others else "")
            + f'<h2>Chain of custody</h2><p>{custody} The full record is in custody.jsonl.</p><div class="scroll"><table class="files"><thead><tr><th>File</th><th>Events</th><th>Added by</th><th>SHA-256</th></tr></thead><tbody>{kept}</tbody></table></div>'
            f'</main><textarea id="text" hidden>{e(summary(name, r))}</textarea><script>{JS}</script></body></html>')


def safe(x):
    """Log text comes from strangers. A leading = or @ would run as a formula in Excel."""
    x = str(x).replace("\r", " ").replace("\n", " ")
    return "'" + x if x[:1] in "=+-@\t" else x


def write(folder, name, r, log):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.html").write_text(page(name, r, log), encoding="utf-8")
    (folder / "summary.txt").write_text(summary(name, r), encoding="utf-8")
    tied = {id(x) for x in r["trail"]["events"]}
    with open(folder / "timeline.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["time_utc", "suspicious", "log", "account", "address", "place", "what", "target", "worked", "raw_action", "file", "row"])
        for x in r["events"]:
            w.writerow([safe(v) for v in (x["t"].isoformat(), "yes" if id(x) in tied else "", x["source"], x["user"], x["ip"], x["place"], x["text"],
                                          x["target"], {True: "yes", False: "no", None: ""}[x["ok"]], x["action"], x["file"], x["row"])])
    out = [{**{k: f[k] for k in ("level", "title", "attack", "user", "ips", "what", "check")}, "start": f["start"].isoformat(),
            "end": f["end"].isoformat(), "evidence": [{"file": x["file"], "row": x["row"]} for x in f["events"]]} for f in r["found"]]
    (folder / "findings.json").write_text(json.dumps({"case": name, "verdict": r["verdict"], "findings": out, "unknown": r["unknown"]}, indent=1), encoding="utf-8")


CSS = """
:root{--ink:#1b2533;--soft:#5a6677;--line:#d3d9e1;--band:#13233a;--hot:#b8291f;--warm:#a35f00}
*{box-sizing:border-box}body{margin:0;background:#e6eaef;color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif}
main{max-width:1000px;margin:0 auto;background:#fff;padding:0 40px 48px}
header{background:var(--band);color:#fff;margin:0 -40px;padding:28px 40px;border-left:8px solid var(--soft)}
header.strong,header.possible{border-color:var(--hot)}header.review{border-color:#d98a1f}
header p{margin:0;color:#c3cede}h1{font:600 32px/1.2 Georgia,"Times New Roman",serif;margin:4px 0 6px}header .not{margin-top:12px;color:#fff;font-weight:600}
.bar{display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;margin:16px 0;color:var(--soft);font-size:14px}
button{font:inherit;color:var(--ink);background:#fff;border:1px solid var(--soft);border-radius:4px;padding:6px 12px;cursor:pointer}button:hover{background:#f1f4f7}
:focus-visible{outline:2px solid #1a56a8;outline-offset:2px}a{color:#1a56a8}
dl{display:grid;grid-template-columns:repeat(3,1fr);gap:16px 28px;background:#f1f4f7;margin:0;padding:18px 20px}dt{font-size:13px;color:var(--soft)}dd{margin:0;font-weight:600;overflow-wrap:anywhere}
h2{font-size:19px;margin:32px 0 10px}h3{font-size:16px;margin:0 0 2px}p{margin:0 0 6px}
article{display:grid;grid-template-columns:78px 1fr;gap:12px;padding:14px 0;border-top:1px solid var(--line)}article>div{min-width:0;overflow-wrap:anywhere}
.tag{font-weight:700;color:var(--soft)}.high .tag{color:var(--hot)}.medium .tag{color:var(--warm)}.meta,small{color:var(--soft);font-size:13px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:32px}ul,ol{margin:0;padding-left:20px}li{margin-bottom:7px;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:640px;font-size:14px}th,td{text-align:left;vertical-align:top;padding:9px 14px 9px 0;border-bottom:1px solid var(--line)}
thead th{color:var(--soft);font-size:13px;border-bottom:2px solid var(--ink)}td{overflow-wrap:anywhere}.t{white-space:nowrap}i{color:var(--soft)}.gap td{background:#fdf3e1}
.hash{font:12px/1.4 Consolas,monospace;word-break:break-all;max-width:260px}details{margin-top:28px}summary{cursor:pointer;font-weight:600;font-size:16px;margin-bottom:8px}
@media (max-width:720px){main{padding:0 18px 32px}header{margin:0 -18px;padding:22px 18px}dl,.two{grid-template-columns:1fr}.two{gap:0}h1{font-size:26px}article{grid-template-columns:1fr;gap:2px}}
@media print{body{background:#fff}button{display:none}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}article,tr{break-inside:avoid}}
"""
JS = """
document.getElementById('copy').addEventListener('click',ev=>{const b=ev.target,was=b.textContent,t=document.getElementById('text');
t.hidden=false;t.select();const ok=document.execCommand('copy');t.hidden=true;b.textContent=ok?'Copied':'Copy failed';setTimeout(()=>b.textContent=was,2000);});
"""
