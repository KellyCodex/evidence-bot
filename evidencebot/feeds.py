"""Checks addresses against free lists of known-bad ones.

The lists are downloaded and compared here, so no address from a case leaves this computer.
"""
import ipaddress
import json
import re
import time
import urllib.request
from pathlib import Path

LISTS = {
    "Tor exit (hides where someone really is)": "https://check.torproject.org/torbulkexitlist",
    "Feodo Tracker (malware control server)": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "Spamhaus DROP (network run by criminals)": "https://www.spamhaus.org/drop/drop_v4.json",
}
CACHE = Path(".evidencebot")


def download(url):
    file = CACHE / re.sub(r"\W+", "-", url)
    if file.exists() and time.time() - file.stat().st_mtime < 86400:
        return file.read_text(encoding="utf-8")
    req = urllib.request.Request(url, headers={"User-Agent": "evidence-bot"})
    with urllib.request.urlopen(req, timeout=20) as r:
        text = r.read(20 << 20).decode("utf-8", errors="replace")
    CACHE.mkdir(exist_ok=True)
    file.write_text(text, encoding="utf-8")
    return text


def networks(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        try:
            cidr = json.loads(line).get("cidr") if line[0] == "{" else line.split()[0]
            if cidr:
                out.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return out


def check(ips):
    """Returns ({address: [lists it's on]}, [lists that couldn't be read])."""
    hits, failed = {}, []
    for name, url in LISTS.items():
        try:
            nets = networks(download(url))
        except Exception:
            nets = []
        if not nets:
            failed.append(name.split(" (")[0])
        for ip in ips:
            if any(ipaddress.ip_address(ip) in n for n in nets):
                hits.setdefault(ip, []).append(name)
    return hits, failed
