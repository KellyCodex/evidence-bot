"""Safety checks shared by every part of this bot."""
from pathlib import Path

STOP = Path("PAUSED")  # while this file exists, the bot refuses to work


def paused():
    return STOP.exists()


CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; "
       "script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">")
