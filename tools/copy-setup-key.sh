#!/bin/zsh
# Copies the setup key (secret) of ONE row of the exported CSV to the clipboard, so it can be
# pasted into a Passwords entry with "Set Up Code…". The key is never printed.
#
# Usage: tools/copy-setup-key.sh LINE-NUMBER path/to/export.csv
# LINE-NUMBER counts the header as line 1, the same way the Passwords import report does.
LINE="$1"; CSV="$2"
{ [ -n "$LINE" ] && [ -f "$CSV" ]; } || { echo "usage: $0 LINE-NUMBER path/to/export.csv"; exit 1; }
/usr/bin/python3 - "$CSV" "$LINE" <<'PY'
import csv, subprocess, sys
from urllib.parse import urlparse, parse_qs
rows = list(csv.reader(open(sys.argv[1], newline="", encoding="utf-8-sig")))
n = int(sys.argv[2])
if not 2 <= n <= len(rows):
    sys.exit(f"line must be between 2 and {len(rows)}")
row = rows[n - 1]
secret = parse_qs(urlparse(row[5]).query).get("secret", [""])[0]
if not secret:
    sys.exit(f"line {n} has no setup key")
subprocess.run(["pbcopy"], input=secret.encode(), check=True)
print(f"Setup key for line {n} ({row[0]} / {row[2]}) is on the clipboard.")
print("Paste it into Passwords, then clear the clipboard with:  pbcopy < /dev/null")
PY
