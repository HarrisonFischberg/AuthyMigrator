#!/bin/zsh
# Checks that every code in the AuthyMigrator CSV made it into Apple Passwords.
# Prints titles and usernames only, never a secret or a password, and deletes the Passwords
# export when it finishes (that file holds all your passwords in plain text).
#
# 1. In Passwords: File → Export All Passwords to File…, save it somewhere local.
# 2. Run: tools/compare-with-passwords.sh path/to/Passwords.csv path/to/authy-export.csv
PW="$1"; AU="$2"
{ [ -f "$PW" ] && [ -f "$AU" ]; } || { echo "usage: $0 passwords-export.csv authy-export.csv"; exit 1; }
chmod 600 "$PW"
/usr/bin/python3 - "$PW" "$AU" <<'PY'
import csv, sys
from collections import Counter
from urllib.parse import urlparse, parse_qs
def secret(uri):
    try:
        return parse_qs(urlparse(uri).query).get("secret", [""])[0].upper().rstrip("=").replace(" ", "")
    except Exception:
        return ""
def rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))
pw, au = rows(sys.argv[1]), rows(sys.argv[2])
in_passwords = Counter(s for s in (secret(r.get("OTPAuth") or "") for r in pw) if s)
in_export = Counter(secret(r.get("OTPAuth") or "") for r in au)
print(f"Rows in the Authy export:        {len(au)} ({len(in_export)} distinct codes)")
print(f"Passwords entries with a code:   {sum(in_passwords.values())}")
missing = [(i, r) for i, r in enumerate(au, start=2) if secret(r.get("OTPAuth") or "") not in in_passwords]
print(f"\nMissing from Passwords: {len(missing)}")
for i, r in missing:
    print(f"  line {i}: {r.get('Title', '')} | {r.get('Username', '')}")
shared = {s for s, n in in_export.items() if n > 1}
if shared:
    print("\nRows that share a code with another row (one Passwords entry covers both):")
    for i, r in enumerate(au, start=2):
        if secret(r.get("OTPAuth") or "") in shared:
            print(f"  line {i}: {r.get('Title', '')} | {r.get('Username', '')}")
PY
rm -f "$PW" && echo && echo "Deleted the Passwords export: $PW"
