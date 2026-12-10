"""Independent check of the audit log's HMAC chain.

Runs inside the flask container (which holds the key), against any copy of the log:
  docker exec -i app6-flask-1 python - /app/logs/audit.log < tests/verify_audit_chain.py
"""
import hashlib
import hmac
import json
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "/app/logs/audit.log"
key = open("/run/secrets/audit_hmac_key").read().strip().encode()
prev, count = "0" * 64, 0
with open(path) as f:
    for n, line in enumerate(f, 1):
        try:
            rec = json.loads(line)
            mac = rec.pop("hmac")
        except (ValueError, KeyError):
            sys.exit(f"BROKEN at line {n}: unreadable record")
        if rec.get("prev_hash") != prev:
            sys.exit(f"BROKEN at line {n}: chain link broken (record deleted, inserted or reordered)")
        body = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        if not hmac.compare_digest(mac, hmac.new(key, body.encode(), hashlib.sha256).hexdigest()):
            sys.exit(f"BROKEN at line {n}: record modified")
        prev, count = mac, count + 1
print(f"OK: {count} records, chain intact")
