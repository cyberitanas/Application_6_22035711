#!/usr/bin/env bash
# Functional and security tests for the hardened Audit Log Collector.
# Run on the VM from ~/app6:  ./tests/test_app.sh
# Asks for the admin password; uses sudo to read the ingest token. Restarts flask at the end
# to clear the lockout this test deliberately triggers.
set -u
BASE="https://localhost"
LOG=/home/uwe/app6_data/logs/audit.log
TOKEN=$(sudo cat /home/uwe/app6_data/secrets/ingest_token)
JAR=$(mktemp); BIG=$(mktemp); trap 'rm -f "$JAR" "$BIG"' EXIT
PASS=0; FAIL=0

check() {  # name expected actual
  if [ "$2" = "$3" ]; then echo "PASS  $1"; PASS=$((PASS+1))
  else echo "FAIL  $1 (expected '$2', got '$3')"; FAIL=$((FAIL+1)); fi
}
# Status code AND where a redirect points, e.g. "302 /login/otp" - a bare 302 can mean success or failure
code() { curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' "$@" | sed "s#$BASE##; s/ \$//"; }
ingest() { code -H "Authorization: Bearer $TOKEN" --data-urlencode "event=$1" "$BASE/ingest"; }
csrf() { curl -sk -b "$JAR" -c "$JAR" "$BASE$1" | grep -o 'name="csrf_token" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"$//'; }
otp() { docker exec app6-flask-1 python -c "import pyotp; print(pyotp.TOTP(open('/run/secrets/admin_totp_secret').read().strip()).now())"; }
login_pw() { local t; t=$(csrf /login); code -b "$JAR" -c "$JAR" --data-urlencode "csrf_token=$t" \
  --data-urlencode "username=admin" --data-urlencode "password=$1" "$BASE/login"; }
verify() { docker exec -i app6-flask-1 python - "$1" < /home/uwe/app6/tests/verify_audit_chain.py 2>&1; }

echo "== 1. Access control"
check "GET /logs without login -> sent to login" "302 /login" "$(code $BASE/logs)"
check "GET /logs/export without login -> sent to login" "302 /login" "$(code $BASE/logs/export)"
check "POST /ingest with no token -> 401" 401 "$(code -d event=x $BASE/ingest)"
check "POST /ingest with wrong token -> 401" 401 "$(code -H 'Authorization: Bearer wrong' -d event=x $BASE/ingest)"

echo "== 2. Ingest and input handling"
check "valid event -> 201" 201 "$(ingest 'user alice changed role to auditor')"
check "empty event -> 400" 400 "$(ingest '')"
check "newline injection accepted but escaped -> 201" 201 "$(ingest $'login ok\nFAKE: admin logged in')"
check "no forged line in audit log" 0 "$(sudo grep -c '^FAKE' $LOG)"
check "newline stored as visible \\n text" 1 "$(sudo tail -1 $LOG | grep -cF 'login ok\\nFAKE')"
check "record flagged 'control characters escaped'" 1 "$(sudo tail -1 $LOG | grep -c 'control characters escaped')"
check "zero-width character escaped -> 201" 201 "$(ingest $'adm\u200bin')"
check "zero-width stored as \\u200b" 1 "$(sudo tail -1 $LOG | grep -cF 'adm\\u200bin')"
check "600-char event accepted -> 201" 201 "$(ingest "$(head -c 600 /dev/zero | tr '\0' A)")"
check "600-char event flagged truncated" 1 "$(sudo tail -1 $LOG | grep -c 'truncated')"
head -c 20000 /dev/zero | tr '\0' B > "$BIG"
check "20 KB request rejected by nginx -> 413" 413 "$(code -H "Authorization: Bearer $TOKEN" --data-urlencode "event@$BIG" $BASE/ingest)"
check "script tag accepted as data -> 201" 201 "$(ingest '<script>alert(1)</script>')"
LIMITED=0; for i in $(seq 1 25); do [ "$(ingest "rate test $i")" = 503 ] && LIMITED=$((LIMITED+1)); done
check "rate limit kicks in on a burst of 25 (some 503s)" yes "$([ $LIMITED -gt 0 ] && echo yes || echo no)"
sleep 3

echo "== 3. Sign-in with MFA"
read -s -p "Admin password: " ADMIN_PW; echo
[ -z "$ADMIN_PW" ] && { echo "No password entered - stopping."; exit 1; }
check "correct password -> MFA step" "302 /login/otp" "$(login_pw "$ADMIN_PW")"
check "MFA bypass attempt: /logs before code -> sent to login" "302 /login" "$(code -b "$JAR" -c "$JAR" $BASE/logs)"
T=$(csrf /login/otp); CODE=$(otp)
check "valid MFA code -> signed in, sent home" "302 /" "$(code -b "$JAR" -c "$JAR" --data-urlencode "csrf_token=$T" --data-urlencode "otp_code=$CODE" $BASE/login/otp)"
check "/logs after full sign-in -> 200" 200 "$(code -b "$JAR" -c "$JAR" $BASE/logs)"
check "stored <script> never rendered raw on the page" 0 "$(curl -sk -b "$JAR" $BASE/logs | grep -c '<script>alert(1)')"
check "chain verify endpoint says valid" '"valid":true' "$(curl -sk -b "$JAR" $BASE/logs/verify | grep -o '"valid":true')"
rm -f "$JAR"; JAR=$(mktemp)
login_pw "$ADMIN_PW" >/dev/null
T=$(csrf /login/otp)
check "replayed MFA code rejected -> 401" 401 "$(code -b "$JAR" -c "$JAR" --data-urlencode "csrf_token=$T" --data-urlencode "otp_code=$CODE" $BASE/login/otp)"

echo "== 4. Lockout (replay above was failure 1)"
rm -f "$JAR"; JAR=$(mktemp)
check "wrong password (failure 2) -> 401" 401 "$(login_pw 'wrong-password-1')"
check "wrong password (failure 3, locks) -> 401" 401 "$(login_pw 'wrong-password-2')"
check "correct password while locked -> 429" 429 "$(login_pw "$ADMIN_PW")"
unset ADMIN_PW

echo "== 5. Tamper detection (on copies; the live log is untouched)"
check "live chain intact" OK "$(verify /app/logs/audit.log | cut -c1-2)"
docker exec app6-flask-1 sh -c 'cp /app/logs/audit.log /tmp/mod.log && sed -i "2s/\"outcome\": \"[a-z]*\"/\"outcome\": \"tampered\"/" /tmp/mod.log'
check "modified record detected" "BROKEN at line 2: record modified" "$(verify /tmp/mod.log)"
docker exec app6-flask-1 sh -c 'cp /app/logs/audit.log /tmp/del.log && sed -i 2d /tmp/del.log'
check "deleted record detected" "BROKEN at line 2: chain link broken (record deleted, inserted or reordered)" "$(verify /tmp/del.log)"

echo "== Restarting flask to clear the test lockout"
docker compose -f /home/uwe/app6/docker-compose.yml restart flask >/dev/null 2>&1
echo "== RESULT: $PASS passed, $FAIL failed"
