"""Audit Log Collector (hardened).

What changed from the original and why:
  * Admins sign in with a password AND a 6-digit authenticator code (TOTP MFA).
    Services need a token to send events.
  * Every audit record is JSON with a UTC time, who did it, where from, and the outcome.
  * Each record carries an HMAC that includes the previous record's HMAC, so editing,
    deleting or reordering records shows up when the chain is checked.
  * Odd characters in events are escaped (never dropped), so nobody can fake extra log lines.
  * If an event can't be written, the request fails rather than pretending it worked.
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
from flask import (Flask, Response, abort, g, has_request_context, jsonify,
                   redirect, render_template, request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

LOG_DIR = "/app/logs"
AUDIT_LOG = os.path.join(LOG_DIR, "audit.log")
SECRETS_DIR = "/run/secrets"

# Policy decisions (see compliance notes)
MAX_EVENT_LEN = 500              # longer events are cut and flagged, not rejected
MAX_FAILED_LOGINS = 3            # AS&D STIG V-222432: 3 bad attempts (password or MFA code)...
FAILURE_WINDOW_SECONDS = 15 * 60 # ...within 15 minutes
LOCKOUT_SECONDS = 30 * 60        # then lock for 30 minutes (stricter than required)
IDLE_TIMEOUT = timedelta(minutes=10)
MFA_PENDING_SECONDS = 120        # after the password, you have 2 minutes to enter the code

GENESIS_HASH = "0" * 64          # the "previous hash" for the very first record
EVENT_TYPES = ["event", "ingest", "login", "mfa", "logout", "view_logs", "export_logs", "service"]

# Anything the app creates (audit log, app log) is readable by the app user only
os.umask(0o077)


def read_secret(name):
    """Secrets come from Docker secrets files. No secret means no start."""
    try:
        with open(os.path.join(SECRETS_DIR, name)) as f:
            value = f.read().strip()
    except OSError:
        raise RuntimeError(f"Missing required secret: {name}")
    if not value:
        raise RuntimeError(f"Empty secret: {name}")
    return value


app = Flask(__name__)
# nginx is the only thing in front of us, so trust exactly one proxy hop for the client IP
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config.update(
    SECRET_KEY=read_secret("flask_secret_key"),
    SESSION_COOKIE_SECURE=True,      # cookie only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,    # JavaScript can't read it
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=IDLE_TIMEOUT,
    MAX_CONTENT_LENGTH=16 * 1024,
)

HMAC_KEY = read_secret("audit_hmac_key").encode()
INGEST_TOKEN = read_secret("ingest_token").encode()
ADMIN_PASSWORD_HASH = read_secret("admin_password_hash")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
TOTP = pyotp.TOTP(read_secret("admin_totp_secret"))

# The app's own log is for operations, not auditing: INFO level and never the raw event text
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s : %(message)s",
    handlers=[logging.FileHandler(os.path.join(LOG_DIR, "flask_app.log")), logging.StreamHandler()],
)
log = logging.getLogger("audit-collector")

_write_lock = threading.Lock()
_login_lock = threading.Lock()
_login_state = {"failures": [], "locked_until": 0.0, "last_otp_step": -1}


# ---------- the audit trail ----------

def _mac(record):
    """HMAC-SHA256 of the record (minus its own hmac field), keys sorted so it's repeatable."""
    body = {k: v for k, v in record.items() if k != "hmac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hmac.new(HMAC_KEY, canonical.encode(), hashlib.sha256).hexdigest()


def _load_chain_state():
    """On start-up, pick up where the existing log left off so the chain continues."""
    last_hash, seq = GENESIS_HASH, 0
    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    last_hash, seq = rec["hmac"], rec["seq"]
                except (ValueError, KeyError, TypeError):
                    continue
    return last_hash, seq


_last_hash, _seq = _load_chain_state()


def current_actor():
    if not has_request_context():
        return "system"
    return (getattr(g, "actor", None) or session.get("user")
            or session.get("pending_user") or "anonymous")


def write_audit(event_type, outcome, detail="", flags=None):
    """Append one chained record. If the write fails, OSError goes up and the request fails."""
    global _last_hash, _seq
    with _write_lock:
        record = {
            "seq": _seq + 1,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "event_type": event_type,
            "outcome": outcome,
            "actor": current_actor(),
            "source_ip": request.remote_addr if has_request_context() else None,
            "detail": detail,
            "flags": flags or [],
            "prev_hash": _last_hash,
        }
        record["hmac"] = _mac(record)
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())   # make sure it's really on disk before we say "recorded"
        _last_hash, _seq = record["hmac"], record["seq"]
    return record


def verify_chain():
    """Re-check every record: its link to the one before, and its own HMAC."""
    prev, count = GENESIS_HASH, 0
    if not os.path.exists(AUDIT_LOG):
        return {"valid": True, "records": 0}
    with open(AUDIT_LOG) as f:
        for lineno, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                mac = rec["hmac"]
            except (ValueError, KeyError, TypeError):
                return {"valid": False, "records": count, "broken_at_line": lineno, "reason": "unreadable record"}
            if rec.get("prev_hash") != prev:
                return {"valid": False, "records": count, "broken_at_line": lineno,
                        "reason": "chain link broken (record deleted, inserted or reordered)"}
            if not hmac.compare_digest(mac, _mac(rec)):
                return {"valid": False, "records": count, "broken_at_line": lineno, "reason": "record modified"}
            prev, count = mac, count + 1
    return {"valid": True, "records": count}


def read_records():
    records = []
    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            for lineno, line in enumerate(f, 1):
                try:
                    records.append(json.loads(line))
                except ValueError:
                    # One bad line shouldn't take the whole page down (the original crashed here)
                    records.append({"seq": None, "outcome": "corrupt",
                                    "detail": f"[unreadable record at line {lineno}]"})
    return records


def filter_records(records, filters):
    q = filters.get("q", "").strip().lower()
    out = []
    for r in records:
        if filters.get("outcome") and r.get("outcome") != filters["outcome"]:
            continue
        if filters.get("event_type") and r.get("event_type") != filters["event_type"]:
            continue
        if q:
            haystack = " ".join(str(r.get(k, "")) for k in ("detail", "actor", "source_ip", "event_type")).lower()
            if q not in haystack:
                continue
        out.append(r)
    return out


# ---------- cleaning incoming events ----------

def clean_event(raw):
    """Make an event safe to store without losing it.

    Control and invisible characters (newlines, tabs, zero-width, bidi tricks) are
    escaped so they show up as text like \\n instead of starting a fake new line.
    Over-long events are cut. Either way the record gets a flag saying so.
    Returns (text, flags), or (None, []) if there's nothing to record.
    """
    if raw is None:
        return None, []
    text = raw.strip()
    if not text:
        return None, []

    flags = []
    escaped = []
    for ch in text:
        if unicodedata.category(ch).startswith("C"):
            escaped.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(ch, f"\\u{ord(ch):04x}"))
        else:
            escaped.append(ch)
    cleaned = "".join(escaped)
    if cleaned != text:
        flags.append("control characters escaped")
    if len(cleaned) > MAX_EVENT_LEN:
        cleaned = cleaned[:MAX_EVENT_LEN]
        flags.append("truncated")
    return cleaned, flags


# ---------- sign-in and access ----------

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def csrf_ok():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    return bool(expected) and hmac.compare_digest(sent.encode(), expected.encode())


def bearer_token_ok():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    # Constant-time compare, so response timing gives nothing away about the token
    return hmac.compare_digest(header[7:].encode(), INGEST_TOKEN)


def login_required(view):
    """Only a FULLY signed-in user (password + MFA code) gets through.
    A session that has only passed the password step holds 'pending_user', not 'user'."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def _record_failure(now, reason):
    """Count a failed password or MFA code; lock the account on the 3rd in 15 minutes.
    Caller must hold _login_lock."""
    recent = [t for t in _login_state["failures"] if now - t < FAILURE_WINDOW_SECONDS] + [now]
    if len(recent) >= MAX_FAILED_LOGINS:
        _login_state.update(failures=[], locked_until=now + LOCKOUT_SECONDS)
        return f"{reason}; account locked for {LOCKOUT_SECONDS // 60} minutes"
    _login_state["failures"] = recent
    return reason


def _matching_totp_step(code, now):
    """Which 30-second time step does this code belong to? Allows one step either side
    for clock drift. Returns None if the code is wrong."""
    if len(code) != 6 or not (code.isascii() and code.isdigit()):
        return None
    current = int(now // TOTP.interval)
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(TOTP.generate_otp(step), code):
            return step
    return None


# ---------- pages ----------

@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session["user"])


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    if not csrf_ok():
        abort(400)

    username = request.form.get("username", "")[:64]
    password = request.form.get("password", "")
    is_admin = hmac.compare_digest(username.encode(), ADMIN_USER.encode())
    now = time.time()

    with _login_lock:
        if is_admin and _login_state["locked_until"] > now:
            write_audit("login", "failure", "attempt while account locked")
            return render_template("login.html", error="Account locked. Try again later."), 429

        # Always check the hash, even for unknown usernames, so timing doesn't reveal valid ones
        password_ok = check_password_hash(ADMIN_PASSWORD_HASH, password)
        if is_admin and password_ok:
            # Step 1 of 2 only. The session is NOT signed in yet - it just remembers who
            # is part-way through. (Fixes the lab's "mfa_verified too early" defect.)
            session.clear()
            session["pending_user"] = ADMIN_USER
            session["pending_since"] = now
            write_audit("login", "success", "password accepted, waiting for MFA code")
            return redirect(url_for("login_otp"))

        detail = _record_failure(now, "invalid credentials") if is_admin else "invalid credentials"
        write_audit("login", "failure", detail)
    return render_template("login.html", error="Invalid username or password."), 401


@app.route("/login/otp", methods=["GET", "POST"])
def login_otp():
    pending = session.get("pending_user")
    now = time.time()
    if not pending or now - session.get("pending_since", 0) > MFA_PENDING_SECONDS:
        session.clear()
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("login_otp.html")
    if not csrf_ok():
        abort(400)

    code = request.form.get("otp_code", "").strip()
    with _login_lock:
        if _login_state["locked_until"] > now:
            write_audit("mfa", "failure", "attempt while account locked")
            session.clear()
            return render_template("login.html", error="Account locked. Try again later."), 429

        step = _matching_totp_step(code, now)
        # A code can only be used once: its time step must be newer than the last one used
        if step is not None and step > _login_state["last_otp_step"]:
            _login_state.update(failures=[], locked_until=0.0, last_otp_step=step)
            session.clear()              # brand new session on full login (stops session fixation)
            session.permanent = True
            session["user"] = pending
            write_audit("mfa", "success", "MFA code accepted, signed in")
            return redirect(url_for("index"))

        reason = "MFA code already used (replay)" if step is not None else "invalid MFA code"
        detail = _record_failure(now, reason)
        write_audit("mfa", "failure", detail)
        locked_now = _login_state["locked_until"] > now

    if locked_now:
        session.clear()
        return render_template("login.html", error="Account locked. Try again later."), 429
    return render_template("login_otp.html", error="Invalid or expired code."), 401


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not csrf_ok():
        abort(400)
    write_audit("logout", "success")
    session.clear()
    return redirect(url_for("login"))


@app.route("/ingest", methods=["POST"])
def ingest():
    from_browser = False
    if bearer_token_ok():
        g.actor = "service"
    elif session.get("user") and csrf_ok():
        from_browser = True
    else:
        write_audit("ingest", "failure", "unauthenticated ingest attempt")
        return jsonify({"error": "authentication required"}), 401

    event, flags = clean_event(request.form.get("event"))
    if event is None:
        write_audit("ingest", "failure", "empty event")
        return jsonify({"error": "no event supplied"}), 400

    try:
        record = write_audit("event", "success", event, flags)
    except OSError:
        log.error("Audit write failed, event rejected")
        return jsonify({"error": "audit log unavailable"}), 503

    log.info("Ingested audit event seq=%s actor=%s flags=%s", record["seq"], record["actor"], flags)
    if from_browser:
        return redirect(url_for("view_logs"))
    return jsonify({"status": "recorded", "seq": record["seq"], "flags": flags}), 201


@app.route("/logs")
@login_required
def view_logs():
    filters = {k: request.args.get(k, "") for k in ("q", "outcome", "event_type")}
    records = filter_records(read_records(), filters)
    write_audit("view_logs", "success", f"{len(records)} records shown")
    return render_template("logs.html", records=list(reversed(records)), filters=filters,
                           event_types=EVENT_TYPES, chain=verify_chain())


@app.route("/logs/export")
@login_required
def export_logs():
    filters = {k: request.args.get(k, "") for k in ("q", "outcome", "event_type")}
    records = filter_records(read_records(), filters)
    write_audit("export_logs", "success", f"{len(records)} records exported")
    body = "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
    return Response(body, mimetype="application/x-ndjson",
                    headers={"Content-Disposition": "attachment; filename=audit_export.jsonl"})


@app.route("/logs/verify")
@login_required
def verify_logs():
    return jsonify(verify_chain())


@app.errorhandler(413)
def too_large(_e):
    return jsonify({"error": "request too large"}), 413


# Starting the service is itself an auditable event
write_audit("service", "success", "audit collector started")

if __name__ == "__main__":
    # Local testing only; in the container gunicorn runs the app
    app.run(host="127.0.0.1")
