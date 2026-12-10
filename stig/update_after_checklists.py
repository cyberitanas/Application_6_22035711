import json, sys, collections
NAF, OPEN = "not_a_finding", "open"
E = "evidence/after/"
F = {
 # ---- Application Security & Development STIG ----
 "V-222425": (NAF, "All audit routes (/logs, /logs/export, /logs/verify) need password + TOTP MFA; /ingest needs a bearer service token or session + CSRF. Unauthenticated requests redirect to /login. "+E+"64_app_tests_after_hardening.txt"),
 "V-222430": (NAF, "Flask runs as uid 10001, Nginx as user nginx on 8443; cap_drop ALL, no-new-privileges, read-only root fs. docker-bench section 5 warnings 10 to 3. "+E+"63_compose_hardening.txt, 37b_docker_bench_summary.txt"),
 "V-222446": (NAF, "Every JSON audit record has ts in UTC ISO 8601, e.g. 2026-12-10T22:56:51.410Z. "+E+"65_audit_record_sample.txt"),
 "V-222448": (NAF, "Records hold source_ip from X-Forwarded-For (ProxyFix x_for=1). Browser login from the Windows host recorded 192.168.44.1. Requests made on the VM itself show the Docker gateway IP (userland proxy). "+E+"65_audit_record_sample.txt"),
 "V-222449": (NAF, "Records hold actor: admin user, pending_user during MFA, 'service' for token ingest, 'anonymous' before login. "+E+"65_audit_record_sample.txt"),
 "V-222473": (NAF, "ts field in UTC with milliseconds on every record. "+E+"65_audit_record_sample.txt"),
 "V-222474": (NAF, "event_type (login, mfa, logout, ingest, view, export, service) identifies the application function; the Nginx audit log_format records the URI of the same request. Improvement: add an endpoint field. "+E+"65_audit_record_sample.txt"),
 "V-222476": (NAF, "outcome field (success/failure) on every record. "+E+"65_audit_record_sample.txt"),
 "V-222477": (NAF, "actor plus source_ip identify the subject of each event. "+E+"65_audit_record_sample.txt"),
 "V-222488": (NAF, "/logs has keyword search plus outcome and event type filters. "+E+"64_app_tests_after_hardening.txt"),
 "V-222489": (NAF, "Filtered results export on demand as JSON Lines (/logs/export). "+E+"64_app_tests_after_hardening.txt"),
 "V-222490": (NAF, "On-demand review through /logs filters; records are read only. "+E+"64_app_tests_after_hardening.txt"),
 "V-222491": (NAF, "Search, filter, export and /logs/verify support after-the-fact investigation; tests/verify_audit_chain.py checks the chain independently. "+E+"64_app_tests_after_hardening.txt"),
 "V-222492": (NAF, "Report generation through JSON Lines export of filtered records. "+E+"64_app_tests_after_hardening.txt"),
 "V-222497": (NAF, "Timestamps come from the container clock, which is the host system clock. "+E+"65_audit_record_sample.txt"),
 "V-222498": (NAF, "ts recorded in UTC with Z suffix. "+E+"65_audit_record_sample.txt"),
 "V-222499": (NAF, "ts has millisecond granularity (finer than one second). "+E+"65_audit_record_sample.txt"),
 "V-222501": (NAF, "audit.log mode 600, directory 700, owned by uid 10001; app has no edit function; HMAC-SHA256 chain detects any edited record (tamper tests). "+E+"64_app_tests_after_hardening.txt, 65_audit_record_sample.txt"),
 "V-222502": (NAF, "Directory 700 / file 600 owned by 10001; app has no delete function; removing a record mid-chain breaks the chain. Limitation: removing the newest records is not detectable without anchoring the latest hash outside the host. "+E+"65_audit_record_sample.txt"),
 "V-222503": (NAF, "Audit tools (/logs, export, verify) only reachable after password + MFA. "+E+"64_app_tests_after_hardening.txt"),
 "V-222504": (NAF, "Audit tooling is part of the read-only container image (read_only: true); changes only through a rebuild from git. "+E+"63_compose_hardening.txt"),
 "V-222505": (NAF, "Audit tooling is in the read-only image and the git repo; it cannot be deleted from the running container. "+E+"63_compose_hardening.txt"),
 "V-222507": (NAF, "HMAC-SHA256 chain (prev_hash + hmac per record), key held as Docker secret audit_hmac_key; /logs/verify and the verifier script detect tampering. "+E+"64_app_tests_after_hardening.txt"),
 "V-222522": (NAF, "Admin signs in with an scrypt-hashed password plus TOTP (replay protected); the service authenticates with a bearer token. Single admin account: more users would each need their own account. "+E+"64_app_tests_after_hardening.txt"),
 "V-222588": (NAF, "Stored audit records protected by the HMAC-SHA256 chain; any change is detected. "+E+"64_app_tests_after_hardening.txt"),
 "V-222596": (NAF, "TLS 1.2/1.3 only with AES-GCM on 443. The Nginx to Flask hop is plain HTTP on an internal Docker network (internal: true) with no other members. "+E+"60_tls_verify.txt, 33_testssl.txt"),
 "V-222609": (NAF, "clean_event escapes control characters and caps length at 500; CSRF tokens; Jinja autoescape; 16k body limit (413). Semgrep log injection 2 to 0, ZAP 11 warnings to 4 informational. "+E+"57c_semgrep_after.txt, 36_zap_summary.txt"),
 "V-222658": (NAF, "Python 3.13 (supported to 2029) with current pinned Flask 3.1.3, Werkzeug 3.1.9, gunicorn 27.0.1; base images upgraded. "+E+"61_flask_image.txt, 24_scan_summary.txt"),
 "V-222487": (OPEN, "STILL OPEN: the app audit log and the Nginx log are reviewed separately; no central SIEM. JSON Lines export is ready for ingestion. Fix: forward both to a SIEM."),
 "V-222589": (OPEN, "STILL OPEN: audit.log is not encrypted at rest (protected by permissions and the HMAC chain only). Fix: encrypted volume or host disk encryption (LUKS)."),
 # ---- F5 NGINX STIG ----
 "V-278381": (NAF, "ssl_protocols TLSv1.2 TLSv1.3 (nginx -qT); TLS 1.0/1.1 refused with alert 70. "+E+"60_tls_verify.txt, 33_testssl.txt"),
 "V-278385": (NAF, "Custom log_format audit: time, client, method, URI, status, bytes, TLS version, cipher, request time, user agent. nginx.conf, "+E+"60_tls_verify.txt"),
 "V-278389": (NAF, "Only 443/tcp reachable; port 80 not served; host SSH and telnet disabled. "+E+"30_nmap.txt, 39_network_scan_summary.txt"),
 "V-278395": (NAF, "server_tokens off; error_log at warn for admins; clients get generic errors with no version. "+E+"31_nikto.txt, 32_headers.txt"),
 "V-278396": (OPEN, "STILL OPEN: logs stay on the host in Docker json-file (rotated). Fix: forward to a remote syslog or fluentd server."),
 "V-278399": (NAF, "ssl_session_timeout 10m and ssl_session_tickets off (nginx.conf). "+E+"60_tls_verify.txt"),
 "V-278404": (NAF, "limit_req 5r/s burst 10 on /ingest (429 test), client_max_body_size 16k, 10s body/header timeouts, container memory/CPU/pids limits. "+E+"64_app_tests_after_hardening.txt, 63_compose_hardening.txt"),
 "V-278405": (NAF, "TLS 1.2 ECDHE-ECDSA-AES-GCM only, TLS 1.3 AES-GCM only, curves P-256/P-384, in line with NIST SP 800-52r2. "+E+"33_testssl.txt"),
 "V-278407": (OPEN, "STILL OPEN: Alpine OpenSSL is not a FIPS 140-3 validated module. Fix: FIPS validated OpenSSL provider or a FIPS base image."),
 # ---- Web Server SRG ----
 "V-206361": (NAF, "log_format audit records method, URI and status for each request. nginx.conf, "+E+"60_tls_verify.txt"),
 "V-206365": (NAF, "Nginx logs client IP and user agent; the app audit record holds the authenticated actor. "+E+"65_audit_record_sample.txt"),
 "V-206371": (OPEN, "STILL OPEN: only manual backups (scp to the host). Fix: scheduled automatic off-host backup."),
 "V-206421": (NAF, "Container logs use json-file with max-size 10m x 3 files per container. "+E+"63_compose_hardening.txt"),
 "V-206434": (NAF, "TLS 1.2/1.3 with AEAD ciphers only. "+E+"60_tls_verify.txt, 33_testssl.txt"),
 "V-206439": (NAF, "TLS 1.2/1.3 with AEAD ciphers only; HSTS set. "+E+"60_tls_verify.txt, 32_headers.txt"),
}
files = ["ASD_STIG_V6R5_after.cklb", "F5-NGINX-V1R2-after.cklb", "Web_Server_SRG_V4R5_after.cklb"]
docs, found = {}, {}
for f in files:
    docs[f] = json.load(open(f))
    for s in docs[f]["stigs"]:
        for r in s["rules"]:
            if r["group_id"] in F:
                found[r["group_id"]] = (f, r)
missing = set(F) - set(found)
notopen = [g for g, (f, r) in found.items() if r["status"] != "open"]
if missing or notopen or len(F) != 45:
    sys.exit("ABORT missing=%s not_open=%s count=%d (re-copy the before files first)" % (sorted(missing), notopen, len(F)))
for g, (f, r) in found.items():
    status, text = F[g]
    old = (r.get("finding_details") or "").strip()
    r["status"] = status
    r["finding_details"] = "AFTER (10 Dec 2026): " + text + ("\n\nBEFORE: " + old if old else "")
for f in files:
    json.dump(docs[f], open(f, "w"), indent=2)
    c = collections.Counter(r["status"] for s in docs[f]["stigs"] for r in s["rules"])
    print(f, dict(c))
