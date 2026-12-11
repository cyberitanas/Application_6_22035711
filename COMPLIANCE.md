# Application 6 – Before/After Results and Open Items

All figures come from files in `evidence/before/` and `evidence/after/`. Hardening work is on branch `hardening`; the original code is tagged `original`.

## Before vs after

| Area | Before | After | Evidence (after) |
|---|---|---|---|
| Transport | Plain HTTP, no TLS | TLS 1.2/1.3 only, AES-GCM, ECDSA P-256 cert, HSTS | 60_tls_verify, 33_testssl |
| Exposure (nmap) | Plain HTTP; host SSH and telnet also open | Only 443/tcp, no version banner | 30_nmap, 39_network_scan_summary |
| Authentication | None on the log pages | Password (scrypt) + TOTP MFA, lockout after 3 failures, 10 min idle timeout | 64_app_tests_after_hardening |
| Audit records | Free text, editable, no integrity | JSON with UTC ms timestamp, actor, IP, outcome; HMAC-SHA256 chain | 65_audit_record_sample |
| Log injection (Semgrep custom rule) | 2 findings | 0 (mutation test proves the rule still fires) | 57c_semgrep_after |
| Flask image (Trivy, all severities) | 300 | 8 | 20_trivy_app6-flask |
| Flask image (Grype Critical/High) | 2 / 110 | 0 / 10 (no fix available yet) | 22_grype, 24_scan_summary |
| Nginx image (Grype Critical/High) | 1 / 16 | 0 / 0 (3 Medium) | 22_grype, 24_scan_summary |
| Base runtime | Python 3.10 (end of life Oct 2026), root user | Python 3.13 Alpine, uid 10001, gunicorn | 61_flask_image |
| Checkov (passed/failed) | 42 / 4 | 107 / 0 | 56_checkov |
| ZAP baseline | 11 warnings | 4 informational | 36_zap_summary |
| docker-bench warnings | 66 (container runtime: 10) | 43 (container runtime: 3) | 37b_docker_bench_summary |
| STIG Open findings | 45 (AS&D 30, NGINX 9, Web SRG 6) | 5 (AS&D 2, NGINX 2, Web SRG 1) | stig/checklists/*after.cklb |
| App test suite | none | 30 / 30 passing | 64_app_tests_after_hardening |

## Open items, accepted risk and next steps

| # | Item | Why it is still open | Current mitigation | Fix for production | When |
|---|---|---|---|---|---|
| 1 | V-278407 FIPS-validated crypto module | Alpine OpenSSL is not FIPS 140-3 validated | FIPS-approved algorithms only (V-278405) | FIPS OpenSSL provider or FIPS base image | Before any regulated deployment |
| 2 | Self-signed certificate (testssl grade T) | Lab has no CA | Strong key and ciphers, HSTS | CA-issued certificate with OCSP stapling and automated renewal | Before production |
| 3 | V-222487, V-278396 central log review | Logs stay on the host | JSON Lines export ready for ingestion | Forward app and Nginx logs to a SIEM / remote syslog | Before production |
| 4 | V-206371 off-host backup; V-222502 tail truncation | Backups are manual; deleting the newest records cannot be detected by the chain alone | File 600, dir 700, mid-chain edits detected | Scheduled off-host backup and publishing the latest chain hash externally | Before production |
| 5 | V-222589 encryption at rest | audit.log is not encrypted | Permissions and HMAC chain | Encrypted volume or host disk encryption | Before production |
| 6 | 10 High CVEs (busybox, sqlite-libs) | No fixed version published | App does not use sqlite; no shell access, read-only filesystem, non-root user | Rebuild when fixes appear; weekly rescans | Ongoing |
| 7 | MFA is TOTP, not PKI / smart card | Scope of the lab | Replay protection, ±1 step drift, lockout | PKI or smart card authentication where required | If deployed in a PKI environment |
| 8 | Lockout and single admin account | Lockout state is in memory and resets on restart; one admin account | Single worker, audited failures | Shared store for lockout state; one account per person | When more users are added |
| 9 | Host and daemon (docker-bench sections 1–2, 4.5, 5.14) | VM and Docker daemon settings are outside the app | Container runtime hardened | auditd rules for Docker, user namespaces, image signing, bind to a specific interface | Host build standard |
| 10 | `apk upgrade` at build time | Builds are less reproducible | Pinned Python dependencies | Pin base images by digest; rebuild in CI | Next iteration |
