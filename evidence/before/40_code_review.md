# Code review of the original app

## How I did it
I read through all the original files (git tag `original`): flask_app.py, the two templates, nginx.conf, both Dockerfiles and docker-compose.yml. For anything that looked wrong I wrote down the file and line, what the problem was, a CWE, how bad I thought it was and which STIG rule it links to. I checked the line numbers with grep against the original tag. After that I compared my list with what Checkov, Grype and Trivy had found.

## Findings

| ID | Where | Problem | CWE | Severity | STIG |
|---|---|---|---|---|---|
| CR-01 | flask_app.py:25 (/logs) | No login or role check on the audit log page. The TODO even says it needs locking down to admins. | CWE-306, CWE-862 | High | V-222425, V-222522 |
| CR-02 | flask_app.py:37-40 (/ingest) | Anyone can write audit events. TODO says it's "currently wide open". | CWE-306 | High | V-222477, V-222425 |
| CR-03 | flask_app.py:40, 46 | No checks on `event` at all. If it's missing you get None and it crashes. A newline in it lets you write fake extra lines into the log. No length limit. | CWE-20, CWE-117 | High | V-222609 |
| CR-04 | flask_app.py:46 | Audit records are just the raw text. No time, user, IP, event type or outcome. | CWE-778 | High | V-222446, 222448, 222449, 222474, 222476 |
| CR-05 | flask_app.py:46 | Nothing stops the records being edited. No hash or MAC. TODO says it should be hash chained. | CWE-353 | High | V-222507, V-222588 |
| CR-06 | flask_app.py:32 | json.loads on lines that were never JSON, so /logs always gives a 500. | CWE-754 | Medium | V-222609, V-222487-222492 |
| CR-07 | flask_app.py:10, 48 | The event also gets written to flask_app.log (so a second place for log injection), and DEBUG logging dumps stack traces with source code into that file, which anyone on the host can read. | CWE-117, CWE-532 | Medium | V-222589 |
| CR-08 | flask_app.py:54 | app.run(host='0.0.0.0') is the Werkzeug dev server. Flask says not to use it in production. | config | Medium | V-222658 |
| CR-09 | flask_app.py:9 | TODO says nobody checked the STIG logging requirements. Not a bug on its own but it explains CR-04 and CR-05. | n/a | Info | AU rules |
| CR-10 | index.html:15-16 | The "demo" ingest form is on the public home page and has no CSRF token. | CWE-352 | Medium | V-222425 |
| CR-11 | nginx.conf:5 | listen 443 with no ssl, so it's plain HTTP on 443. | CWE-319 | High | V-222596, V-278381, V-206434 |
| CR-12 | nginx.conf:9-12 | TLS lines are commented out, but uncommenting them wouldn't be enough. The cert files don't exist and ssl_ciphers only has TLS 1.3 suites, which nginx ignores for TLS 1.2, so 1.2 would have no proper cipher list. | CWE-326 | Medium | V-278405, V-206439 |
| CR-13 | nginx.conf | No server_tokens off, no rate/connection/body size limits, no custom log_format. server_name is just myserver.com. | CWE-200, CWE-400 | Medium | V-278395, V-278404, V-278385 |
| CR-14 | flask_dockerfile | Based on majidockerid/uwe:application7, which is a mutable tag with Python 3.10 (end of life). No USER so it runs as root, no HEALTHCHECK, and it runs the dev server instead of gunicorn. | CWE-250, CWE-1104 | High | V-222430, V-222658 |
| CR-15 | docker-compose.yml | ./logs is mounted from the host and the files end up root owned and world readable. No read only filesystem, no resource or log size limits, no healthcheck, no restart policy. | CWE-732, CWE-400 | Medium | V-222589, V-206421 |
| CR-16 | base image packages | Flask 3.0.3, Werkzeug 3.0.3 and gunicorn 21.2.0 are pinned but old and have known CVEs (evidence 55). | CWE-1395 | Medium | V-222658 |

## What was OK
- No shell commands, eval or exec (evidence 45)
- No hidden form fields (evidence 45)
- logs.html:13 uses {{ entry }} without |safe so Jinja2 should escape it. Still need to test this properly once /logs works.
- Package versions are pinned
- nginx already passes X-Real-IP and X-Forwarded-For, the app just doesn't use them

## Compared to the tools
Checkov only picked up the missing USER and HEALTHCHECK (CR-14) and it passed the base image tag even though it's mutable and end of life (evidence 56). Grype and Trivy found the old packages (CR-16) and the Python CVEs, which I then checked for reachability (evidence 46 and 55).

None of the tools found CR-01 to CR-07, CR-10 or CR-12. These are logic and design problems like missing auth, log injection, no integrity on the records and the broken TLS config, and they only showed up by actually reading the code. They're also the ones that matter most for the audit logging, so the manual review was worth doing.
