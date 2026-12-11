# ShieldForge

Unified web application security platform (DAST + SAST + header/cookie audit + Nmap, correlated into
verified findings with secure-code patches). Design docs: `ShieldForge_Project_Documentation_Package_v1.1.zip`.

## Status (Phase 1: foundation, verified running)

| Area | State |
|---|---|
| Core logic (`backend/sfcore`): scope/anti-SSRF validator, ownership-verification checks, severity mapping, Security Score, fingerprints, DAST+SAST correlation with Flask/Django/PHP route resolution, re-scan/regression matching, header/cookie audit rules, ZAP/Semgrep/Nmap normalization, safe ZIP extraction, patch scope + template seeds | Done, **98 unit tests pass** |
| Django API: users + JWT (login/refresh/logout), RBAC + object-level access, projects (scope-validated registration, ownership verification), admin users/allowlist/audit-log | Running; 41-check API smoke test passes (auth, RBAC, 404 isolation, anti-SSRF, audit log) |
| Data model: all 10 tables from Doc 05 | Done, migrations committed |
| Frontend (Next.js 16 + React 19): API client (in-memory access token, silent refresh), `/api/v1` proxy | Builds; login/refresh verified through the proxy |
| Demo target (deliberately vulnerable Flask app), Docker Compose, CI | Running locally; CI runs core tests, Django checks, OpenAPI validation and the frontend build |
| OpenAPI contract for Squad 4's mock API | `docs/openapi.yml` (CI fails if it drifts from the code) |
| Scans API (trigger, history, detail, findings, header-audits, services) + Celery pipeline with per-tool status, scope re-check at scan start, IP-pinned fetch with redirect re-validation, one active scan per project | Done (Phase 2 batch 1), **68 Django tests** |
| HTTP header/cookie auditor (HEADERS tool) | Done; finds the demo app's insecure session cookie and missing headers |
| OWASP ZAP (DAST): spider + active scan confined to a per-scan context, rate-limited (requests/s, threads, time caps), one ZAP scan at a time, evidence with cookie values redacted | Done (batch 2); finds the demo app's SQL injection and XSS in about 2 minutes |
| Network isolation: Postgres/Redis on an internal `core` network; ZAP and scan targets on `scan` only (verified: cannot reach db/redis); scanner containers drop all capabilities | Done (batch 2) |
| Source intake: ZIP upload (`POST /projects/{id}/source/`, 50 MB, zip-slip/symlink/bomb-safe) or shallow HTTPS Git clone from allowlisted hosts (no redirects, no submodules, no hooks, clone deleted after the scan); source never executed | Done (batch 3) |
| Semgrep (SAST): restricted runner service on an internal no-internet network, source mounted read-only, bundled CWE-89/79/78/614 rules for Python and PHP with rule tests in CI | Done (batch 3) |
| DAST + SAST correlation: findings matched by resolved route handler + CWE family become VERIFIED_CORRELATED, HIGH promoted to CRITICAL | Done (batch 3); the demo app yields 4 CRITICAL findings (SQLi x2, XSS, cookie) |
| Nmap service discovery: TCP connect scans (`-sT`, no raw sockets) of the scope-checked IP through a restricted runner that listens only on an internal control network (scanned apps cannot reach it); exposed admin/database ports = MEDIUM, others INFO | Done (batch 4); full scans of the demo app now end COMPLETED |
| Secure-code patch generator: Git-style diffs of the developer's own code for SQL injection, XSS, command injection and insecure cookies (Python via AST, PHP single-line shapes); unsupported shapes get the template library's secure pattern | Done (Phase 3 batch 1); patched demo app verified: SQLi bypass blocked, XSS escaped, cookie flags set, Semgrep clean |
| Finding triage and re-scan verification: `GET /findings/{id}/`, `PATCH /findings/{id}/status/` (FIX_CLAIMED, FALSE_POSITIVE, OPEN; audit-logged, score recomputed), `POST /findings/{id}/rescan/` runs only the tools that reported the finding; only the worker sets VERIFIED_FIXED, a still-present finding reopens, a failed tool leaves it FIX_CLAIMED | Done (Phase 3 batch 2); live demo: unpatched app reopened, patched app verified fixed |
| PDF and JSON reports: `GET /scans/{id}/report/pdf/` (executive summary, top risks, coverage, every finding with its red/green patch and HTTP evidence, headers and cookies, open ports) and `/report/json/` (same report, every field); all roles that can see the scan, audit-logged, statuses as of export | Done (Phase 3 batch 3) |
| Web UI (Doc 04 screens): login, Dashboard (KPI cards from `GET /dashboard/summary/`, per-project score trend, worst projects first), Projects + ZIP/Git source + verification, New Scan wizard, scan progress and history, findings list with PDF/JSON export, Patch Viewer with triage and Re-Scan to Verify, Hardening Lab with copyable Nginx/Apache/PHP/Python config, Admin console (users and roles, target allowlist with lab-mode toggle, filterable audit log; Auditors read-only) | Done; walked through in the browser as Admin, Developer and Auditor |
| Continuous monitoring: per-project scan schedules (daily/weekly, chosen tools, audit-logged standing authorization) run by a Celery `beat` service through the same verification and scope re-checks as manual scans, plus "Run schedule now"; after every full scan, alerts for new critical/high findings, regressed verified fixes (matched by URL + parameter, or file for code-only findings) and Security Score drops of 10+ points, and for blocked or failed scheduled scans; alerts go to the project owner and admins in the app (bell + `/alerts`) and by email (local Mailpit inbox) | Done; live test: beat started a due schedule, a scheduled scan of the demo app raised a CRITICAL regression alert, the email reached Mailpit |
| Free production deployment (Oracle Cloud Always Free VM + Caddy + Vercel) | Ready; see [docs/DEPLOY.md](docs/DEPLOY.md) |

## Running it (Windows, one command)

Needs Docker Desktop (give it about 8 GB of memory: ZAP and Semgrep can each use up to 2 GB) and Node.js LTS.
From the `ShieldForge` folder, double-click **`start.cmd`** or run:

```powershell
.\start.cmd              # start everything and open http://localhost:3000
.\start.cmd -Stop        # stop the Docker stack (data is kept); close the "ShieldForge web app" window too
.\start.cmd -NoBrowser   # start without opening the browser
```

It is safe to run every time. It starts Docker Desktop if needed, then on the first run it also creates `.env`
with random secrets, creates the Admin, demo Developer and demo Auditor accounts (their passwords are printed
**once**, so save them) and installs the frontend packages. The web app runs in its own window; the
deliberately vulnerable demo app is pre-allowlisted, so register it as `http://demo-target:5000`.
Alert emails land in a local test inbox, Mailpit, at http://localhost:8025 (nothing is ever sent to real
addresses). Everything listens on this computer only.

## First run by hand (local, Docker)

```bash
cp .env.example .env          # then edit the secrets
docker compose up --build
# in another terminal, once the backend is up:
docker compose exec backend python manage.py bootstrap --demo
```

`bootstrap --demo` prints the Developer and Auditor passwords once; store them somewhere safe. Then:

```bash
cd frontend && npm install && npm run dev      # http://localhost:3000, proxies /api to http://127.0.0.1:8000
```

Core tests need no dependencies: `cd backend && python -m unittest discover -s tests -v`.
Django tests: `docker compose exec backend python manage.py test apps`.

In the Compose network the demo app is reached as `http://demo-target:5000` (not `localhost`); register it with that URL.
After changing models run `docker compose exec backend python manage.py makemigrations` and commit the result.
After changing API views, regenerate the contract: `docker compose exec backend python manage.py spectacular --file /tmp/s.yml` and copy it to `docs/openapi.yml`.

## Deploying (free)

Step-by-step guide: [docs/DEPLOY.md](docs/DEPLOY.md). In short:

- **Backend:** one Oracle Cloud Always Free Arm VM runs the whole Compose stack with the production override:
  `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`. Caddy serves the API over HTTPS
  (free DuckDNS domain) and only accepts requests that carry `API_PROXY_SECRET`.
- **Frontend (Vercel):** import this repo with *Root Directory* `frontend` and set `BACKEND_URL=https://<api-domain>`
  and `API_PROXY_SECRET`. `frontend/proxy.js` forwards `/api/v1/*` to the API and adds the secret on the server,
  so the browser only talks to the Vercel domain and the SameSite=Strict refresh cookie stays first-party.

## Security notes

- No secrets in the repo: everything comes from the environment. `.env` is git-ignored.
- The demo target is intentionally vulnerable. In dev it is bound to `127.0.0.1`; in production it has no published
  port and is reachable only on the private scan network. Never publish it.
- Lab mode (private/loopback targets) is an Admin-managed allowlist; cloud-metadata addresses are never allowed.
- Re-scans that end PARTIAL are handled by `sfcore/regression.py`: findings also match on a DAST-only key
  (CWE family + endpoint + parameter) and a SAST-only key (CWE family + file). A finding becomes VERIFIED_FIXED only
  when every tool that originally reported it ran successfully and none of its keys match; otherwise it stays FIX_CLAIMED.
- Rate limiting and audit IPs trust `X-Forwarded-For` only for `TRUSTED_PROXY_COUNT` hops (default 0). Set it to the
  number of proxies in front of the hosted API (the production override sets 2: Vercel + Caddy).
