# ShieldForge

Unified web application security platform (DAST + SAST + header/cookie audit + Nmap, correlated into
verified findings with secure-code patches). Design docs: `ShieldForge_Project_Documentation_Package_v1.1.zip`.

## Status (Phase 1: foundation, verified running)

| Area | State |
|---|---|
| Core logic (`backend/sfcore`): scope/anti-SSRF validator, ownership-verification checks, severity mapping, Security Score, fingerprints, DAST+SAST correlation with Flask/Django/PHP route resolution, re-scan/regression matching, header/cookie audit rules, ZAP/Semgrep/Nmap normalization, safe ZIP extraction, patch scope + template seeds | Done, **82 unit tests pass** |
| Django API: users + JWT (login/refresh/logout), RBAC + object-level access, projects (scope-validated registration, ownership verification), admin users/allowlist/audit-log | Running; 41-check API smoke test passes (auth, RBAC, 404 isolation, anti-SSRF, audit log) |
| Data model: all 10 tables from Doc 05 | Done, migrations committed |
| Frontend (Next.js 16 + React 19): login + dashboard shell, API client (in-memory access token, silent refresh) | Builds; login/refresh verified through the `/api/v1` proxy |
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
| Remaining UI screens | Next (Phase 3) |

## First run (local, Docker)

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

## Deploying the free-tier pieces

- **Frontend (Vercel):** import this repo, set *Root Directory* to `frontend`, add env `BACKEND_URL=https://<your-api-host>`.
  The browser only talks to the Vercel domain (`/api/*` is rewritten to the API), so the SameSite=Strict refresh
  cookie stays first-party.
- **Database:** any managed Postgres (e.g. Neon or Supabase). Set `DATABASE_URL` and `DB_SSL_REQUIRE=true` on the API.
- **API:** any container host that runs `backend/Dockerfile`. Set `DJANGO_DEBUG=false`, `DJANGO_SECRET_KEY`,
  `DJANGO_ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS`, `DATABASE_URL`, `REDIS_URL`; run `migrate`, `seed_templates`, `bootstrap`.
- **Scanners:** run locally via Docker Compose for the demo (decision recorded in the project notes). Do not run
  Nmap/ZAP from a hosting provider without checking its acceptable-use policy.

## Security notes

- No secrets in the repo: everything comes from the environment. `.env` is git-ignored.
- The demo target is intentionally vulnerable and bound to `127.0.0.1`. Never deploy it.
- Lab mode (private/loopback targets) is an Admin-managed allowlist; cloud-metadata addresses are never allowed.
- Re-scans that end PARTIAL are handled by `sfcore/regression.py`: findings also match on a DAST-only key
  (CWE family + endpoint + parameter) and a SAST-only key (CWE family + file). A finding becomes VERIFIED_FIXED only
  when every tool that originally reported it ran successfully and none of its keys match; otherwise it stays FIX_CLAIMED.
- Rate limiting and audit IPs trust `X-Forwarded-For` only for `TRUSTED_PROXY_COUNT` hops (default 0). Set it to the
  number of proxies in front of the hosted API (e.g. 2 for Vercel + the host's load balancer).
