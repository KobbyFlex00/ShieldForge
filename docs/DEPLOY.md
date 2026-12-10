# Deploying ShieldForge for free (Oracle Cloud + Vercel)

```
Browser ──HTTPS──▶ Vercel (Next.js frontend, proxy.js adds the proxy secret)
                      │  /api/v1/*
                      ▼
                   Oracle VM ── Caddy :443 (HTTPS, rejects requests without the secret)
                      └─ Docker Compose: Django API, Celery worker, Postgres, Redis,
                         ZAP, Semgrep, Nmap, demo target   (private networks only)
```

Cost: €0. Oracle's Always Free Arm VM (2 cores, 12 GB RAM) runs the whole backend; Vercel's Hobby plan runs
the frontend; DuckDNS gives the VM a free domain name so Caddy can get an HTTPS certificate. Every image the
stack uses publishes an Arm (arm64) build.

Generate all secrets **on the VM** (step 5). Never paste them into chat, commits or screenshots.

## 1. Create the Oracle VM

1. Sign up at <https://www.oracle.com/cloud/free/>. Oracle asks for a card to verify identity; Always Free
   resources are not charged. Your **home region** is permanent and Always Free Arm VMs only run there, so pick
   one near you (if a region often shows "out of capacity", try another availability domain or try again later).
2. *Compute → Instances → Create instance*:
   - Image: **Canonical Ubuntu 24.04** (the aarch64 build is selected automatically for Arm).
   - Shape: **Ampere → VM.Standard.A1.Flex**, **2 OCPUs, 12 GB memory** (the Always Free maximum since 2026;
     going over can get the instance terminated).
   - Boot volume: 100 GB is fine (200 GB total is free).
   - Add your SSH public key; keep "Assign a public IPv4 address" on.
3. Note the instance's **public IP**.

## 2. Open ports 80 and 443

- Oracle console: *Networking → Virtual cloud networks → your VCN → Security → Default Security List →
  Add ingress rules*: source `0.0.0.0/0`, TCP, destination ports `80` and `443` (two rules).
- On the VM (Oracle's Ubuntu images also block ports in the local firewall):

```bash
sudo iptables -I INPUT 6 -p tcp -m multiport --dports 80,443 -j ACCEPT
sudo netfilter-persistent save
```

Do **not** open any other port. Postgres, Redis, ZAP and the demo target are never published.

## 3. Get a free domain (DuckDNS)

Sign in at <https://www.duckdns.org>, add a subdomain (e.g. `shieldforge-team3`) and set its IP to the VM's
public IP. Your API domain is then `shieldforge-team3.duckdns.org`.

## 4. Install Docker on the VM

```bash
ssh ubuntu@<public-ip>
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker ubuntu && exit        # log in again so the group applies
```

Optional but recommended, 4 GB of swap as a safety net while images build:

```bash
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

## 5. Configure and start ShieldForge

```bash
git clone https://github.com/KobbyFlex00/ShieldForge.git && cd ShieldForge
cp .env.example .env
# Generate the secrets here, on the server:
for k in DJANGO_SECRET_KEY POSTGRES_PASSWORD ZAP_API_KEY API_PROXY_SECRET; do
  sed -i "s|^#\? *$k=.*|$k=$(openssl rand -hex 32)|" .env
done
nano .env
```

In `.env` set:

| Variable | Value |
|---|---|
| `COMPOSE_FILE` | `docker-compose.yml:docker-compose.prod.yml` (uncomment; plain `docker compose` then uses production mode) |
| `DJANGO_DEBUG` | `false` |
| `API_DOMAIN` | your DuckDNS domain, e.g. `shieldforge-team3.duckdns.org` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | the first Admin account; use a long, unique password |

Then:

```bash
docker compose up -d --build                  # first build takes ~10 minutes on the Arm VM
docker compose exec backend python manage.py bootstrap --demo
```

`bootstrap` creates the Admin. `--demo` also creates a Developer and an Auditor (passwords printed **once**;
save them in your password manager) and allowlists the demo target as a lab target (`http://demo-target:5000`).

Check from your own computer:

```bash
curl https://<api-domain>/api/v1/health/      # {"status": "ok"}  (HTTPS certificate issued automatically)
curl https://<api-domain>/api/v1/projects/    # 403: the API only answers the Vercel frontend
```

## 6. Deploy the frontend on Vercel

1. <https://vercel.com/new> → import `KobbyFlex00/ShieldForge`.
2. **Root Directory:** `frontend` (framework: Next.js is detected).
3. **Environment variables** (Production):
   - `BACKEND_URL` = `https://<api-domain>`
   - `API_PROXY_SECRET` = the value from the VM: `grep ^API_PROXY_SECRET= .env` (copy it straight into
     Vercel's form; it is never sent to browsers).
4. Deploy, open the `*.vercel.app` URL and sign in.

Every push to `main` now redeploys the frontend automatically.

## Updating the backend

```bash
cd ShieldForge && git pull && docker compose up -d --build
```

Migrations run automatically when the API starts.

## Day-to-day

| Task | Command (on the VM, in `ShieldForge/`) |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f backend worker caddy` |
| Database backup | `docker compose exec -T db pg_dump -U shieldforge shieldforge > backup-$(date +%F).sql` |
| Stop everything | `docker compose down` (data stays in volumes; `down -v` **deletes** it) |
| Rotate the proxy secret | change `API_PROXY_SECRET` in `.env` and in Vercel, then `docker compose up -d` and redeploy Vercel |

## Rules for a public deployment

- **Only scan what you own or have written permission to test.** ShieldForge requires domain verification for
  real targets; keep it that way. Read Oracle's *Cloud Security Testing Policy* before scanning anything outside
  your own VM. The demo target lives on the VM's private Docker network, so scanning it never leaves the machine.
- The demo target is deliberately vulnerable: never publish its port.
- Keep `DJANGO_DEBUG=false`. Debug mode exposes stack traces and the API docs.
- Account creation is Admin-only; share accounts only with your team and examiners.
- Oracle may reclaim Always Free instances that stay almost idle for a long time; check the Always Free
  documentation if the VM disappears, and keep database backups.

## How the pieces protect each other

- **Proxy secret:** Caddy forwards `/api/v1/*` only when the request carries `X-ShieldForge-Proxy`, which
  `frontend/proxy.js` adds on Vercel's servers. Direct calls get 403, so nobody can bypass the frontend or forge
  `X-Forwarded-For` to dodge rate limits. Only `/api/v1/health/` is public.
- **Visitor IPs:** Vercel sets `X-Forwarded-For` to the visitor's IP and Caddy appends Vercel's, so
  `TRUSTED_PROXY_COUNT=2` (set by `docker-compose.prod.yml`) makes rate limits and audit logs use the real visitor.
- **Cookies:** the refresh token stays an HttpOnly, Secure, SameSite=Strict cookie on the Vercel domain.
- **Limits:** request bodies over 55 MB are rejected by Caddy (Django's own ZIP limit is 50 MB).
