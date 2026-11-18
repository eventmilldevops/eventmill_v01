# 2026-11-16 — Wiki.js 3 on Cloud Run with private-IP Cloud SQL

## Why

Wiki.js 3 supports PostgreSQL only (17 or 18); SQLite is gone. A tenant that
enforces `constraints/sql.restrictPublicIp` rejects `gcloud sql instances create`
with an organisation-policy failure, so the old Wiki.js 2 path (public-IP
instance reached over the `/cloudsql` socket) cannot be provisioned there.
Wiki.js 2 can only run on SQLite in that tenant, via a Cloud Storage mount, which
is single-writer and fragile.

## What changed

- **`Dockerfile.wikijs`** — `ghcr.io/requarks/wiki:3`, `WIKI_PORT=3000`. The
  `latest` tag is not assigned in 3.x and must not be used.
- **`provision-wikijs.sh`** — enables Compute and Service Networking; creates
  private services access on `WIKIJS_VPC_NETWORK` (default `default`) if absent,
  printing the real error and naming the platform team on failure; creates a
  PostgreSQL 17, Enterprise-edition instance with `--no-assign-ip`; prompts for
  the initial admin email/password and stores them as `wikijs-admin-email` and
  `wikijs-admin-password`.
- **`deploy-wikijs.sh`** — connects to the instance's private IP over TCP using
  Direct VPC egress (`--network`, `--subnet`, `--vpc-egress=private-ranges-only`);
  no `--add-cloudsql-instances`. Sizing raised to 2 CPU / 2Gi with CPU always
  allocated (Wiki.js 3 runs background workers), `min=max=1` instance. Admin
  account is created from `ADMIN_EMAIL` / `ADMIN_PASS`, so there is no public
  setup wizard. `ALLOW_UNAUTH=false` switches to IAM. `WIKIJS_SERVICE_NAME`
  allows deploying beside an existing Wiki.js 2 service.
- **`docker-compose.wikijs-local.yml`** — Wiki.js 3 + Postgres 17 for trying the
  image with no GCP networking (Cloud Shell works).

## Gotchas

- `gcloud` keeps only the **last** of a repeated `--set-env-vars` / `--set-secrets`
  flag. The previous deploy script repeated them, so only the last value would
  have applied. Each is now one comma-joined flag; keep it that way.
- Needs rights to create the VPC peering (`roles/compute.networkAdmin`). If that
  is denied, the platform team must enable private services access on the VPC.
- Behind Cloud Run, enable Administration -> Security -> *Trust X-Forwarded-\*
  Proxy Headers* after first login.
- Not yet run against a real project. Unverified: whether Cloud Run Direct VPC
  egress is permitted by org policy, and Wiki.js 3 multi-instance behaviour
  (kept at one instance until confirmed).
- The Wiki.js 2 / SQLite service has no migration path to 3; start fresh.
