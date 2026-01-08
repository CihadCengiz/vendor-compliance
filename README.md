# Vendor Compliance Backend

Node.js + TypeScript backend for vendor risk/compliance workflows: evidence tracking, audit logs, RBAC, OAuth login, and reliable webhook ingestion.

## Features

- Multi-tenant scoping via `organizationId` on all sensitive queries
- Auth: email/password + refresh tokens, plus OAuth (Google + Microsoft)
- RBAC: `ADMIN`, `MEMBER`, `VIEWER` enforced at route-level
- Vendors + evidence: create/update vendors, request/collect evidence, track status/expiry
- Audit logs: mutation trails with actor attribution (org-scoped)
- Integrations: signed webhook endpoint + DB-backed queue with retry/dedupe

## Tech Stack

- Runtime: Node.js + TypeScript
- HTTP: Express
- DB: PostgreSQL
- ORM: Prisma
- Validation: Zod
- Logging: pino-http (with redaction for auth/cookies)
- Tests: Jest + Supertest

## Project Structure

- `src/app.ts` Express app (testable without listening)
- `src/server.ts` HTTP bootstrap + background integration worker
- `src/auth/*` auth + OAuth endpoints
- `src/vendors/*` vendor + evidence endpoints
- `src/config/*` configuration + environment variables
- `src/audit/*` audit log endpoints
- `src/integrations/*` webhook ingestion
- `src/middleware/*` authenticate/authorize/rate-limit
- `prisma/schema.prisma` data model + migrations

## Setup

You can run the API either locally or via Docker Compose.

### Option A: Docker (recommended)

Files:
- `Dockerfile`
- `docker-compose.yml`

1) Create `.env` (required for Docker too):
- `DATABASE_URL` your Postgres connection string
- `JWT_SECRET` at least 32 chars

2) Start the API:

```bat
cd c:\Users\CC\Desktop\vendor-compliance-backend
docker compose up --build
```

1) Run migrations against your DB:

```bat
docker compose run --rm api npx prisma migrate deploy
```

Health check:
- http://localhost:3000/health

Notes:
- `docker-compose.yml` does not start Postgres; it expects a `DATABASE_URL`.
- Prisma v7 reads the DB URL from `prisma.config.ts`.
- If you want OAuth in Docker, add the OAuth env vars to your `.env`.

### Option B: Local dev

Install:

```bat
cd c:\Users\CC\Desktop\vendor-compliance-backend
npm install
```

Create `.env`. Minimum required:
- `DATABASE_URL` Postgres connection string
- `JWT_SECRET` at least 32 chars

Generate a JWT secret:

```bat
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

Optional env vars:
- OAuth: `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_OAUTH_REDIRECT_URI`
- OAuth: `MICROSOFT_OAUTH_CLIENT_ID`, `MICROSOFT_OAUTH_CLIENT_SECRET`, `MICROSOFT_OAUTH_REDIRECT_URI`, `MICROSOFT_OAUTH_TENANT`
- Webhooks: `WEBHOOK_SECRET`

Run migrations:

```bat
npx prisma migrate dev
npx prisma generate
```

Run:

```bat
npm run dev
```

Health check:
- `GET /health`

## Authentication

### Password auth

- `POST /auth/register` → creates org + admin user, returns `{ accessToken, refreshToken }`
- `POST /auth/login` → returns `{ accessToken, refreshToken }`
- `POST /auth/refresh` → rotates refresh token, returns `{ accessToken, refreshToken }`
- `POST /auth/logout` → revokes refresh token
- `GET /auth/me` → returns current user

Send access tokens as:
- `Authorization: Bearer <accessToken>`

### OAuth

- `GET /auth/oauth/google/authorize` → redirects to Google
- `GET /auth/oauth/google/callback` → returns tokens JSON
- `GET /auth/oauth/microsoft/authorize` → redirects to Microsoft
- `GET /auth/oauth/microsoft/callback` → returns tokens JSON

Redirect URI example (local):
- `http://localhost:3000/auth/oauth/google/callback`

## Core APIs

- Vendors: `GET /vendors`, `POST /vendors`, `PATCH /vendors/:vendorId`, `DELETE /vendors/:vendorId`
- Evidence: `POST /vendors/:vendorId/evidence`, `PATCH /vendors/:vendorId/evidence/:evidenceId`, `GET /vendors/:vendorId/evidence`
- Audit logs (ADMIN only): `GET /audit-logs`, `GET /audit-logs/:auditLogId`

## Integrations (Webhook + Reliability)

### Endpoint

- `POST /integrations/webhooks/evidence`

### Signature

Header:
- `x-webhook-signature: sha256=<hex-hmac>`

HMAC is computed as:
- `HMAC_SHA256(WEBHOOK_SECRET, raw_request_body)`

### Behavior

- Valid requests are queued in `IntegrationWebhookEvent` and respond `202` immediately
- Dedupe is based on SHA256(raw body). Duplicate payloads respond `202` with `deduped: true`
- A background worker processes queued events with retry/backoff and writes:
  - `Evidence`
  - `AuditLog` entry (`INTEGRATION_EVIDENCE_UPSERTED`)

## Testing

Local:

```bat
npm test
```

In Docker (runs tests inside the API container):

```bat
docker compose run --rm api npm test
```

Tests use Jest + Supertest and mock Prisma for fast feedback.

## Troubleshooting

- "Invalid environment variables" → check `.env` values (JWT secret length, valid URLs)