# OSINT Backend (PostgreSQL)

## Run
1. Open terminal in `backend`
2. Install dependencies:
   - `npm install`
3. Start server:
   - `npm start`

Server default:
- `http://localhost:8787`

Health check:
- `http://localhost:8787/api/health`

## Database
- Uses PostgreSQL (`DATABASE_URL`)
- Data persists across restarts/redeploys

## What is stored
- Users (username, email, hashed password, role, disabled flag)
- Login logs (time, IP, user-agent, success/fail)
- Team mode per user (blue/red)
- Scan history per user

## Admin seed
- Username: `vishv`
- Password: `Vishv@2709`

## Security Hardening
- Passwords are hashed with bcrypt.
- Login and register are rate-limited.
- Helmet security headers are enabled.
- CORS is restricted by `CORS_ORIGINS`.
- DB browser view uses one-time short-lived admin tickets (not raw JWT in URL).

Recommended env vars:
- `JWT_SECRET` (required in production)
- `ADMIN_PASS` (change default)
- `CORS_ORIGINS` (comma-separated allowed frontend origins)
- `BCRYPT_ROUNDS` (default 12)
- `DATABASE_URL` (required, PostgreSQL connection string)

Example:
```powershell
$env:JWT_SECRET="use-a-long-random-secret"
$env:ADMIN_PASS="change-admin-pass"
$env:CORS_ORIGINS="http://localhost:5500,http://127.0.0.1:5500"
$env:DATABASE_URL="postgres://user:password@host:5432/dbname"
npm.cmd start
```

## Production Safety

In production (`NODE_ENV=production`), server now refuses to start if:
- `JWT_SECRET` is missing
- `ADMIN_PASS` is missing
- `CORS_ORIGINS` is empty
- `DATABASE_URL` is missing

Local development still supports localhost/file-based workflow.

## Deploy (Generic Cloud / Firebase-Friendly)

Deploy this `backend` folder to any Node.js host (for example Firebase Cloud Run, Cloud Functions, or any VPS).

Recommended runtime setup:
- Node.js 20+
- Install command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`

Set these env vars in your hosting provider:
- `NODE_ENV=production`
- `JWT_SECRET=<strong-random-secret>`
- `ADMIN_PASS=<strong-admin-password>`
- `BACKEND_PUBLIC_URL=https://api.your-domain.com`
- `FRONTEND_PUBLIC_URL=https://your-frontend-domain.com`
- `CORS_ORIGINS=https://your-frontend-domain.com`
- `DATABASE_URL=<your-postgres-connection-uri>`
