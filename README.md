# OSINT-REDTEAM Security Operations Console

Unified Blue Team and Red Team (safe simulation) web platform with a frontend console and secure backend APIs.

## Overview
- Multi-user authentication and role-based admin access
- Security-focused scan and intelligence modules
- PostgreSQL-backed persistence for users, login logs, and history
- Admin DB view with per-user last login and session activity timeline
- Deploy-ready configuration for Render
- Netlify-ready frontend proxy configuration

## Project Structure
- PORTABLE: frontend application (HTML, CSS, JS)
- backend: Node.js/Express backend APIs and PostgreSQL integration
- render.yaml: Render deployment config
- START-OSINT.bat, START-OSINT-HIDDEN.vbs: local startup helpers

## Technology Stack
- Frontend: HTML5, CSS3, vanilla JavaScript
- Backend: Node.js + Express
- Database: PostgreSQL (pg driver)
- Auth/Security: JWT, bcrypt, helmet, cors, express-rate-limit
- Deployment: GitHub + Render
- Optional frontend hosting: Netlify + Render backend

## Key Features

### Blue Team Modules
- Dashboard and threat meter
- IP/domain/DNS/SSL intelligence
- Port and Nmap intelligence workflows
- Threat feed and IOC enrichment workflows
- Passive DNS correlation and risk insights
- Breach checks, dark web monitor, log analyzer
- AI threat analysis, report generation, live threat map

### Red Team Modules (Safe Simulation)
- WiFi audit helpers
- Packet analyzer
- Threat simulation notes
- Website leak checks and recon graphing
- Username, metadata, and stack reconnaissance helpers

### Admin Capabilities
- User management (reset password, disable/enable, delete)
- DB stats and global history view
- User-centric DB browser:
  - list of users with last login
  - click a user to see actions since their last login
- recent login attempts per user

### Trusted Login
- Username and email login
- Google OAuth login
- GitHub OAuth login
- New OAuth users are created automatically as standard users
- `vishv` remains the only admin account

## Backend Data Model
- users: account profile, role, disabled state
- login_logs: login timestamp, IP, user-agent, success/fail result
- user_settings: team mode and user preferences
- scan_history: tool activity records with created_at timestamps
- intel_feedback: analyst feedback (true positive, false positive, unknown)

## Local Development

### Start Backend
```powershell
cd backend
npm install
npm start
```

Default local URL:
- http://localhost:8787/index.html

Health check:
- http://localhost:8787/api/health

## Required Environment Variables
- DATABASE_URL
- JWT_SECRET
- ADMIN_PASS
- CORS_ORIGINS
- BACKEND_PUBLIC_URL
- FRONTEND_PUBLIC_URL

Optional:
- BCRYPT_ROUNDS
- INTEL_HTTP_TIMEOUT_MS
- INTEL_FEED_TTL_MS
- GOOGLE_CLIENT_ID
- GOOGLE_CLIENT_SECRET
- GITHUB_CLIENT_ID
- GITHUB_CLIENT_SECRET

Example:
```powershell
$env:DATABASE_URL="postgres://user:password@host:5432/dbname"
$env:JWT_SECRET="use-a-long-random-secret"
$env:ADMIN_PASS="change-admin-password"
$env:BACKEND_PUBLIC_URL="http://localhost:8787"
$env:CORS_ORIGINS="http://localhost:5500,http://127.0.0.1:5500"
npm start
```

## OAuth Setup
Google and GitHub sign-in are optional. To enable them:

1. Create OAuth credentials in Google Cloud and GitHub Developer Settings.
2. Set callback URLs:
   - Google: `https://your-domain/api/oauth/google/callback`
   - GitHub: `https://your-domain/api/oauth/github/callback`
3. Add the client ID and client secret values to backend environment variables.
4. Set `BACKEND_PUBLIC_URL` to your live backend/frontend URL.

## Deploy Frontend to Netlify
Use Netlify for the frontend and keep Render for the backend.

Repository support already included:
- `netlify.toml` publishes the `PORTABLE` folder
- `/api/*` is proxied to `https://osint-redteam.onrender.com/api/*`
- SPA routes fall back to `index.html`

Backend settings for this setup:
- `BACKEND_PUBLIC_URL=https://osint-redteam.onrender.com`
- `FRONTEND_PUBLIC_URL=https://your-site.netlify.app`
- `CORS_ORIGINS=https://your-site.netlify.app,https://osint-redteam.onrender.com`

Important:
- use exact origins only
- do not add a trailing slash
- if you use a Netlify preview/deploy-preview URL, add that exact preview origin too

OAuth for Netlify frontend:
- Google callback: `https://osint-redteam.onrender.com/api/oauth/google/callback`
- GitHub callback: `https://osint-redteam.onrender.com/api/oauth/github/callback`

After OAuth succeeds, the backend redirects back to `FRONTEND_PUBLIC_URL`.

## Deploy to Render
1. Push repository to GitHub.
2. Create or connect Render web service.
3. Render reads render.yaml from repository root.
4. Set production environment variables in Render dashboard.
5. Deploy latest main branch commit (auto or manual deploy).

Live URL example:
- https://osint-redteam.onrender.com/

## Security Highlights
- Password hashing with bcrypt
- JWT-based auth middleware
- Restricted CORS policy and Helmet headers
- Auth and admin route rate limits
- Admin DB view protected by short-lived one-time ticket
- Sensitive config managed via environment variables

## Documentation
- Backend operational details: backend/README.md
- Faculty presentation document: docs/FACULTY-PRESENTATION.md
- stronger audit/monitoring
- secure token storage strategy

## 10. Troubleshooting

## 11. Advanced Full-Version Status

Implemented in current web build:
- Core Recon flow (domain -> subdomains -> DNS/IP -> infra summary)
- Attack surface discovery
- Internet intelligence (Shodan InternetDB style)
- Network recon (Nmap module + passive intel)
- Identity/social OSINT (username hunter)
- Breach intelligence
- Threat intelligence feed checks
- AI risk analysis
- Attack surface graphing
- Vulnerability hinting
- Professional report generation (HTML/PDF)
- Multi-target dashboard
- One-click Auto Recon AI

Planned next upgrade (server-side tooling):
- Native `amass`, `subfinder`, `nmap` binary execution through controlled backend jobs
- Queue + job progress tracking
- Signed report artifacts (PDF/JSON)

### `npm` blocked in PowerShell (`npm.ps1 cannot be loaded`)
Use:
```powershell
& "C:\Program Files\nodejs\npm.cmd" install
& "C:\Program Files\nodejs\npm.cmd" start
```

### `node` not recognized
Add Node path:
```powershell
$env:Path += ";C:\Program Files\nodejs"
```

### Admin DB buttons show backend not connected
- Ensure backend is running
- Check `http://localhost:8787/api/health`
- Reload frontend and login again

### Live map not visible
- Hard refresh (`Ctrl + F5`)
- Open Blue Team -> Live Threat Map
- Click `RESUME MAP` if paused

## 11. Legal / Ethical Use

Use only on systems and data you own or are explicitly authorized to test.  
This project is intended for defensive security workflows and training simulations.
