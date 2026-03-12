# OSINT-REDTEAM Security Operations Console

Unified Blue Team + Red Team (safe simulation) web console with:
- Multi-user auth
- Admin controls
- Local mode (no backend required)
- Backend mode (SQLite DB + login logs + server-side history)

## 1. Project Structure
- `PORTABLE/` frontend app (`index.html`, `app.js`, `style.css`, `animations.js`)
- `backend/` Node.js API + SQLite database

## 2. Features Overview

### Blue Team Tools
- Home
- Dashboard / Threat Meter
- IP Intel
- Port Scan
- Nmap Scan (API/fallback intel)
- OSINT Directory (full imported index)
- Domain Lookup
- DNS Lookup (auto A/AAAA/MX/NS/TXT/CNAME)
- SSL Analyzer
- Breach Checker
- Attack Surface Monitor (Graph)
- AI Threat Analysis
- Live Threat Intel Feed
- Dark Web Monitor (defensive)
- Multi-Target Recon Dashboard
- Automated Recon AI
- Professional Report Generator (HTML/PDF)
- Log Analyzer
- Live Threat Map
- Scan History

### Red Team Tools (Defensive/Simulation)
- Home
- WiFi Audit
- Packet Analyzer
- Threat Simulator
- Website Leak Check
- Recon Graph Engine
- Username Hunter
- Metadata Extractor
- Tech Stack Detector
- Red Toolkit (quick links)
- History

### Tool Counts (Current Build)
- Blue Team menu tools: `21`
- Red Team menu tools: `10`
- Core tools total (Blue + Red): `31`
- OSINT Directory entries: `1361`

### Admin Features
- Admin Panel (admin-only)
- User list
- Reset password
- Enable/disable user
- Delete user
- DB stats
- DB view (backend or local-mode view)

## 3. Login / Accounts

- Default admin username: `vishv`
- Default admin password: `Vishv@2709`
- Only `vishv` is admin. All other accounts are user role.
- Login supports username or email.
- Register requires username + email + password + confirm password.

## 4. Running the Frontend

Recommended (auto backend + auto browser open):
- Double click `START-OSINT-HIDDEN.vbs` (no terminal window)
- Or double click `START-OSINT.bat` (backend window minimized)

Tip:
- Use a local static server (Live Server / http-server) for best browser behavior.

Direct URL when backend is running:
- `http://localhost:8787/index.html`

## 5. Backend Mode (PostgreSQL Database)

When backend is running, frontend auto-switches to API mode for auth/history/admin DB operations.

### Start backend
```powershell
cd backend
& "C:\Program Files\nodejs\npm.cmd" install
& "C:\Program Files\nodejs\npm.cmd" start
```

Health check:
- `http://localhost:8787/api/health`

Database:
- PostgreSQL via `DATABASE_URL`

## 5.1 Deploy Online (GitHub + Render)

This repo now includes:
- `render.yaml` (Render service config)
- `backend/.env.example` (required environment keys)

Steps:
1. Push this project to GitHub.
2. In Render, create a new Web Service from the repo.
3. Render detects `render.yaml` automatically.
4. Set environment values in Render:
   - `ADMIN_PASS` (required)
   - `CORS_ORIGINS` (your deployed frontend URL, e.g. `https://your-app.onrender.com`)
5. Deploy and open:
   - `https://your-app.onrender.com/index.html`

Important:
- Use managed Postgres for reliable persistence (Render Postgres / Neon / Supabase).
- Without Postgres, account/history data is not guaranteed to persist on free web instances.

### Environment variables (recommended)
```powershell
$env:JWT_SECRET="use-a-long-random-secret"
$env:ADMIN_PASS="change-admin-pass"
$env:CORS_ORIGINS="http://localhost:5500,http://127.0.0.1:5500"
$env:DATABASE_URL="postgres://user:password@host:5432/dbname"
& "C:\Program Files\nodejs\npm.cmd" start
```

## 6. Local Mode (No Backend)

If backend is not available:
- App still works
- Users/history stored in browser `localStorage`
- Admin DB buttons show local storage view/stats

## 7. Tool Usage Guide

## 7.0 First-Time In-App Guide

When a user logs in for the first time, the app shows an onboarding guide overlay:
- Step-by-step flow for Blue Team or Red Team
- Tool usage direction (what to run first)
- Reporting/export guidance

Manual open:
- Click `GUIDE` button in top bar.

Guide state:
- Saved in browser local storage (`osint_first_time_guide_seen_v1`).

## 7.1 Blue Team

### IP Intel
Input: IP or URL  
Output: IP, country, city, ISP

### Port Scan
Input: IP or URL  
Output: open ports + CVEs (when available)

### Nmap Scan
Input: IP/domain, optional API key  
Behavior:
- uses HackerTarget if key exists
- otherwise uses passive fallback providers

### Domain Lookup
Input: domain/URL  
Output: A record resolution

### DNS Lookup
Input: domain/URL  
Output: auto fetch A, AAAA, MX, NS, TXT, CNAME

### SSL Analyzer
Input: domain/URL  
Output: endpoint/grade status (from API source when reachable)

### Breach Checker
Input: email  
Output: possible public breach exposure result

### Attack Surface Monitor
Input: domain/URL  
Output: graph + summary based on subdomains/ports/cves signals

### AI Threat Analysis
Input: domain/URL  
Output:
- subdomains found
- suspicious subdomain detection
- phishing similarity hits
- open ports + exposed services
- AI risk score (LOW/MEDIUM/HIGH/CRITICAL)

### Live Threat Intel Feed
Sources (best-effort, depending on CORS/network):
- malicious IP database
- botnet IP list
- phishing domain feed

Also integrated into IP Intel:
- flags warning if scanned IP appears in feed data.

### Dark Web Monitor (Defensive)
Input: email/domain/keyword  
Output:
- public leak signal checks (where available)
- phishing mention indicators
- investigation links for analyst workflow

### Multi-Target Recon Dashboard
Input: multiple targets (one per line)  
Output:
- per-target IP, subdomains, open ports, risk score
- dashboard graph of risk by target

### Automated Recon AI
Input: target domain/IP  
Pipeline:
- subdomain discovery
- port/service intel
- threat-feed matching
- breach signal checks
- AI risk scoring
- auto-create report-ready data

### Professional Report Generator
Input: target domain/IP  
Output:
- professional assessment report (HTML)
- export as HTML download
- export as PDF via print dialog (Save as PDF)
- includes target summary, discovered assets, findings, risk score

### Log Analyzer
Input: pasted logs  
Output: counts for errors/warnings/auth failures/IP summary

### Live Threat Map
Output: live animated world map style telemetry
- `PAUSE MAP` / `RESUME MAP`
- `SOUND ON/OFF` toggles alert tones

### Threat Meter
Output: low/high/critical style risk bar from scan signals

### Scan History
Output: timeline of scan records for current user

## 7.2 Red Team (Safe Simulation)

### WiFi Audit
Checks entered SSID/encryption/password-length posture.

### Packet Analyzer
Parses pasted packet summaries and flags suspicious port patterns.

### Threat Simulator
Generates defensive adversary-simulation checklist.

### Website Leak Check
Quick checks for common exposed file names.

### Recon Graph Engine
Builds recon graph view from DNS/subdomain style signals.

### Username Hunter
Checks common public profile URLs for possible username presence.

### Metadata Extractor
Extracts title/description/generator from web page HTML.

### Tech Stack Detector
Basic fingerprinting for common web technologies from page source.

### Red Toolkit
Quick-access links:
- theHarvester
- Maltego
- SpiderFoot

## 7.3 Admin Panel

- `REFRESH USERS`: list accounts
- `SHOW ALL HISTORY`: view all user history
- `DB STATS`: show DB or local stats
- `OPEN DATABASE VIEW`: open table-style DB view
- `RESET PASSWORD`: set new password for user
- `ENABLE/DISABLE USER`: toggle user access
- `DELETE USER`: remove account and history

## 8. Data Stored

### Backend mode (SQLite)
- Users (hashed passwords)
- Login logs (time, IP, user-agent, success/fail)
- Team mode per user
- Scan history per user

### Local mode
- Users/history/team/session in browser `localStorage`
- First-time guide completion flag in browser `localStorage`

## 9. Security Notes

Implemented:
- bcrypt password hashing (backend mode)
- JWT auth
- role-based admin restrictions
- login/register rate limiting
- Helmet headers
- restricted CORS
- one-time admin DB-view tickets

Still recommended for production:
- HTTPS reverse proxy
- secret rotation strategy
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
