# OSINT-REDTEAM Faculty Presentation Notes

## 1. Project Summary
OSINT-REDTEAM is a web-based cybersecurity operations console designed for educational and defensive workflows.
It combines Blue Team monitoring/intelligence modules and Red Team safe-simulation modules in one platform.

## 2. Problem Statement
Security students and analysts often need many separate tools for OSINT, intel lookups, and reporting.
This project unifies those activities into one controlled platform with authentication, history tracking, and admin oversight.

## 3. System Architecture

### Frontend Layer
- Technology: HTML, CSS, JavaScript (vanilla)
- Location: PORTABLE folder
- Role:
  - renders UI modules
  - collects user inputs
  - calls backend APIs
  - displays scan results and risk signals

### Backend Layer
- Technology: Node.js + Express
- Location: backend folder
- Role:
  - user authentication and authorization
  - secure API routing
  - storing and reading history data
  - threat intel enrichment endpoints
  - admin data views and controls

### Database Layer
- Technology: PostgreSQL
- Role:
  - persistent user accounts
  - login logs
  - scan history with timestamps
  - analyst feedback records

## 4. How Backend Works (Flow)
1. User registers or logs in via API.
2. Backend validates credentials and issues JWT token.
3. Frontend sends token in protected API requests.
4. Backend verifies token and user role.
5. Requested action is executed (history write, intel query, admin view, etc.).
6. Data is read from/written to PostgreSQL tables.
7. Backend returns structured JSON to frontend for display.

## 5. Why This Language/Stack Was Chosen

### Why JavaScript + Node.js
- Same language for frontend and backend, reducing development complexity.
- Fast API development and rich package ecosystem.
- Suitable for real-time style dashboards and network-heavy integrations.

### Why Express
- Lightweight and flexible web framework.
- Easy middleware-based security architecture.
- Clean routing for modular API design.

### Why PostgreSQL
- Strong relational model for users, logs, and history data.
- Reliable persistence and indexing support.
- Good cloud deployment compatibility (Render and other providers).

## 6. Core Security Design
- Password hashing with bcrypt
- JWT authentication middleware
- Role-based admin authorization
- Rate limiting for auth and API routes
- Helmet security headers
- Restricted CORS policy
- Admin DB view protected with short-lived one-time ticket

## 7. New Intelligence Accuracy Features
- Multi-source IOC reputation scoring
- Passive DNS and infrastructure correlation
- Analyst feedback loop (true positive/false positive/unknown)
- Weighted risk scoring using combined evidence

## 8. Admin Monitoring Improvement
The admin DB view now supports user-centric investigation:
- shows users with last login time
- clicking a user shows actions after that last login
- shows recent login attempts for that specific user

This improves accountability and session-level activity tracking.

## 9. Deployment Model
- Source control: GitHub
- Hosting: Render web service
- Config: render.yaml
- Production environment variables managed in Render dashboard

## 10. Educational Outcomes
This project demonstrates:
- full-stack secure web development
- API design and authentication
- database schema design for auditability
- cybersecurity workflow integration
- practical DevOps deployment pipeline

## 11. Future Scope
- Add API-key based premium threat intel providers
- Add alerting/notification workflows
- Add downloadable structured audit reports
- Add more granular role-based access control
