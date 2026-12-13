# SecureCode AI

**Detect Vulnerabilities. Understand Risks. Fix Code. Build Secure Software.**

SecureCode AI is a full-stack cybersecurity platform for Static Application Security Testing (SAST), secret detection, vulnerability explanation, AI-assisted secure code remediation, fix validation, and PDF/JSON security reporting.

---

## Features

- **Real Security Scanning Engines**:
  - **Semgrep CLI (`1.189.0`)** for SAST vulnerability detection (SQL Injection, XSS, Command Injection, Path Traversal, Insecure Deserialization, Weak Cryptography, Insecure TLS, C/C++ memory issues, Dockerfile/Kubernetes misconfigurations).
  - **Gitleaks CLI (`8.30.1`)** for exposed secrets (API keys, GitHub tokens, AWS keys, JWT secrets, private keys, database passwords) with automatic secret masking.
- **Isolated Scanner Microservice**:
  - FastAPI service running scans inside disposable temporary workspaces with path-traversal rejection, ZIP bomb detection, binary file rejection, resource limits, and non-executing static analysis.
- **Multi-Language Detection & Honest Coverage**:
  - Automatic extension + content-based detection across 26 programming languages and 9 configuration/markup formats (Python, JS/TS, JSX/TSX, PHP, Java, C/C++, C#, Go, Ruby, Rust, Kotlin, Swift, Dart, SQL, Bash, PowerShell, Lua, R, Scala, Elixir, Clojure, Apex, Solidity, HTML, CSS, JSON, XML, YAML, GraphQL, Dockerfile, Terraform, Kubernetes).
  - Explicitly communicates actual Semgrep SAST vs. deterministic config vs. Gitleaks-only coverage.
- **Interactive Remediation & Validation**:
  - 5-part beginner-friendly + technical explanations for every finding.
  - Side-by-side / unified code comparison, Copy Fixed Code, Download Fixed File, and Download Project ZIP.
  - Explicit approval workflow before modifying code, original-version preservation, one-click Rollback, and automated syntax checks + Semgrep/Gitleaks re-scan validation.
- **Authentication, Ownership & Admin Console**:
  - Registration with password strength policy, Login with Remember Me, Forgot/Reset Password, JWT HTTP-only cookie + Bearer auth, and role separation (`user` / `admin`).
  - Administrators can monitor scanner health, inspect operational logs, manage allowlisted Semgrep rulesets, and manage user accounts.
- **Audit-Ready Reporting**:
  - Branded PDF and structured JSON security reports with masked evidence only.

---

## Technology Stack

- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Lucide React, React Router, Recharts
- **Backend**: Node.js, Express.js, TypeScript, Zod, Multer, AdmZip, PDFKit, bcryptjs, jsonwebtoken
- **Database**: PostgreSQL (`pg` for external PostgreSQL/Supabase, `@electric-sql/pglite` for zero-config embedded PostgreSQL)
- **Scanner Service**: Python 3.11, FastAPI, Uvicorn, Semgrep CLI, Gitleaks CLI
- **Containers**: Docker & Docker Compose with non-root user, `cap_drop: ALL`, `no-new-privileges`, memory/PID limits, and internal network isolation

---

## Prerequisites

- **Node.js** `22.x` LTS (or `>= 20`)
- **Python** `3.11` (for Semgrep & FastAPI scanner service)
- **Semgrep CLI** (`semgrep==1.189.0`)
- **Gitleaks CLI** (`v8.30.1`)
- **PostgreSQL 16** / **Supabase** (optional for local dev thanks to embedded PGlite PostgreSQL; recommended for production)
- **Docker & Docker Compose** (for containerized isolated deployment)

---

## Installation & Setup

### 1. Environment Variables

Copy `.env.example` to `.env` at the repository root and replace placeholder secrets:

```bash
cp .env.example .env
```

Key variables:
- `DATABASE_URL`: `pglite://./data/pgdata` for local embedded PostgreSQL, or `postgresql://user:pass@host:5432/securecode_ai` for PostgreSQL / Supabase.
- `JWT_SECRET`: Strong random signing secret (server-only).
- `SCANNER_SERVICE_URL`: URL of the isolated scanner service (default `http://127.0.0.1:8001`).
- `SCANNER_SERVICE_API_KEY`: Shared internal API key between backend and scanner service.
- `ADMIN_BOOTSTRAP_EMAIL` / `ADMIN_BOOTSTRAP_PASSWORD`: Initial admin account seeded once if no admin exists.

### 2. Scanner Service Setup (Semgrep + Gitleaks)

```bash
cd scanner-service
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
semgrep --version
gitleaks version
```

Start the scanner service:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

### 3. Backend Setup

```bash
cd backend
npm install
npm run dev
```

### 4. Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

---

## Docker Compose Deployment (Isolated Production Architecture)

```bash
docker compose up --build -d
```

Isolation controls configured in `docker-compose.yml`:
- `scanner-service` runs as non-root user `10001:10001`
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`
- `read_only: true` with `20m` `tmpfs` for disposable scan workspaces
- `mem_limit: 512m`, `pids_limit: 64`, `cpus: "1.0"`
- `scanner_internal` Docker network (`internal: true`) blocks internet egress from the scanner service during scans.

---

## REST API Endpoints

### Authentication (`/api/v1/auth`)
- `POST /register` — Create user account
- `POST /login` — Sign in (`rememberMe` supported)
- `POST /logout` — Clear session
- `GET /me` — Current user profile
- `PATCH /profile` — Update name/email
- `POST /change-password` — Change password
- `POST /forgot-password` — Request reset token
- `POST /reset-password` — Reset password with token

### Scans, Remediation & Reports (`/api/v1/scans`)
- `POST /` — Upload single/multiple files or ZIP archive and execute Semgrep/Gitleaks
- `GET /` — Paginated, searchable user scan history
- `GET /:id` — Scan details, findings, and file snapshots
- `POST /:id/findings/:findingId/apply-fix` — Apply explicitly approved fix + run syntax & security re-scan validation
- `POST /:id/findings/:findingId/rollback` — Restore original uploaded code
- `GET /:id/files/:fileId/download` — Download patched file
- `GET /:id/download-project` — Download remediated project ZIP
- `GET /:id/report/json` — Download JSON security report
- `GET /:id/report/pdf` — Download PDF security report
- `DELETE /:id` — Delete user scan

### Dashboard, Health & Admin (`/api/v1`)
- `GET /dashboard/stats` — Real DB metrics and charts for current user
- `GET /health` (`?deep=true`) — Live backend, database, Semgrep, and Gitleaks health
- `GET /admin/overview` — Admin telemetry, operational logs, settings, and users
- `PUT /admin/settings` — Update allowlisted Semgrep rulesets and limits
- `PATCH /admin/users/:userId` — Enable/disable/update user roles

### Isolated Scanner Service (`:8001/api/v1`)
- `GET /health` (`?deep=true`) — Verify Semgrep and Gitleaks binaries + live canary self-test
- `POST /scan` — Protected by `X-Scanner-API-Key`; scans files in disposable workspace and masks secrets

---

## Running Integration Tests

Ensure the scanner service is running (or run the full test script which starts/verifies against it):

```bash
cd backend
npm test
```

---

## Known Limitations

- Semgrep AST coverage varies by language; languages marked `partial`, `config_only`, or `secrets_only` in the UI receive pattern/config checks and Gitleaks secret detection rather than full semantic taint analysis.
- Complex multi-file logic flaws (e.g., authorization checks across middleware layers) require manual architectural review when automated remediation marks a finding as `Manual Review Required`.
- Automated syntax verification currently executes local parsers for Python (`py_compile`), JavaScript (`node --check`), and JSON; other languages rely on Semgrep/Gitleaks re-scan verification.
