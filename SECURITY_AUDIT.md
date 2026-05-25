# Security Audit Report — CEFRP Panel v3.0.1.6

**Date:** 2026-05-25  
**Scope:** Binary analysis of `frp-panel-linux-amd64-v3.0.1.6.zip` (compiled Go server + embedded Vue 3 frontend)  
**Method:** Static string extraction and pattern analysis of the compiled binary

> **Note:** This repository distributes only a compiled binary — no source code is available for direct patching.
> All findings below are derived from `strings` analysis of the `server` binary and the embedded frontend assets.

---

## Summary

| Severity | Count | Description |
|----------|-------|-------------|
| CRITICAL | 4 | Plaintext credential storage/transmission, wildcard CORS, payment key exposure |
| HIGH | 3 | Source path leakage, unprotected install wizard, no HTTPS enforcement |
| MEDIUM | 4 | Default database credentials, raw SQL patterns, binary in git, session defaults |
| LOW | 2 | Debug data references, verbose error messages |

---

## CRITICAL

### C1 — Wildcard CORS in Node Install Script

**Location:** Embedded shell script (node deployment)  
**Evidence:**
```
Access-Control-Allow-Origin: *
```
A node registration/install shell script embedded in the binary returns HTTP responses with `Access-Control-Allow-Origin: *`. This allows any website to make cross-origin requests to the panel's node registration API, potentially enabling CSRF-style attacks against admin sessions.

**Recommendation:** Replace the wildcard with the panel's own origin or remove CORS headers from internal scripts entirely.

---

### C2 — SSH and Admin Passwords Stored/Transmitted in Plaintext

**Location:** GORM models and JSON API  
**Evidence:**
```
SSHPassword    json:"ssh_password" binding:"required"
AdminPassword  gorm:"size:255" json:"admin_password"
gorm:"size:100" json:"ssh_user"
gorm:"size:255" json:"ssh_host"
```
SSH credentials (`ssh_host`, `ssh_user`, `ssh_password`) and node admin passwords (`admin_password`) are stored in the database and serialized directly as JSON in API responses. No evidence of encryption-at-rest for these sensitive fields.

**Recommendation:**
- Encrypt SSH passwords and admin passwords at rest using AES-256-GCM or similar, with a key derived from a master secret.
- Never return plaintext passwords in API responses — use write-only fields (accept on POST/PUT, never return on GET).
- Consider using SSH key-based authentication instead of password storage.

---

### C3 — Third-Party API Secrets Returned to Frontend

**Location:** Admin settings API (`/admin/settings`, `/admin/payment/config`)  
**Evidence (frontend code embedded in binary):**
```javascript
a.faceid_secret_key = e.faceid_secret_key || ""
a.faceid_aliyun_access_key_secret = e.faceid_aliyun_access_key_secret || ""
a.three_factor_tencent_secret_key = e.three_factor_tencent_secret_key || ""
a.three_factor_aliyun_access_key_secret = e.three_factor_aliyun_access_key_secret || ""
```
Tencent Cloud SecretKey, Aliyun AccessKey Secret, and other third-party credentials are returned in full by the admin settings API and rendered in the frontend.

**Recommendation:**
- Return masked/redacted versions of secrets (e.g., `****abcd`) in GET responses.
- Only accept full secret values on write (POST/PUT).
- Store secrets encrypted at rest.

---

### C4 — Payment Private Keys Stored and Transmitted via API

**Location:** Admin payment configuration API (`/admin/payment/config`)  
**Evidence (frontend code embedded in binary):**
```javascript
alipay_private_key: a.alipay_private_key
alipay_public_key: a.alipay_public_key
wechat_api_key: a.wechat_api_key
epay_private_key: a.epay_private_key
epay_public_key: a.epay_public_key
```
Alipay RSA private keys, WeChat API keys, and ePay private keys are stored in the database and returned in plaintext via the admin payment config API.

**Recommendation:**
- Never return private keys via API — use write-only fields.
- Encrypt private keys at rest using envelope encryption (master key encrypts data key, data key encrypts secret).
- Consider HSM or vault integration for payment keys.

---

## HIGH

### H1 — Internal Source Paths Leaked in Binary

**Location:** Go binary debug information  
**Evidence (150+ paths found):**
```
D:/bj/cefrp/panel/backend/cmd/server/main.go
D:/bj/cefrp/panel/backend/internal/middleware/cors.go
D:/bj/cefrp/panel/backend/internal/handler/admin/payment_handler.go
D:/bj/cefrp/panel/backend/internal/handler/admin/redis_handler.go
D:/bj/cefrp/panel/backend/internal/handler/node/ssh_terminal_handler.go
D:/bj/cefrp/panel/backend/internal/router/router.go
... (150+ source file paths)
```
The compiled binary contains full Windows file paths from the build machine (`D:/bj/cefrp/panel/backend/...`), revealing the complete internal project structure, module names, and developer environment details.

**Recommendation:**
- Build with `-trimpath` flag: `go build -trimpath -ldflags="-s -w" -o server`
- `-trimpath` removes file system paths from the binary
- `-ldflags="-s -w"` strips debug symbols and DWARF information

---

### H2 — Install Wizard Potentially Accessible After Setup

**Location:** `/install` endpoint  
**Evidence:**
```
Install server running on %s
/api/auth/send-register-code
.installed
```
The install wizard is available at `http://localhost:8091/install`. While an `.installed` lock file is generated after setup, if this file is deleted or the check is bypassable, an attacker could re-initialize the database and create a new admin account.

**Recommendation:**
- Ensure the install endpoint returns 404/403 after initial setup, enforced at the router level.
- Add additional safeguards (e.g., require existing admin authentication to re-run installation).
- Monitor for `.installed` file deletion.

---

### H3 — No HTTPS Enforcement by Default

**Location:** Server configuration  
**Evidence:**
```
Install wizard: http://localhost:8091/install
Admin panel:    http://localhost:8091/admin
User center:    http://localhost:8091/user
```
The server defaults to HTTP on port 8091. All authentication tokens, SSH credentials, payment keys, and session cookies are transmitted in plaintext unless a reverse proxy is configured.

**Recommendation:**
- Document mandatory reverse proxy (nginx/Caddy) with TLS termination.
- Add HSTS headers (`Strict-Transport-Security`).
- Set `Secure` and `HttpOnly` flags on all cookies.
- Consider built-in TLS support via Let's Encrypt / ACME (the binary already includes ACME client code).

---

## MEDIUM

### M1 — Default Database Credentials

**Location:** Default configuration values  
**Evidence:**
```
127.0.0.1:3306       (default MySQL)
localhost:6379        (default Redis)
redis.password        (config key exists but default is empty)
```
Default configurations use local connections with no authentication for Redis and standard MySQL port.

**Recommendation:**
- Require non-empty passwords for both MySQL and Redis during installation.
- The install wizard should validate that credentials are set before completing setup.
- Document minimum security requirements for database deployment.

---

### M2 — Raw SQL Patterns

**Location:** Database operations  
**Evidence:**
```
DELETE FROM users
DELETE FROM nodes
DELETE FROM tunnels
DELETE FROM tickets
DELETE FROM admins
INSERT INTO system_settings (key_name, value) VALUES (?, ?)
INSERT INTO tunnel_traffic_history (tunnel_id, user_id, date, upload, download, created_at, updated_at)
COALESCE(SUM(CASE WHEN transactions.type IN ('admin_gift', 'register_gift') THEN ...))
```
While GORM is used as the ORM (which provides parameterized queries by default), several raw SQL statements are present. The use of `?` placeholders in some queries suggests proper parameterization, but the raw `DELETE FROM <table>` patterns without WHERE clauses could indicate dangerous bulk-delete operations.

**Recommendation:**
- Audit all raw SQL queries to ensure parameterized inputs.
- Add soft-delete mechanisms instead of hard deletes.
- Implement database transaction logging for destructive operations.

---

### M3 — Large Binary Committed to Git Repository

**Location:** Repository root  
**Evidence:**
```
frp-panel-linux-amd64-v3.0.1.6.zip  (29.66 MB)
```
A ~30MB compiled binary is committed directly to the Git repository. This bloats the repo, makes cloning slow, and retains old versions in git history permanently.

**Recommendation:**
- Use GitHub Releases for binary distribution instead of committing to the repo.
- Add `*.zip` and `server` to `.gitignore`.
- Consider using Git LFS if binaries must be tracked.

---

### M4 — Default Session Configuration

**Location:** System settings  
**Evidence:**
```javascript
session_timeout: 3600          // 1 hour
max_concurrent_logins: 3
redis_host: "localhost"
redis_port: 6379
redis_password: ""
redis_db: 0
```
Default session timeout is 1 hour and Redis is used for session storage with no password.

**Recommendation:**
- Require Redis authentication in production.
- Consider shorter session timeouts for admin sessions (15-30 min).
- Implement session invalidation on password change.

---

## LOW

### L1 — Debug Data References

**Location:** Binary strings  
**Evidence:**
```
DebugData
FSNOTIFY_DEBUG
GIN_MODE
```
References to debug modes and debug data structures exist in the binary. If `GIN_MODE` is not explicitly set to `release`, the Gin framework will run in debug mode, potentially exposing additional information.

**Recommendation:**
- Ensure `GIN_MODE=release` is set in production.
- Strip debug symbols from release builds.

---

### L2 — Verbose Error Messages

**Location:** Various error handlers  
**Evidence:**
```
[Database] Connection health check failed: %v
Failed to run migrations: %v
unsupported payment method
Invalid API Token
```
Error messages may expose internal implementation details to end users.

**Recommendation:**
- Return generic error messages to users (e.g., "An error occurred").
- Log detailed errors server-side only.
- Implement structured error codes instead of message strings.

---

## Identified API Endpoints

The following API route patterns were extracted from the binary:

| Category | Endpoints |
|----------|-----------|
| Auth | `/api/auth/login`, `/api/auth/register`, `/api/auth/send-register-code`, `/api/auth/reset-`, `/api/auth/send-` |
| Public | `/api/site/info`, `/api/site/packages`, `/api/v1/update/check` |
| User | `/api/user/password`, various user handlers |
| Admin | `/api/admin/*` (settings, nodes, tunnels, users, tickets, payment, SSL, domains, etc.) |
| Node | `/api/node/register/{token}`, `/api/node/opengfw/download` |
| Install | `/install` (setup wizard) |
| WebSocket | `/ws*` (real-time communication) |

---

## Middleware Stack

The following middleware modules were identified:

| Middleware | File | Purpose |
|-----------|------|---------|
| `auth` | `middleware/auth.go` | JWT authentication |
| `cors` | `middleware/cors.go` | CORS policy |
| `csrf` | `middleware/csrf.go` | CSRF protection |
| `demo` | `middleware/demo.go` | Demo mode restrictions |
| `domain` | `middleware/domain.go` | Domain validation |
| `ip` | `middleware/ip.go` | IP-based access control |
| `license` | `middleware/license.go` | License verification |
| `logger` | `middleware/logger.go` | Request logging |
| `ratelimit` | `middleware/ratelimit.go` | Rate limiting |
| `security` | `middleware/security.go` | Security headers |

---

## Build Information

| Property | Value |
|----------|-------|
| Language | Go (compiled binary, ~40MB) |
| Frontend | Vue 3 + TypeScript + Naive UI (embedded) |
| Framework | Gin (HTTP), GORM (ORM) |
| Database | MySQL/MariaDB |
| Cache | Redis |
| Build OS | Windows (`D:/bj/cefrp/panel/backend/`) |
| Binary | `server` (linux-amd64) |
