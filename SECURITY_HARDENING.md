# Security Hardening Guide — CEFRP Panel

This guide provides actionable steps to secure a CEFRP Panel deployment. These mitigations address the findings in `SECURITY_AUDIT.md`.

---

## 1. Mandatory: Reverse Proxy with TLS

Never expose the panel directly on port 8091. Always place it behind a reverse proxy with TLS.

### Nginx Example

```nginx
server {
    listen 443 ssl http2;
    server_name panel.example.com;

    ssl_certificate     /etc/ssl/certs/panel.crt;
    ssl_certificate_key /etc/ssl/private/panel.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;

    # Security headers
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' wss:" always;

    # Restrict CORS at proxy level (override wildcard from backend)
    add_header Access-Control-Allow-Origin "https://panel.example.com" always;

    # Block install wizard after setup
    location /install {
        return 404;
    }

    # Proxy to panel
    location / {
        proxy_pass http://127.0.0.1:8091;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # WebSocket support
    location /ws {
        proxy_pass http://127.0.0.1:8091;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

# Redirect HTTP to HTTPS
server {
    listen 80;
    server_name panel.example.com;
    return 301 https://$host$request_uri;
}
```

### Caddy Example (Auto-TLS)

```
panel.example.com {
    reverse_proxy localhost:8091

    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "SAMEORIGIN"
        Access-Control-Allow-Origin "https://panel.example.com"
    }

    @install path /install*
    respond @install 404

    @websocket {
        header Connection *Upgrade*
        header Upgrade websocket
    }
    reverse_proxy @websocket localhost:8091
}
```

---

## 2. Mandatory: Database Security

### MySQL/MariaDB

```sql
-- Create a dedicated user with minimal privileges
CREATE USER 'cefrp'@'127.0.0.1' IDENTIFIED BY '<STRONG_RANDOM_PASSWORD>';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP
    ON cefrp_panel.* TO 'cefrp'@'127.0.0.1';
FLUSH PRIVILEGES;

-- Disable remote root access
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');
FLUSH PRIVILEGES;
```

- Use a strong, random password (32+ characters)
- Bind MySQL to `127.0.0.1` only (`bind-address = 127.0.0.1`)
- Enable audit logging if available

### Redis

```conf
# /etc/redis/redis.conf
bind 127.0.0.1
requirepass <STRONG_RANDOM_PASSWORD>
rename-command FLUSHDB ""
rename-command FLUSHALL ""
rename-command DEBUG ""
rename-command CONFIG ""
```

Update the panel's `config.yaml` to include the Redis password.

---

## 3. Mandatory: Environment Configuration

### Set Gin to Release Mode

```bash
export GIN_MODE=release
```

Add this to your systemd service file or startup script to prevent debug information exposure.

### Systemd Service File

```ini
[Unit]
Description=CEFRP Panel
After=network.target mysql.service redis.service

[Service]
Type=simple
User=cefrp
Group=cefrp
WorkingDirectory=/opt/cefrp
ExecStart=/opt/cefrp/server
Restart=on-failure
RestartSec=5
Environment=GIN_MODE=release

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/cefrp
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
```

---

## 4. Recommended: Firewall Rules

```bash
# Allow only necessary ports
sudo ufw default deny incoming
sudo ufw default allow outgoing

# SSH (restrict to your IP)
sudo ufw allow from YOUR_IP to any port 22

# HTTPS only (via reverse proxy)
sudo ufw allow 443/tcp

# Block direct access to panel port
sudo ufw deny 8091

# Allow FRP ports (adjust range as needed)
sudo ufw allow 7000:7500/tcp
sudo ufw allow 7000:7500/udp

sudo ufw enable
```

---

## 5. Recommended: Post-Install Lockdown

After completing the installation wizard:

1. **Verify the `.installed` file exists** in the panel's working directory
2. **Block `/install` at the reverse proxy level** (see nginx/caddy configs above)
3. **Change default admin credentials** immediately
4. **Set a strong JWT secret** in `config.yaml` — use at least 64 random characters:
   ```bash
   openssl rand -hex 32
   ```
5. **Rotate all API keys** configured during installation

---

## 6. Recommended: Monitoring

### Log Monitoring

- Monitor panel logs for failed login attempts
- Set up alerts for multiple failed SSH connection attempts to nodes
- Watch for unexpected install wizard access attempts

### File Integrity

```bash
# Generate checksum of the binary
sha256sum /opt/cefrp/server > /opt/cefrp/server.sha256

# Periodic check (add to crontab)
sha256sum -c /opt/cefrp/server.sha256 || echo "ALERT: Binary modified!"
```

### Health Checks

- Monitor the panel's admin health endpoint
- Set up uptime monitoring for the HTTPS endpoint
- Monitor Redis and MySQL connection health

---

## 7. Build Recommendations (for maintainers)

If you have access to the source code, apply these build-time fixes:

```bash
# Strip paths and debug symbols
go build -trimpath -ldflags="-s -w" -o server ./cmd/server/

# Use GitHub Releases instead of committing binaries
# Add to .gitignore:
# *.zip
# server
```

### Code-Level Fixes (Priority Order)

1. **Encrypt sensitive fields at rest** — SSH passwords, admin passwords, payment private keys
2. **Mask secrets in API responses** — Never return full secret values on GET requests
3. **Replace wildcard CORS** — Use explicit origin allowlist
4. **Add HTTPS support** — Built-in TLS with ACME/Let's Encrypt
5. **Lock install wizard** — Return 403 at router level when `.installed` exists
6. **Parameterize all SQL** — Audit raw SQL queries for injection risks

---

## Security Checklist

- [ ] Reverse proxy with TLS configured
- [ ] HTTP → HTTPS redirect enabled
- [ ] Security headers added (HSTS, CSP, X-Frame-Options, etc.)
- [ ] CORS restricted to panel's own origin
- [ ] `/install` blocked after setup
- [ ] MySQL bound to localhost with strong password
- [ ] Redis bound to localhost with authentication
- [ ] `GIN_MODE=release` set
- [ ] Panel running as non-root user
- [ ] Firewall blocking direct port 8091 access
- [ ] JWT secret is strong and unique (64+ chars)
- [ ] Default admin password changed
- [ ] File integrity monitoring in place
- [ ] Log monitoring configured
- [ ] Binary checksum verified
