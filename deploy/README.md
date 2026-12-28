# ECS deployment (Ubuntu, GitHub Actions + SSH)

The full application runs in two containers with a persistent SQLite/upload volume.
The only published application port defaults to **127.0.0.1:18080** on ECS.
Use an encrypted SSH local tunnel with your normal SSH login; there is no public
HTTP endpoint or self-signed TLS certificate to trust. Application accounts
are required for all capture operations. Use a current browser on localhost for
the SSH tunnel (Secure session cookies); other deployments must use trusted HTTPS.
Do not expose the port to the Internet. For phone/public access, configure an
authenticated VPN or a trusted HTTPS reverse proxy separately.

## 1. Inspect the existing host (as the normal SSH administrator)

```bash
cat /etc/os-release
uname -m
free -h
df -h / /var/lib/docker
docker version
docker compose version
sudo ss -lntp
```

The workflow builds Linux amd64 images. Use an amd64 host; ARM hosts need a
matching build. The deployment script requires Docker Engine 28+ and Compose v2
with the `up --wait` option. If missing, use the official Ubuntu installation guide:
https://docs.docker.com/engine/install/ubuntu/
Do not replace an existing Docker installation blindly. Check that port 18080
is free and keep its security-group rule closed; keep your existing 22/SSH rules
as narrow as practicable. GitHub-hosted runners need SSH reachability; if your
policy forbids that, use a trusted runner with private connectivity instead of
opening SSH broadly.

## 2. Create a dedicated CI key locally

On Windows PowerShell, Linux or WSL:

```
ssh-keygen -t ed25519 -f pcap-ecs-deploy -C "pcap-analyzer-ci"
```

Use a unique CI key and no passphrase only for unattended deployment. Protect
the private key and never paste it into chat, commit it, or transfer it to ECS.
Copy only `pcap-ecs-deploy.pub` to ECS with your existing admin account.
Use the host's existing trusted SSH access; authenticate in your terminal.

On ECS, clone and inspect the reviewed repository:
```bash
git clone https://github.com/kongbowoo/pcap-analyzer.git
cd pcap-analyzer
sudo bash deploy/bootstrap.sh "$HOME/pcap-ecs-deploy.pub"
```

The bootstrap creates the dedicated `pcapdeploy` account, installs root-owned
Compose and scripts, and restricts the key to `deploy <commit SHA>` only (no
interactive shell, agent forwarding, or TCP forwarding). It grants this single
deployment script necessary Docker access, not general sudo. **Trust boundary:**
a party able to modify the workflow or send arbitrary images using this key can
deploy code on the host; protect the main branch, environment, and key.
Rerunning bootstrap replaces the CI authorized key and root-owned deployment config.
It does not install Docker, alter firewall rules, or start the app.

From an already trusted ECS console/session, get the host key:
```bash
sudo cat /etc/ssh/ssh_host_ed25519_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```
Construct the known_hosts record as `HOST ssh-ed25519 BASE64...` on port 22
(or `[HOST]:PORT ssh-ed25519 BASE64...` for a nonstandard port).
Never rely only on an unauthenticated ssh-keyscan result.

## 3. Configure GitHub

In repository Settings → Environments, create `ecs-production`, restrict
deployment to main, and configure approval if available. Add environment secrets:

| Name | Value |
|---|---|
| ECS_HOST | ECS public IP or SSH hostname |
| ECS_SSH_PORT | SSH port, usually 22 (optional) |
| ECS_SSH_PRIVATE_KEY | Dedicated CI private key, including header/footer |
| ECS_SSH_KNOWN_HOSTS | Trusted host-key record from step 2 |

In Settings → Secrets and variables → Actions → Variables, create repository
variable `ECS_DEPLOY_ENABLED` = `true` only when ready. Until then the workflow
builds and tests images but skips all SSH deployment.

Run Actions → Container build and ECS deployment → Run workflow, main branch.
Subsequent main pushes build versioned images and run a real synthetic capture
upload in Chromium. A successful container test is required before deployment.
The workflow streams a compressed archive over SSH, so ECS need not fetch
images from Docker Hub/GHCR. Check the job conclusion and deployment output.
Public CI logs and artifacts contain synthetic data only.

## 4. Access the service

From your own PC with the normal SSH account (not the restricted CI account):

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:18080 YOUR_ADMIN_USER@YOUR_ECS_IP
```

Keep the SSH session running. Open http://127.0.0.1:18080 and upload only captures
you are authorized to analyze. The browser-to-local-SSH path is carried over
encrypted SSH; don't open TCP 18080 in the cloud security group. Change the
local port if it is occupied, keeping the remote port unchanged.

On ECS, check status without accessing private capture data:
```bash
sudo bash -c 'cd /opt/pcap-analyzer && PCAP_RELEASE=$(cat active-release) docker compose --project-name pcap-analyzer --env-file server.env -f compose.yml ps'
curl -fsS http://127.0.0.1:18080/api/health
```

## Persistence, maintenance and rollback

The named volume `pcap-analyzer_analysis-data` persists captures and SQLite.
Do not use `docker compose down -v` on ECS or prune the data volume. CI runs in
a fresh runner with synthetic data, so volume deletion there is intentional.
The server keeps the last healthy release in `active-release`. It attempts to
restore that image pair when a new release fails health checks. Initial failure
stops only the app containers. Keep old images until validation is complete.
Application/database migrations can make rollback incompatible; back up the
data volume with the app stopped before migrations. This is single-instance
deployment with a brief update interruption, not high availability. Limit disk
growth, review server logs privately, and monitor CPU, RAM and free disk.


## Multi-user authentication rollout

The application uses self-registration by username, a 12-character minimum
password, PBKDF2-HMAC-SHA256 with 600,000 iterations and unique salts, and opaque
24-hour Secure/HttpOnly/SameSite=Strict session cookies. Password changes require
the previous password and revoke every session for that account. Account/session
metadata persists in /data/accounts.db (back up the database using SQLite's
online backup API or while the backend is stopped). Capture data remains in
/data/analyzer.db and /data/uploads with an owner ID on every new task. Existing
tasks with an empty owner ID remain stored but hidden from all registered users;
only an authorized operator may assign them after verifying ownership. Never
automatically give existing tasks to the first account that registers.

**Important for an existing HTTPS reverse proxy:** Deploy and verify the new
application *while retaining the original proxy Basic authentication*. Do not
remove that gate until the new application's unauthenticated task API returns
401 and authenticated cross-account tests pass. Plan a fail-closed migration:
install the independent proxy guard below before allowing public registration.
Do not expose port 18080 or the backend container.

On the HTTPS ingress (not the frontend container), confirm its Nginx build
supports the auth_request module and preserve Host including the public port.
In an authenticated maintenance window, configure a private subrequest to
the application session endpoint and apply the guard to **all** task requests.
If the old backend is restored, its missing session endpoint causes the guard
to fail closed rather than expose old capture data. An example inside the
existing HTTPS server block (retain TLS, rate limits and other settings):

```nginx
location = /_pcap_session_check {
    internal;
    proxy_pass http://127.0.0.1:18080/api/auth/me;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
}
location ~ ^/api/tasks(?:/|$) {
    auth_request /_pcap_session_check;
    proxy_pass http://127.0.0.1:18080;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_read_timeout 120s;
}
location ^~ /api/auth/ {
    proxy_pass http://127.0.0.1:18080;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
}
location = /api/health { proxy_pass http://127.0.0.1:18080; }
location /api/ { return 404; }
```

This is a template, not a complete replacement for the live ingress config.
The existing server-level Basic authentication must remain in place through
testing; remove it only after confirming the session guard and the new
application in the running deployment. Preserve HTTPS certificate/renewal,
request size limits, security headers, and the independent port. Apply
per-client rate limiting to public register/login endpoints and monitor disk
usage; self-registration increases resource consumption and is not intended
as an unlimited anonymous public analysis service. On rollback to a version
without application accounts, first restore the original proxy Basic gate.
Confirm the existing unrelated services remain unchanged.

Verification: register two fresh users, verify a real upload and report as the
first, confirm the second receives 404 for every first-user task endpoint,
change the first user's password, verify old credentials and sessions fail,
and verify the new password still accesses only the first user's capture.
