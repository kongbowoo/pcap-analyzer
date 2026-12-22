# ECS deployment (Ubuntu, GitHub Actions + SSH)

The full application runs in two containers with a persistent SQLite/upload volume.
The only published application port defaults to **127.0.0.1:18080** on ECS.
Use an encrypted SSH local tunnel with your normal SSH login; there is no public
HTTP endpoint, no self-signed TLS certificate to trust, and no application-layer
login in this private mode. Other sufficiently privileged local users can access it.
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
