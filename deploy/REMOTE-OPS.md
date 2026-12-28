# ChatGPT-assisted ECS operations (read-only first phase)

This is a separate SSH identity from deployment. The pcapops key can run only
three read-only diagnostics: status, health, and resources. It has no
interactive shell, port forwarding, arbitrary command execution, log access,
or deployment permission.

## 1. Generate a dedicated key on your own computer

PowerShell, Linux, or WSL:

    ssh-keygen -t ed25519 -f pcap-ops -C "pcap-analyzer-readonly-ops"

Use a unique key. Never paste the private key into chat or commit it. Only the
public key (pcap-ops.pub) is installed on ECS.

## 2. Install the restricted account on ECS

Connect to ECS using your existing administrator SSH account. From a trusted
checkout of this repository, run:

    sudo bash deploy/bootstrap-ops.sh /path/to/pcap-ops.pub

This installs root-owned allowlist scripts and a dedicated pcapops account.
It does not change application containers, security groups, firewall rules,
or public ports. Review the script before running it.

## 3. Configure GitHub Environment secrets

In kongbowoo/pcap-analyzer → Settings → Environments → ecs-production,
add ECS_OPS_PRIVATE_KEY containing the private pcap-ops key.

Reuse the existing ECS_HOST, ECS_SSH_KNOWN_HOSTS, and ECS_SSH_PORT secrets if
they exist. Do not reuse the deployment private key.

## 4. Run a diagnostic

Open Actions → ECS read-only operations → Run workflow and select status,
health, or resources. The result appears in the workflow log. Only bounded
diagnostic output is returned; application logs and PCAP data are excluded.

The workflow is manually triggered only. The existing deploy-ecs.yml remains
the separate deployment path and stays gated by ECS_DEPLOY_ENABLED=true.

## ChatGPT integration boundary

The GitHub connection can inspect repository files and workflow results, but
it does not provide a raw SSH terminal or workflow-dispatch action here.
Therefore ChatGPT cannot independently open an SSH session or start this
workflow in this environment. A user must run the diagnostic workflow in
GitHub Actions; ChatGPT can then interpret its output. Direct in-chat
execution requires an explicitly connected authenticated operations
connector with the same allowlist and audit controls.
