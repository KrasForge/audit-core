# Google Cloud audit workers

This Terraform module creates five isolated Spot workers for concurrent
`audit-core` runs. By default, each worker is an x86 `c3d-highcpu-4` VM with
4 vCPUs, 8 GB RAM, a 30 GB boot disk, and a separate 50 GB persistent audit
disk mounted at `/srv/audit-worker`.

It creates infrastructure only. It does not install audit-core, copy target
source, start an audit, or create LLM/API credentials.

After the pool is applied with `enable_iap_ssh = true` and remote Claude
authentication is configured, use the checked-in Claude Code command to deploy
a target and launch a full audit:

```text
/deploy-audit https://github.com/example/protocol
```

The equivalent terminal entrypoint invokes the same checked-in workflow through
Claude Code print mode, so the two deployment paths cannot drift:

```bash
audit-core deploy-audit https://github.com/example/protocol
```

The command deliberately does not apply or destroy this Terraform module. See
`.claude/commands/deploy-audit.md` for its allocation, staging, and failure
contract.

## Security and recovery defaults

- A custom VPC has no general ingress firewall rules.
- Each worker has a distinct service account with no project IAM roles.
- Project-wide SSH keys and legacy metadata endpoints are disabled.
- Shielded VM secure boot, vTPM, and integrity monitoring are enabled.
- Spot preemption stops rather than deletes each instance.
- Target checkouts and outputs belong under the separately managed data disk,
  not the auto-deleting boot disk.
- An ephemeral public IP supplies outbound package and repository access. It
  does not imply inbound access; the VPC's implied deny-ingress rule remains in
  force.

The data disk is a Terraform-managed resource. It survives a Spot stop, but
`terraform destroy` intentionally deletes it. Export all artifacts before
teardown.

## Prerequisites

- Terraform 1.6 or newer
- Google Cloud application-default credentials
- A billing-enabled project with quota for 20 Spot vCPUs
- Permission to enable the Compute Engine and IAM APIs and to create compute,
  network, disk, and service-account resources

Authenticate without placing credentials in this repository:

```bash
gcloud auth application-default login
```

## Plan and apply

```bash
cd infra/gcp-audit-workers
cp terraform.tfvars.example terraform.tfvars
# Set project_id and, if necessary, region and worker_zones.
terraform init
terraform validate
terraform plan -out=workers.tfplan
terraform apply workers.tfplan
```

After boot, every worker's persistent volume contains:

```text
/srv/audit-worker/
├── targets/
├── outputs/
├── cache/
├── logs/
├── READY
└── WORKER
```

Use one target checkout and one output directory per worker. A later deployment
layer can install the toolchain and run, for example:

```bash
audit-core run /srv/audit-worker/targets/target \
  --output-dir /srv/audit-worker/outputs/audit-output \
  --keep-going
```

## Optional operator access

Set `enable_iap_ssh = true` to add a TCP/22 rule whose only source is Google's
IAP forwarding range. Operators still need the appropriate OS Login and IAP IAM
roles. Terraform outputs the corresponding `gcloud compute ssh` commands.

## Preemption and restart

The termination action is `STOP`. A preempted worker and its disks remain in
the project without VM compute charges while stopped. Starting it again is an
operator/orchestrator action and depends on Spot capacity:

```bash
gcloud compute instances start INSTANCE --zone=ZONE
```

Because audit-core writes phase artifacts incrementally, keep all target and
output state on `/srv/audit-worker`. The application layer should detect an
incomplete phase and resume it after restart.

## Teardown

Export reports and other required artifacts first, then:

```bash
terraform destroy
```

Review the destroy plan carefully: it includes all five persistent audit disks.
