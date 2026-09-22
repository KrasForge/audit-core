---
description: Deploy a new target to an available GCP audit worker and launch the full audit-core Claude pipeline
argument-hint: <github-repo-url> [competition-url] [--ref git-ref] [--worker worker-01]
---

Deploy one new audit engagement to the Terraform-managed Google Cloud worker
pool under `infra/gcp-audit-workers`, then launch the full `/audit` workflow in
headless Claude Code on that worker.

**Arguments:** `$ARGUMENTS`

The first argument must be a cloneable Git repository URL. A bounty/competition
URL, immutable Git ref, and explicit worker are optional. If the repository URL
is missing, ask for it before doing anything. Reject credential-bearing URLs;
never put a token, password, API key, or signed URL in a command, process list,
Terraform value, log, or deployment record.

This command deploys to an **existing worker pool**. Invoking it authorises
starting one stopped worker and launching one audit job, but does not authorise
creating, resizing, or destroying infrastructure. Never run `terraform apply`
or `terraform destroy` from this command. If the pool does not exist, stop and
give the operator the plan/apply instructions from
`infra/gcp-audit-workers/README.md`.

## Meaning of "full audit"

A successful deployment runs this repository's `/audit` command through Claude
Code, covering the agent-driven p0-p9 workflow and its specialist delegation.
`audit-core run` is only the automated p0-p3 sweep. Never substitute it and
report that a full audit was launched. If Claude Code or its non-interactive
authentication is not configured on the worker, leave the target safely staged,
report `blocked: remote Claude authentication`, and provide the exact remote
path needed to finish setup.

## Deploy

1. **Pre-flight locally.** Require `gcloud` and `terraform`. Confirm Google
   authentication without printing credentials. Read, do not change, the pool
   with `terraform -chdir=infra/gcp-audit-workers output -json`. Confirm
   the active gcloud project matches the Terraform project and that IAP SSH is
   enabled. Do not guess a project, zone, instance name, or Terraform workspace.

2. **Resolve an idle worker.** If `--worker` was supplied, require that exact
   Terraform output key. Otherwise inspect the five outputs in lexical order.
   Start a `TERMINATED` Spot instance when needed, wait for IAP SSH and
   `/srv/audit-worker/READY`, and select the first worker with neither a live
   Claude audit process nor `/srv/audit-worker/ACTIVE_AUDIT`. A stopped worker
   with an active marker is interrupted, not idle. Do not overwrite or delete a
   previous job to make space.

3. **Reserve atomically.** Form a safe job ID from the repository name plus UTC
   timestamp; it may contain only lowercase ASCII letters, digits, and hyphens.
   Atomically create `/srv/audit-worker/ACTIVE_AUDIT` using no-clobber semantics.
   If another deployment wins the reservation, try the next worker. Record only
   non-secret metadata: job ID, worker, repository host/path, requested ref,
   deployment time, and status.

4. **Create the durable workspace.** Everything must live below
   `/srv/audit-worker/jobs/<job-id>/` on the persistent disk:

   ```text
   jobs/<job-id>/
   ├── driver/       # pinned audit-core checkout; Claude starts here
   ├── target/       # immutable target checkout
   ├── logs/
   └── deployment.json
   ```

   Clone audit-core into `driver/` from this checkout's configured Git remote at
   the current commit. Require that commit to exist on the remote; do not upload
   the local working tree, `.env`, Claude credentials, Terraform state, or other
   uncommitted files. Clone the target recursively into `target/`, resolve the
   requested ref (or remote default branch) to a commit, detach at that commit,
   and record the SHA. For a private target, use only a credential helper already
   configured on the worker with read-only, repository-scoped credentials.

5. **Bootstrap without secrets.** From `driver/`, create or reuse a worker-local
   Python virtual environment and install audit-core editable. Run the toolchain
   report/install/re-verify loop expected by `/audit`. Ensure `node`, Claude Code,
   and the audit-core MCP server are available. Never copy local Claude OAuth
   files or a local `.env`; remote authentication must come from the worker's
   existing secret manager, workload identity, Vertex AI configuration, or
   administrator-managed Claude setup outside the repository.

6. **Launch headlessly.** Start Claude from `driver/` in a persistent background
   service so disconnecting IAP does not kill it. Use Claude Code print mode with
   streaming JSON and verbose logging, directing stdout/stderr to
   `jobs/<job-id>/logs/claude.jsonl`. The prompt is:

   - `/audit ../target` for a repository-only engagement;
   - `/audit <competition-url> ../target` when a competition URL was provided.

   Rely on the checked-in `.claude/settings.json` permissions. Never use
   `--dangerously-skip-permissions`. The service wrapper must update
   `deployment.json` with the exit code and completion time and remove
   `ACTIVE_AUDIT` only when the Claude process exits. A preemption leaves the
   marker in place so a later invocation recognises the job as interrupted.

7. **Verify launch.** Wait long enough to confirm the service remains active and
   the JSONL log contains a Claude session initialisation event. An SSH command
   returning successfully is not proof that the audit started. If launch fails,
   record `failed`, release the reservation only after confirming no audit
   process remains, and retain logs and source for diagnosis.

## Report

Return a compact deployment receipt:

- job ID, worker instance, and zone;
- target URL without credentials and resolved commit SHA;
- audit-core commit SHA;
- `running`, `staged/blocked`, or `failed` status;
- durable workspace, audit-output, and log paths;
- an IAP command for checking status; and
- whether this worker had to be restarted after Spot preemption.

Do not claim findings, severity, or completion during deployment. Those belong
to the remote `/audit` run and its final artifacts.
