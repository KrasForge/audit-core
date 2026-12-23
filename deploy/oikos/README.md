# audit-core in Oikos (wave 11)

Oikos owns the cluster. These files are written here, tested here, and copied there by a pull request;
nothing in this repository applies them.

1. Copy `apps/audit-core/` and `policies/cilium/audit-core/` to the same paths in Oikos.
2. In `clusters/prod/argocd-root/apps.yaml`, repeat the `app-logos` entry as `app-audit-core`, with
   `path: apps/audit-core`, `namespace: audit-core` and `sync-wave: '11'`. In `projects.yaml`, add the
   namespace `audit-core`.
3. Let the callers out: allow port 8350 to namespace `audit-core` in the egress of
   `policies/cilium/techne` and `policies/cilium/modulo`.
4. In OpenBao, set `AUDIT_CORE_MCP_TOKEN_TECHNE` and `AUDIT_CORE_MCP_TOKEN_MODULO` under `apis/audit-core`.
5. In `tests/cluster/network.sh`, add `audit-core` to the namespaces that must not reach the internet.
   This is the acceptance test of OIKOS-019, and only a cluster can run it.
6. In `policies/kyverno/policies/`, add `audit-core` to the namespaces of `disallow-privileged`,
   `require-image-digest`, `require-user-namespaces`, `restrict-image-registries` and `verify-images`, and to
   `policies/kyverno/tests/values.yaml`. These policies skip a namespace they do not name: without this step
   nothing checks the pod or the image's signature.
7. Merge after the first signed image exists. Until then the digest is a placeholder and admission refuses it.

A caller sends a target with `PUT /targets/<name>`, as `application/x-git-bundle` (keeps the history,
which `pr-diff` needs) or `application/x-tar` (for dependencies that are not in git), and gets the path to
pass as `repo`. Calls run one after another.
