#!/usr/bin/env bash
# The built image, as the cluster runs it: no network, no root, nothing writable but the workspace and /tmp.
#   deploy/oci/offline.sh IMAGE
set -euo pipefail
image=${1:?usage: offline.sh IMAGE}
closed=(--rm --network=none --read-only --cap-drop ALL --security-opt no-new-privileges
  --tmpfs /tmp:exec,mode=1777 --tmpfs /workspace:exec,uid=1000,gid=1000)
# The sandbox needs a user namespace and an unmasked /proc, which Docker's defaults refuse. In the cluster the pod
# has a user namespace of its own and the seccomp profile oikos-bwrap.json instead.
nested=(--security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined)

docker run "${closed[@]}" "${nested[@]}" "$image" audit-core runner-doctor

# Without a working sandbox the runner must say so and must not run the target's code.
if docker run "${closed[@]}" "$image" sh -c 'audit-core runner-doctor --online' >/tmp/audit-core-closed.$$ 2>&1; then
  if ! grep -q '^ok   sandbox' /tmp/audit-core-closed.$$; then echo "ready without a sandbox"; exit 1; fi
fi
rm -f /tmp/audit-core-closed.$$
echo "$image audits offline"
