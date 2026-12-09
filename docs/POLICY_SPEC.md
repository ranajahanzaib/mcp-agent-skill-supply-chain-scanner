# Local policy format

Policies use the `agentguard.policy.v1` schema and can be written as JSON or YAML. Unknown fields and unsupported severity names are rejected. Policy digests are SHA-256 over the policy's deterministic JSON serialization.

```yaml
schema_version: agentguard.policy.v1
name: AgentGuard Balanced
version: 1
description: Block high and critical signals and fail closed on incomplete coverage.
deny_severities: [critical, high]
require_complete_coverage: true
allow_clean_artifacts: false
```

Evaluation uses deny-overrides. A finding at a denied severity, missing scan files, or incomplete traversal coverage blocks the artifact. Clean artifacts also block by default until an operator explicitly selects `allow_clean_artifacts: true`; an allow decision still applies only to the scanned digest and recorded coverage. The local schema supports severity thresholds and scan-coverage requirements; it does not support scoped allow decisions, expiry, policy signatures, capabilities, publisher identity, or exceptions. A local `ALLOW` result is a policy result, not a universal safety claim or registry-issued approval.

Commands:

```sh
agentguard policy list
agentguard policy validate policies/default.json
agentguard policy evaluate ./skill-folder --policy policies/default.json
```
