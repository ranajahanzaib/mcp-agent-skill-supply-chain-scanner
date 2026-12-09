# Current architecture

AgentGuard consists of a Rust local scanner (`agentguard-scanner-core`) and CLI, plus a Next.js dashboard. The CLI and browser each implement six deterministic text-pattern checks. They run independently: the CLI does not call the web app, and the web app does not call the CLI. The CLI also supports a local skill parser, policy evaluation, content lockfiles, and Ed25519 report envelopes.

## Local scan flow

1. Select a local directory in the browser or pass a path to the CLI.
2. Enumerate regular files with bounded depth; symbolic links are not followed.
3. Skip files above 2 MB; read remaining bytes without executing them.
4. Sort relative paths and hash path/contents with SHA-256 delimiters.
5. Apply deterministic text patterns and report file, line, and evidence excerpt.
6. Treat results as review signals. A high or critical finding returns a `deny` CLI decision; an empty result returns `review`.

The browser keeps scan data in page state and only stores an explicitly pinned digest in its own local storage. The CLI lockfile is an explicit SHA-256 snapshot pin; verification compares the current snapshot with that pin. The signing command signs the serialized scan report with an Ed25519 key, and independent verification checks against a caller-provided public key. There is no network API or persistent server store in this implementation.

## Deployment boundary

The current release provides local scanning only. It has no Cloudflare control plane or isolated execution plane. The dashboard is not a registry, and its browser pin is not an approval record.
