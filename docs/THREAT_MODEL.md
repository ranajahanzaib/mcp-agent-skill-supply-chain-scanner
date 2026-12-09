# Threat model (current implementation)

## Assets

Local artifact bytes, the reported content fingerprint, evidence locations, and the integrity of a user's manual decision.

## Untrusted inputs

Every selected file and path, filename, Markdown or code content, and CLI path. Inputs may be malformed, oversized, adversarially named, or crafted to trigger false positives and false negatives.

## Current controls

- Scanned content is never executed and is not uploaded by the browser interface.
- The Rust walker does not follow symlinks and caps traversal depth at 16.
- Files larger than 2 MB are skipped.
- The local dashboard stores only user-pinned digests in browser local storage.
- The scanner returns review for no findings and does not claim universal safety.

## Known gaps

There is no archive ingestion, network acquisition, SSRF-sensitive fetcher, MCP protocol client, dependency resolver, tamper-resistant approval store, authentication, authorization, cloud registry, isolation runner, monitoring, revocation, or admission proxy. YAML is used for local policy and skill frontmatter parsing only. Lockfiles and signed reports are local files controlled by the user; signatures provide no identity certificate or trusted key distribution. Hashing covers a deterministic local representation, and signing proves only possession of the private key for that report. The pattern rules can miss threats or flag benign content. Browser storage and the local CLI are controlled by the local user and are not remotely auditable.

Do not use this version to admit untrusted artifacts into a production agent environment. Never expose credentials to artifacts being inspected.
