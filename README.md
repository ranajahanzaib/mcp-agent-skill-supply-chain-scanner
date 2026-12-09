# AgentGuard

**Trust nothing. Verify everything.**

AgentGuard provides deterministic local analysis and integrity tools for MCP and agent skill supply chains. It reports source-linked signals without executing scanned code. A clean scan means only that the configured checks found no matches; it is not a safety certification.

![AgentGuard local web dashboard scanning synthetic skill fixtures](docs/screenshots/overview.png)

## What it solves

AI agent skills and MCP tool bundles often combine Markdown instructions, shell/Python scripts, and external network calls. Reviewing them by hand is error-prone, while executing untrusted artifacts to inspect them is unsafe. AgentGuard gives engineers and security reviewers a deterministic, offline-first workflow to:

- Inspect skill metadata, local file references, and static risk signals without executing code.
- Pin exact directory contents with SHA-256 snapshot digests (`agentguard.lock.v1`).
- Gate artifacts against versioned JSON/YAML admission policies.
- Sign and verify scan reports offline with Ed25519 keys.

## Features

- **Rust CLI (`agentguard`)**: Scans local files and directories, computes deterministic SHA-256 snapshot fingerprints, and emits human-readable or JSON reports.
- **Six deterministic rules**: Pattern checks report the rule ID, severity, file path, line number, and trimmed evidence excerpt (`AG-SK-001` through `AG-SK-006`).
- **Agent Skills parser**: `skill inspect` parses Agent Skills YAML frontmatter and checks local Markdown links; `skill scan` combines frontmatter inspection with static scanning.
- **Policy engine**: Versioned JSON and YAML policies can be validated and evaluated against a fresh local scan. The default policy (`policies/default.json`) blocks high/critical findings, incomplete scans, and clean artifacts pending explicit approval.
- **Snapshot lockfiles**: `pin` records an exact SHA-256 snapshot; `verify` detects any content drift.
- **Ed25519 attestations**: `keygen`, `sign`, and `verify-signature` sign and verify scan reports offline. Signatures are user-managed and do not establish publisher identity or approval.
- **Browser-local Next.js dashboard**: Scans selected local folders entirely in the browser using the Web Crypto API (`SHA-256`) and local storage. File contents never leave the device.
- **Safe synthetic fixtures**: Included fixtures (`fixtures/clean-skill`, `fixtures/skill-exfiltration`) use inert strings and reserved `.invalid` destinations.

## Showcase

### Web Dashboard

The Next.js dashboard (`apps/web`) computes the exact same deterministic SHA-256 snapshot digest as the Rust CLI, displays open findings with expandable evidence excerpts, filters by severity, pins snapshots in browser local storage, and exports JSON scan reports.

![AgentGuard web dashboard overview](docs/screenshots/overview.png)

### Rust CLI

The CLI (`crates/agentguard-cli`) runs deterministic scans, validates and evaluates policies, pins snapshot lockfiles, and verifies Ed25519 report signatures.

![AgentGuard CLI scan, policy validation, lockfile verification, and signature check](docs/screenshots/cli-demo.png)

## Quick start

Prerequisites: Node.js 22+, pnpm 10+, and Rust 1.89+.

### Web Dashboard

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open [http://localhost:3000](http://localhost:3000), select **Scan artifact**, and choose a local directory (for example `fixtures/skill-exfiltration`). The dashboard runs browser-local analysis and does not call a server API.

### CLI

```sh
cargo run -p agentguard-cli -- --help
cargo run -p agentguard-cli -- scan fixtures/skill-exfiltration --json
cargo run -p agentguard-cli -- skill inspect fixtures/clean-skill/SKILL.md
cargo run -p agentguard-cli -- skill scan fixtures/clean-skill --json
cargo run -p agentguard-cli -- policy list
cargo run -p agentguard-cli -- policy validate policies/default.json
cargo run -p agentguard-cli -- policy evaluate fixtures/clean-skill --policy policies/default.json
cargo run -p agentguard-cli -- pin fixtures/clean-skill --output /tmp/skill.lock.json
cargo run -p agentguard-cli -- verify fixtures/clean-skill --lockfile /tmp/skill.lock.json
cargo run -p agentguard-cli -- scan fixtures/clean-skill --json > /tmp/agentguard-report.json
cargo run -p agentguard-cli -- keygen --private-key /tmp/agentguard-private.key --public-key /tmp/agentguard-public.key
cargo run -p agentguard-cli -- sign /tmp/agentguard-report.json --key /tmp/agentguard-private.key --output /tmp/agentguard-attestation.json
cargo run -p agentguard-cli -- verify-signature /tmp/agentguard-attestation.json --public-key /tmp/agentguard-public.key
```

Policy evaluation scans the artifact immediately before evaluating it. A `BLOCK` decision exits with status `1`. The default policy blocks clean artifacts until `allow_clean_artifacts` is explicitly enabled in a policy file.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Scanner rules](docs/SCANNER_RULES.md)
- [Artifact format](docs/ARTIFACT_FORMAT.md)
- [Policy specification](docs/POLICY_SPEC.md)
- [Agent Skills compatibility](docs/AGENT_SKILLS_COMPATIBILITY.md)
- [Attestation specification](docs/ATTESTATION_SPEC.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Limitations](docs/LIMITATIONS.md)

## Security boundaries

The Rust scanner reads regular files without executing them, does not follow symlinks, limits traversal depth to 16, scans at most 10,000 files, skips files larger than 2 MB, and caps included content at 100 MB. Skipped files are recorded as a coverage limitation. Findings are pattern matches and may be false positives or miss relevant behavior.

The generic `scan` command analyzes text patterns. The `skill` commands additionally parse a subset of Agent Skills frontmatter and Markdown links; they do not parse script languages or inspect dependencies. AgentGuard does not currently discover remote MCP servers, provide a cloud registry, monitor changes, or enforce runtime admission. The dashboard has no server API. Browser pins are stored in local storage and are not tamper-resistant.

Never provide credentials to an artifact being inspected. Full scope and current limitations are documented in [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
pnpm lint
pnpm --filter agentguard-web typecheck
pnpm build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidance.

## License & Custom Work

[![Hire me](https://img.shields.io/badge/Open%20to%20work-work%40withrana.com-brightgreen)](mailto:work@withrana.com) [![LinkedIn](https://img.shields.io/badge/LinkedIn-workwithrana-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/workwithrana)
[![Upwork](https://img.shields.io/badge/Upwork-Hire%20Me-14A800?style=flat&logo=upwork&logoColor=white)](https://www.upwork.com/freelancers/~01bbcf6edb91a8df5f)
[![Contra](https://img.shields.io/badge/Contra-Hire%20Me-000000?style=flat)](https://contra.com/ranajahanzaib/)

**License:** MIT, see [LICENSE](LICENSE). Free for personal, academic, and commercial use.

**Author:** Rana Jahanzaib

**Need this built for your stack?** Email me what you're working on: work@withrana.com
