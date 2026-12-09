# Contributing

Contributions to AgentGuard are welcome. For changes that affect security decisions, include the threat being addressed, the evidence the implementation uses, and its known limitations.

## Development setup

```sh
git clone https://github.com/ranajahanzaib/mcp-agent-skill-supply-chain-scanner.git
cd mcp-agent-skill-supply-chain-scanner
pnpm install --frozen-lockfile
cargo build --workspace --locked
```

The web dashboard requires Node.js 22 and pnpm 10. Rust commands use the stable toolchain.

## Before opening a pull request

Run the checks affected by the change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
pnpm lint
pnpm --filter agentguard-web typecheck
pnpm build
```

Add tests for behavior changes. Keep synthetic security fixtures inert, use reserved `.invalid` domains, and do not add real credentials or functional malware. Describe compatibility changes, security implications, test results, and remaining limitations in the pull request.

## Pull requests and issues

Open a pull request against `main`. Link related issues when available. Use the issue templates to report reproducible defects or propose changes. For suspected vulnerabilities, follow [SECURITY.md](.github/SECURITY.md) instead of opening a public issue.
