# Limitations

AgentGuard currently provides local file scanning, six deterministic string-pattern rules, a bounded Agent Skills frontmatter and Markdown-link parser, JSON/YAML policy evaluation, local snapshot lockfiles, offline Ed25519 report signatures, and a browser-local dashboard.

The current implementation does not provide MCP transport discovery, full Agent Skills validation, archive quarantine, dependency analysis, 30-rule coverage, rich capability-based policy evaluation, remote registry APIs, continuous monitoring, drift and tool-shadowing detection, isolated behavioral analysis, admission enforcement, revocation, authenticated cloud storage, or production deployment. Local lockfiles and signatures are not registry-issued approvals and do not provide trusted identity or key distribution.

Dashboard metrics start empty and reflect only files scanned in the current browser page. Browser pinning uses local storage and is not cryptographic approval. Accessibility conformance and production infrastructure have not been independently audited. A lack of findings cannot establish safety.
