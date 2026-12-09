# Agent Skills support

The local `agentguard skill inspect <path-to-SKILL.md>` command parses UTF-8 Markdown with YAML frontmatter. `agentguard skill scan <skill-directory>` combines that parser with the bounded static scanner. It validates the required name and description fields, supported optional fields (`license`, `compatibility`, `metadata`, and experimental `allowed-tools`), and checks Markdown links that resolve to local files. Local paths are bounded to the skill directory; traversal and symlinks are reported. Remote links are recorded but never fetched. The command does not execute scripts or interpret instructions.

## Coverage limits

The parser validates frontmatter fields and explicit Markdown links in `SKILL.md`. It does not validate every file in a skill directory, parse script languages, inspect executable permissions, resolve bare file paths in prose or code blocks, or recursively validate referenced documents. Remote links are recorded but are not fetched. Format rules follow the [Agent Skills specification](https://agentskills.io/specification).

```sh
cargo run -p agentguard-cli -- skill inspect fixtures/clean-skill/SKILL.md
cargo run -p agentguard-cli -- skill scan fixtures/clean-skill --json
```
