use pulldown_cmark::{Event, Parser, Tag};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path, PathBuf},
};

const MAX_SKILL_BYTES: usize = 2_000_000;
const MAX_REFERENCES: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct SkillDocument {
    pub name: String,
    pub description: String,
    pub compatibility: Option<String>,
    pub allowed_tools: Vec<String>,
    pub metadata: BTreeMap<String, serde_json::Value>,
    pub instructions: String,
    pub references: Vec<LocalReference>,
    pub remote_references: Vec<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalReference {
    pub source_line: usize,
    pub destination: String,
    pub resolved_path: PathBuf,
}

pub fn parse_skill_file(path: &Path) -> Result<SkillDocument, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("SKILL.md must be a regular file, not a symbolic link".into());
    }
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_SKILL_BYTES {
        return Err("SKILL.md exceeds the 2 MB parser limit".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("SKILL.md is not UTF-8: {e}"))?;
    parse_skill_text(path, text)
}

pub fn parse_skill_text(path: &Path, text: &str) -> Result<SkillDocument, String> {
    let (yaml, instructions) = split_frontmatter(text)?;
    let value: Value =
        serde_saphyr::from_str(yaml).map_err(|e| format!("invalid skill YAML frontmatter: {e}"))?;
    let map = value
        .as_object()
        .ok_or("skill frontmatter must be a YAML mapping")?;
    let get_string = |key: &str| -> Result<String, String> {
        map.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("skill frontmatter requires string field '{key}'"))
    };
    let name = get_string("name")?;
    let description = get_string("description")?;
    let mut issues = Vec::new();
    if name.is_empty()
        || name.chars().count() > 64
        || !name
            .chars()
            .all(|c| (c.is_lowercase() && c.is_alphanumeric()) || c.is_numeric() || c == '-')
        || name.starts_with('-')
        || name.ends_with('-')
        || name.contains("--")
    {
        issues.push("skill name must be 1-64 lowercase letters, digits, and single hyphens".into());
    }
    if let Some(parent_name) = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        && parent_name != name
    {
        issues.push("skill name must match its parent directory name".into());
    }
    if description.trim().is_empty() || description.chars().count() > 1024 {
        issues.push("skill description must contain 1-1024 characters".into());
    }
    let compatibility = map.get("compatibility").map(|v| {
        if let Some(s) = v.as_str() {
            if s.is_empty() {
                issues.push("compatibility must not be empty when provided".into());
            }
            s.to_owned()
        } else {
            issues.push("compatibility must be a string".into());
            String::new()
        }
    });
    if compatibility
        .as_ref()
        .is_some_and(|s| s.chars().count() > 500)
    {
        issues.push("compatibility must be at most 500 characters".into());
    }
    let allowed_tools = match map.get("allowed-tools") {
        None => vec![],
        Some(Value::String(s)) => s.split_whitespace().map(str::to_owned).collect(),
        Some(_) => {
            issues.push("allowed-tools must be a space-separated string".into());
            vec![]
        }
    };
    let mut metadata = BTreeMap::new();
    for (key, val) in map {
        {
            if key == "metadata" {
                if let Some(entries) = val.as_object() {
                    for metadata_value in entries.values() {
                        if !metadata_value.is_string() {
                            issues.push("metadata keys and values must be strings".into());
                        }
                    }
                } else {
                    issues
                        .push("metadata must be a mapping of string keys to string values".into());
                }
            }
            if key == "license" && !val.is_string() {
                issues.push("license must be a string".into());
            }
            metadata.insert(key.to_owned(), val.clone());
        }
    }
    let root = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .map_err(|e| format!("cannot resolve skill directory: {e}"))?;
    let mut references = Vec::new();
    let mut remote_references = Vec::new();
    let mut reference_count = 0;
    for (event, range) in Parser::new(instructions).into_offset_iter() {
        if let Event::Start(Tag::Link { dest_url, .. }) = event {
            reference_count += 1;
            if reference_count > MAX_REFERENCES {
                issues.push("reference limit exceeded; later links were not checked".into());
                break;
            }
            let dest = dest_url.as_ref();
            if dest.starts_with('#') || dest.starts_with("mailto:") {
                continue;
            }
            if dest.contains("://") || dest.starts_with("data:") || dest.starts_with("//") {
                remote_references.push(dest.to_owned());
                continue;
            }
            let path_part = dest.split(['?', '#']).next().unwrap_or_default();
            if path_part.is_empty() || path_part.contains('%') || path_part.contains('\\') {
                issues.push(format!("unsupported local reference syntax: {dest}"));
                continue;
            }
            let relative = Path::new(path_part);
            if relative.is_absolute()
                || relative.components().any(|c| {
                    matches!(
                        c,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
            {
                issues.push(format!("reference escapes the skill directory: {dest}"));
                continue;
            }
            let mut candidate = root.clone();
            let mut has_symlink = false;
            for component in relative.components() {
                if let Component::Normal(part) = component {
                    candidate.push(part);
                    if candidate
                        .symlink_metadata()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        has_symlink = true;
                        break;
                    }
                }
            }
            if has_symlink {
                issues.push(format!("symlink reference is not followed: {dest}"));
                continue;
            }
            match candidate.canonicalize() {
                Ok(resolved) if resolved.starts_with(&root) && resolved.is_file() => {
                    let line = instructions[..range.start].bytes().filter(|b| *b == b'\n').count() + 1;
                    references.push(LocalReference { source_line: line, destination: dest.to_owned(), resolved_path: resolved });
                }
                _ => issues.push(format!("local reference is missing, not a regular file, or escapes the skill directory: {dest}")),
            }
        }
    }
    for (line, text_line) in instructions.lines().enumerate() {
        if text_line.chars().any(is_hidden_control) {
            issues.push(format!(
                "hidden or bidirectional Unicode control character on instruction line {}",
                line + 1
            ));
        }
    }
    Ok(SkillDocument {
        name,
        description,
        compatibility,
        allowed_tools,
        metadata,
        instructions: instructions.to_owned(),
        references,
        remote_references,
        issues,
    })
}

fn split_frontmatter(text: &str) -> Result<(&str, &str), String> {
    let normalized = text.strip_prefix('\u{feff}').unwrap_or(text);
    let normalized = normalized
        .strip_prefix("---\r\n")
        .or_else(|| normalized.strip_prefix("---\n"))
        .ok_or("SKILL.md must begin with a YAML frontmatter block")?;
    let mut offset = 0;
    for line in normalized.split_inclusive('\n') {
        let content = line
            .strip_suffix('\n')
            .unwrap_or(line)
            .strip_suffix('\r')
            .unwrap_or(line.strip_suffix('\n').unwrap_or(line));
        if content == "---" {
            let after = &normalized[offset + line.len()..];
            return Ok((&normalized[..offset], after));
        }
        offset += line.len();
    }
    Err("unterminated YAML frontmatter".into())
}

fn is_hidden_control(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);
    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("agentguard-skill-test-{}-{id}", std::process::id()))
            .join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }
    #[test]
    fn parses_frontmatter_and_resolves_reference_inside_skill() {
        let dir = temp_dir("demo-skill");
        fs::write(dir.join("guide.md"), "help").unwrap();
        let doc = parse_skill_text(&dir.join("SKILL.md"), "---\nname: demo-skill\ndescription: A demo\nallowed-tools: Read Search\n---\nSee [guide](guide.md).\n").unwrap();
        assert_eq!(doc.name, "demo-skill");
        assert_eq!(doc.allowed_tools, ["Read", "Search"]);
        assert_eq!(doc.references.len(), 1);
        assert!(doc.issues.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn traversal_and_missing_references_are_reported() {
        let dir = temp_dir("demo");
        let doc = parse_skill_text(
            &dir.join("SKILL.md"),
            "---\nname: demo\ndescription: demo\n---\n[x](../secret) [y](missing.md)\n",
        )
        .unwrap();
        assert!(doc.issues.iter().any(|s| s.contains("escapes")));
        assert!(doc.issues.iter().any(|s| s.contains("missing")));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn malformed_frontmatter_is_rejected() {
        assert!(parse_skill_text(Path::new("SKILL.md"), "# no metadata").is_err());
        assert!(parse_skill_text(Path::new("SKILL.md"), "---\nname: [broken\n---\ntext").is_err());
    }

    #[test]
    fn duplicate_yaml_keys_and_non_string_metadata_are_reported() {
        let dir = temp_dir("demo");
        assert!(
            parse_skill_text(
                &dir.join("SKILL.md"),
                "---\nname: demo\nname: other\ndescription: demo\n---\ntext"
            )
            .is_err()
        );
        let doc = parse_skill_text(
            &dir.join("SKILL.md"),
            "---\nname: demo\ndescription: demo\nmetadata:\n  version: 1\n---\ntext",
        )
        .unwrap();
        assert!(
            doc.issues
                .iter()
                .any(|issue| issue.contains("metadata keys and values"))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn crlf_frontmatter_is_supported_and_schemes_are_not_fetched() {
        let dir = temp_dir("demo");
        let doc = parse_skill_text(&dir.join("SKILL.md"), "---\r\nname: demo\r\ndescription: demo\r\n---\r\n[remote](https://example.invalid/ref)\r\n").unwrap();
        assert_eq!(doc.remote_references, ["https://example.invalid/ref"]);
        assert!(doc.instructions.starts_with("[remote]"));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn hidden_unicode_and_invalid_name_are_reported() {
        let dir = temp_dir("demo");
        let doc = parse_skill_text(
            &dir.join("SKILL.md"),
            "---\nname: Bad_Name\ndescription: demo\n---\nInvisible \u{202e} control\n",
        )
        .unwrap();
        assert!(doc.issues.iter().any(|s| s.contains("lowercase")));
        assert!(doc.issues.iter().any(|s| s.contains("Unicode")));
        fs::remove_dir_all(dir).unwrap();
    }
}
