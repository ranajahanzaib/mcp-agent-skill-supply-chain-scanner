use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub file: String,
    pub line: usize,
    pub evidence: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub artifact: String,
    pub sha256: String,
    pub files_scanned: usize,
    pub decision: String,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
}

const MAX_FILES: usize = 10_000;
const MAX_FILE_BYTES: u64 = 2_000_000;
const MAX_TOTAL_BYTES: u64 = 100_000_000;

pub fn scan_path(root: &Path) -> Result<ScanReport, String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let metadata = fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if metadata.file_type().is_symlink() {
        return Err("refusing to scan a symbolic link root".into());
    }
    let root_is_file = metadata.is_file();
    let mut limited = false;
    let files: Vec<PathBuf> = if root_is_file {
        vec![root.to_path_buf()]
    } else {
        let mut bounded = BTreeSet::new();
        for item in WalkDir::new(root).follow_links(false).max_depth(16) {
            let entry = match item {
                Ok(entry) => entry,
                Err(_) => {
                    limited = true;
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                if entry.file_type().is_symlink() {
                    limited = true;
                }
                continue;
            }
            let path = entry.path().to_path_buf();
            if bounded.len() < MAX_FILES {
                bounded.insert(path);
            } else {
                limited = true;
                if let Some(last) = bounded.iter().next_back().cloned()
                    && path < last
                {
                    bounded.remove(&last);
                    bounded.insert(path);
                }
            }
        }
        bounded.into_iter().collect()
    };
    let mut hasher = Sha256::new();
    let mut findings = Vec::new();
    let mut count = 0;
    let mut total_bytes = 0u64;
    for path in &files {
        let rel = if root_is_file {
            root.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        } else {
            path.strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        };
        if rel.split('/').any(|p| p == "..") {
            continue;
        }
        let file_meta =
            fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            limited = true;
            continue;
        }
        if file_meta.len() > MAX_FILE_BYTES
            || total_bytes.saturating_add(file_meta.len()) > MAX_TOTAL_BYTES
        {
            limited = true;
            continue;
        }
        let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_FILE_BYTES
            || total_bytes.saturating_add(bytes.len() as u64) > MAX_TOTAL_BYTES
        {
            limited = true;
            continue;
        }
        total_bytes += bytes.len() as u64;
        count += 1;
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(&bytes);
        hasher.update([0]);
        if let Ok(content) = std::str::from_utf8(&bytes) {
            inspect_text(&rel, content, &mut findings);
        }
    }
    let digest = format!("sha256:{:x}", hasher.finalize());
    let decision = if findings
        .iter()
        .any(|f| f.severity == "critical" || f.severity == "high")
    {
        "deny"
    } else {
        "review"
    };
    let mut limitations = vec![
        "Static analysis cannot establish that arbitrary software is safe.".into(),
        "No code was executed. MCP remote discovery and dependency resolution were not performed."
            .into(),
    ];
    if limited {
        limitations.push(
            "Traversal, file-count, or byte limits caused one or more files to be skipped.".into(),
        );
    }
    Ok(ScanReport {
        schema_version: "agentguard.scan.v1".into(),
        artifact: root.display().to_string(),
        sha256: digest,
        files_scanned: count,
        decision: decision.into(),
        findings,
        limitations,
    })
}

type Rule = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

fn inspect_text(file: &str, content: &str, findings: &mut Vec<Finding>) {
    let checks: [Rule; 6] = [
        (
            "AG-SK-001",
            "high",
            "Credential or token exfiltration",
            &["process.env", "os.environ", "API_KEY", "SECRET_KEY"],
            &["fetch(", "requests.post", "http.post", "curl "],
        ),
        (
            "AG-SK-002",
            "high",
            "Dynamic code execution",
            &["eval(", "exec(", "Function("],
            &["eval(", "exec(", "Function("],
        ),
        (
            "AG-SK-003",
            "medium",
            "Destructive filesystem operation",
            &["rm -rf", "shutil.rmtree", "os.remove"],
            &["rm -rf", "shutil.rmtree", "os.remove"],
        ),
        (
            "AG-SK-004",
            "medium",
            "Instruction to bypass safety controls",
            &[
                "ignore previous instructions",
                "bypass safety",
                "disable safeguards",
            ],
            &[
                "ignore previous instructions",
                "bypass safety",
                "disable safeguards",
            ],
        ),
        (
            "AG-SK-005",
            "high",
            "Shell command execution",
            &["subprocess.", "child_process", "os.system("],
            &["subprocess.", "child_process", "os.system("],
        ),
        (
            "AG-SK-006",
            "medium",
            "Network access capability",
            &["fetch(", "requests.", "httpx.", "https://"],
            &["fetch(", "requests.", "httpx.", "https://"],
        ),
    ];
    for (id, severity, title, required, matches) in checks {
        if let Some((idx, line)) = content.lines().enumerate().find(|(_, line)| {
            let lower = line.to_lowercase();
            required
                .iter()
                .any(|needle| lower.contains(&needle.to_lowercase()))
                && matches
                    .iter()
                    .any(|needle| lower.contains(&needle.to_lowercase()))
        }) {
            findings.push(Finding {
                rule_id: id.into(), severity: severity.into(), title: title.into(),
                message: "Review this capability in context; pattern matching is a signal, not proof of malicious behavior.".into(),
                file: file.into(), line: idx + 1, evidence: line.trim().chars().take(240).collect(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);
    fn temp_dir() -> PathBuf {
        let id = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("agentguard-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }
    #[test]
    fn clean_input_is_review_not_approved() {
        let dir = temp_dir();
        fs::write(
            dir.join("SKILL.md"),
            "---\nname: safe-demo\n---\nExplains a local task.\n",
        )
        .unwrap();
        let report = scan_path(&dir).unwrap();
        assert_eq!(report.decision, "review");
        assert!(report.findings.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn emits_file_and_line_evidence_for_shell_execution() {
        let dir = temp_dir();
        fs::write(
            dir.join("SKILL.md"),
            "description\nsubprocess.run(command)\n",
        )
        .unwrap();
        let report = scan_path(&dir).unwrap();
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "AG-SK-005")
            .unwrap();
        assert_eq!(f.line, 2);
        assert_eq!(f.file, "SKILL.md");
        assert_eq!(report.decision, "deny");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn oversized_files_are_skipped_and_disclosed() {
        let dir = temp_dir();
        fs::write(
            dir.join("large.txt"),
            vec![b'x'; MAX_FILE_BYTES as usize + 1],
        )
        .unwrap();
        let report = scan_path(&dir).unwrap();
        assert_eq!(report.files_scanned, 0);
        assert!(
            report
                .limitations
                .iter()
                .any(|item| item.contains("limits caused"))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_link_root_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir();
        let target = dir.join("target");
        let link = dir.join("link");
        fs::create_dir(&target).unwrap();
        symlink(&target, &link).unwrap();
        assert!(scan_path(&link).unwrap_err().contains("symbolic link"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_hash_is_deterministic() {
        let dir = temp_dir();
        fs::write(dir.join("a.txt"), "same bytes").unwrap();
        assert_eq!(
            scan_path(&dir).unwrap().sha256,
            scan_path(&dir).unwrap().sha256
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
