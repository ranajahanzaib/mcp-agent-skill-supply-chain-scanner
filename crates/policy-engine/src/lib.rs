use agentguard_scanner_core::ScanReport;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: String,
    pub name: String,
    pub version: u32,
    pub description: String,
    pub deny_severities: BTreeSet<String>,
    pub require_complete_coverage: bool,
    pub allow_clean_artifacts: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub schema_version: String,
    pub policy: String,
    pub policy_version: u32,
    pub policy_sha256: String,
    pub artifact: String,
    pub artifact_sha256: String,
    pub decision: String,
    pub reasons: Vec<String>,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|e| format!("policy is not UTF-8: {e}"))?;
        let value = if text.trim_start().starts_with('{') {
            serde_json::from_str(text).map_err(|e| format!("invalid JSON policy: {e}"))?
        } else {
            serde_saphyr::from_str(text).map_err(|e| format!("invalid YAML policy: {e}"))?
        };
        let policy: Self = value;
        policy.validate()?;
        Ok(policy)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&bytes)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != "agentguard.policy.v1" {
            return Err("unsupported policy schema_version".into());
        }
        if self.name.trim().is_empty() || self.description.trim().is_empty() {
            return Err("policy name and description must be non-empty".into());
        }
        if self.version == 0 {
            return Err("policy version must be greater than zero".into());
        }
        for severity in &self.deny_severities {
            if !matches!(
                severity.as_str(),
                "critical" | "high" | "medium" | "low" | "info"
            ) {
                return Err(format!("unsupported deny severity: {severity}"));
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
    }

    pub fn evaluate(&self, report: &ScanReport) -> Result<Evaluation, String> {
        self.validate()?;
        let mut reasons = Vec::new();
        if self.require_complete_coverage
            && report
                .limitations
                .iter()
                .any(|item| item.contains("Traversal, file-count, or byte limits"))
        {
            reasons.push("required complete coverage was not achieved".into());
        }
        for finding in &report.findings {
            if self
                .deny_severities
                .contains(&finding.severity.to_lowercase())
            {
                reasons.push(format!(
                    "{} finding {} at {}:{}",
                    finding.severity, finding.rule_id, finding.file, finding.line
                ));
            }
        }
        if report.files_scanned == 0 {
            reasons.push("no files were scanned".into());
        }
        if report.findings.is_empty() && !self.allow_clean_artifacts {
            reasons.push("clean artifacts require explicit approval".into());
        }
        Ok(Evaluation {
            schema_version: "agentguard.evaluation.v1".into(),
            policy: self.name.clone(),
            policy_version: self.version,
            policy_sha256: self.digest()?,
            artifact: report.artifact.clone(),
            artifact_sha256: report.sha256.clone(),
            decision: if reasons.is_empty() { "ALLOW" } else { "BLOCK" }.into(),
            reasons,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentguard_scanner_core::Finding;

    fn policy() -> Policy {
        Policy {
            schema_version: "agentguard.policy.v1".into(),
            name: "test".into(),
            version: 1,
            description: "test policy".into(),
            deny_severities: ["high".to_string()].into(),
            require_complete_coverage: true,
            allow_clean_artifacts: true,
        }
    }
    fn report() -> ScanReport {
        ScanReport {
            schema_version: "agentguard.scan.v1".into(),
            artifact: "fixture".into(),
            sha256: "sha256:abc".into(),
            files_scanned: 1,
            decision: "review".into(),
            findings: vec![],
            limitations: vec![],
        }
    }
    #[test]
    fn clean_complete_scan_can_be_allowed_and_policy_is_hashed() {
        let result = policy().evaluate(&report()).unwrap();
        assert_eq!(result.decision, "ALLOW");
        assert!(result.policy_sha256.starts_with("sha256:"));
    }
    #[test]
    fn deny_severity_overrides_clean_approval() {
        let mut input = report();
        input.findings.push(Finding {
            rule_id: "AG-SK-001".into(),
            severity: "high".into(),
            title: "signal".into(),
            message: "review".into(),
            file: "a.py".into(),
            line: 2,
            evidence: "x".into(),
        });
        assert_eq!(policy().evaluate(&input).unwrap().decision, "BLOCK");
    }
    #[test]
    fn incomplete_scan_fails_closed() {
        let mut input = report();
        input
            .limitations
            .push("Traversal, file-count, or byte limits caused skipped files.".into());
        assert_eq!(policy().evaluate(&input).unwrap().decision, "BLOCK");
    }
    #[test]
    fn policy_unknown_fields_and_severity_are_rejected() {
        let bad = br#"{"schema_version":"agentguard.policy.v1","name":"x","version":1,"description":"x","deny_severities":["nonsense"],"require_complete_coverage":true,"allow_clean_artifacts":false}"#;
        assert!(Policy::parse(bad).is_err());
        assert!(Policy::parse(br#"{"schema_version":"agentguard.policy.v1","name":"x","version":1,"description":"x","deny_severities":[],"require_complete_coverage":true,"allow_clean_artifacts":false,"secret":true}"#).is_err());
    }

    #[test]
    fn yaml_policy_parses_and_has_stable_digest() {
        let yaml = b"schema_version: agentguard.policy.v1\nname: local\nversion: 2\ndescription: Example\ndeny_severities: [high, critical]\nrequire_complete_coverage: true\nallow_clean_artifacts: false\n";
        let parsed = Policy::parse(yaml).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.digest().unwrap(), parsed.digest().unwrap());
    }
}
