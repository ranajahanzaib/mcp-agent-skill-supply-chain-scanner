use agentguard_policy_engine::{Evaluation, Policy};
use agentguard_scanner_core::{ScanReport, scan_path};
use agentguard_skill_parser::parse_skill_file;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    name = "agentguard",
    version,
    about = "Deterministic local scanning and artifact integrity tools"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Scan {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Hash {
        path: PathBuf,
    },
    Pin {
        path: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    Verify {
        path: PathBuf,
        #[arg(short, long)]
        lockfile: PathBuf,
    },
    Keygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    Sign {
        report: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    VerifySignature {
        attestation: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Skill {
        #[command(subcommand)]
        command: SkillCommand,
    },
}
#[derive(Subcommand)]
enum SkillCommand {
    Inspect {
        path: PathBuf,
    },
    Scan {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
}
#[derive(Serialize)]
struct SkillScanReport {
    schema_version: String,
    scan: ScanReport,
    skill: agentguard_skill_parser::SkillDocument,
    decision: String,
}
#[derive(Subcommand)]
enum PolicyCommand {
    List,
    Validate {
        path: PathBuf,
    },
    Evaluate {
        artifact: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
}
#[derive(Debug, Serialize, Deserialize)]
struct ArtifactLock {
    schema_version: String,
    artifact: String,
    sha256: String,
    files_scanned: usize,
    decision: String,
}
#[derive(Debug, Serialize, Deserialize)]
struct SignedReport {
    schema_version: String,
    report: ScanReport,
    public_key: String,
    signature: String,
}

fn main() {
    if let Err((code, error)) = run(Cli::parse().command) {
        eprintln!("agentguard: {error}");
        std::process::exit(code);
    }
}
fn run(command: Command) -> Result<(), (i32, String)> {
    match command {
        Command::Scan { path, json } => {
            let report = scan_path(&path).map_err(|e| (2, e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).map_err(err)?);
            } else {
                print_report(&report);
            }
            if report.decision == "deny" {
                return Err((1, "blocking findings were reported".into()));
            }
            Ok(())
        }
        Command::Hash { path } => {
            let r = scan_path(&path).map_err(|e| (2, e))?;
            println!("{}  {}", r.sha256, path.display());
            Ok(())
        }
        Command::Pin { path, output } => {
            ensure_separate_output(&path, &output)?;
            let r = scan_path(&path).map_err(|e| (2, e))?;
            let lock = ArtifactLock {
                schema_version: "agentguard.lock.v1".into(),
                artifact: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                sha256: r.sha256,
                files_scanned: r.files_scanned,
                decision: r.decision,
            };
            write_new(
                &output,
                serde_json::to_vec_pretty(&lock).map_err(err)?.as_slice(),
            )?;
            println!(
                "Pinned exact local snapshot in {}. This is an integrity lock, not an approval.",
                output.display()
            );
            Ok(())
        }
        Command::Verify { path, lockfile } => {
            ensure_separate_output(&path, &lockfile)?;
            let bytes = fs::read(&lockfile).map_err(io_err)?;
            let lock: ArtifactLock = serde_json::from_slice(&bytes).map_err(err)?;
            if lock.schema_version != "agentguard.lock.v1" {
                return Err((2, "unsupported lockfile schema".into()));
            }
            let r = scan_path(&path).map_err(|e| (2, e))?;
            if r.sha256 != lock.sha256 {
                return Err((
                    1,
                    format!(
                        "snapshot changed: expected {}, found {}",
                        lock.sha256, r.sha256
                    ),
                ));
            }
            println!(
                "Verified exact content hash {}. The lock does not establish safety or approval.",
                r.sha256
            );
            Ok(())
        }
        Command::Keygen {
            private_key,
            public_key,
        } => {
            if private_key == public_key {
                return Err((2, "private and public key paths must differ".into()));
            }
            let mut entropy = SysRng;
            let mut rng = StdRng::try_from_rng(&mut entropy).map_err(err)?;
            let signing = SigningKey::generate(&mut rng);
            let secret = hex::encode(signing.to_bytes());
            let public = hex::encode(signing.verifying_key().to_bytes());
            write_private_new(&private_key, secret.as_bytes())?;
            write_new(&public_key, public.as_bytes())?;
            println!(
                "Created Ed25519 keypair. Keep {} private; only share the public key.",
                private_key.display()
            );
            Ok(())
        }
        Command::Sign {
            report,
            key,
            output,
        } => {
            let parsed: ScanReport =
                serde_json::from_slice(&fs::read(&report).map_err(io_err)?).map_err(err)?;
            let key_bytes = read_hex(&key, 32)?;
            let secret: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| (2, "invalid private key length".into()))?;
            let signing = SigningKey::from_bytes(&secret);
            let payload = serde_json::to_vec(&parsed).map_err(err)?;
            let signature = signing.sign(&payload);
            let signed = SignedReport {
                schema_version: "agentguard.attestation.v1".into(),
                report: parsed,
                public_key: hex::encode(signing.verifying_key().to_bytes()),
                signature: hex::encode(signature.to_bytes()),
            };
            write_new(
                &output,
                serde_json::to_vec_pretty(&signed).map_err(err)?.as_slice(),
            )?;
            println!("Signed scan report written to {}", output.display());
            Ok(())
        }
        Command::VerifySignature {
            attestation,
            public_key,
        } => {
            let signed: SignedReport =
                serde_json::from_slice(&fs::read(&attestation).map_err(io_err)?).map_err(err)?;
            if signed.schema_version != "agentguard.attestation.v1" {
                return Err((2, "unsupported attestation schema".into()));
            }
            let supplied = read_hex(&public_key, 32)?;
            let public: [u8; 32] = supplied
                .try_into()
                .map_err(|_| (2, "invalid public key length".into()))?;
            if hex::encode(public) != signed.public_key {
                return Err((
                    1,
                    "attestation public key does not match the supplied trust key".into(),
                ));
            }
            let verifying = VerifyingKey::from_bytes(&public).map_err(err)?;
            let sig_bytes = hex::decode(&signed.signature).map_err(err)?;
            let sig_array: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| (2, "invalid signature length".into()))?;
            let sig = Signature::from_bytes(&sig_array);
            let payload = serde_json::to_vec(&signed.report).map_err(err)?;
            verifying
                .verify_strict(&payload, &sig)
                .map_err(|_| (1, "signature verification failed".into()))?;
            println!(
                "Verified Ed25519 signature for {} ({})",
                signed.report.artifact, signed.report.sha256
            );
            Ok(())
        }
        Command::Policy { command } => match command {
            PolicyCommand::List => {
                println!("AgentGuard Balanced\tpolicies/default.json");
                Ok(())
            }
            PolicyCommand::Validate { path } => {
                let policy = Policy::load(&path).map_err(|e| (2, e))?;
                println!(
                    "Valid policy: {} v{} ({})",
                    policy.name,
                    policy.version,
                    policy.digest().map_err(err)?
                );
                Ok(())
            }
            PolicyCommand::Evaluate { artifact, policy } => {
                let input = scan_path(&artifact).map_err(|e| (2, e))?;
                let policy = Policy::load(&policy).map_err(|e| (2, e))?;
                let result: Evaluation = policy.evaluate(&input).map_err(err)?;
                println!("{}", serde_json::to_string_pretty(&result).map_err(err)?);
                if result.decision == "BLOCK" {
                    return Err((1, "policy blocked this artifact".into()));
                }
                Ok(())
            }
        },
        Command::Skill { command } => match command {
            SkillCommand::Inspect { path } => {
                let document = parse_skill_file(&path).map_err(|e| (2, e))?;
                let has_issues = !document.issues.is_empty();
                println!("{}", serde_json::to_string_pretty(&document).map_err(err)?);
                if has_issues {
                    return Err((1, "skill metadata or references need review".into()));
                }
                Ok(())
            }
            SkillCommand::Scan { path, json } => {
                let skill_path = if path.is_dir() {
                    path.join("SKILL.md")
                } else {
                    path.clone()
                };
                let skill = parse_skill_file(&skill_path).map_err(|e| (2, e))?;
                let scan = scan_path(&path).map_err(|e| (2, e))?;
                let incomplete = scan
                    .limitations
                    .iter()
                    .any(|item| item.contains("limits caused"));
                let decision = if !skill.issues.is_empty() || scan.decision == "deny" || incomplete
                {
                    "deny"
                } else {
                    "review"
                };
                let result = SkillScanReport {
                    schema_version: "agentguard.skill-scan.v1".into(),
                    scan,
                    skill,
                    decision: decision.into(),
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&result).map_err(err)?);
                } else {
                    print_report(&result.scan);
                    println!(
                        "Skill metadata: {} — {}",
                        result.skill.name, result.skill.description
                    );
                    for issue in &result.skill.issues {
                        println!("MEDIUM AG-SK-007 {}", issue);
                    }
                }
                if result.decision == "deny" {
                    return Err((
                        1,
                        "skill scan is blocked or needs metadata/reference repair".into(),
                    ));
                }
                Ok(())
            }
        },
    }
}
fn print_report(report: &ScanReport) {
    println!("AgentGuard | {}", report.artifact);
    println!("Snapshot {}", report.sha256);
    println!(
        "Decision: {} ({} files, {} findings)",
        report.decision,
        report.files_scanned,
        report.findings.len()
    );
    for f in &report.findings {
        println!(
            "{} {} {}:{} — {}\n  {}",
            f.severity.to_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.title,
            f.evidence
        );
    }
    for l in &report.limitations {
        eprintln!("LIMITATION: {l}");
    }
}
fn ensure_separate_output(root: &Path, other: &Path) -> Result<(), (i32, String)> {
    let root = fs::canonicalize(root).map_err(io_err)?;
    let other = if other.exists() {
        fs::canonicalize(other).map_err(io_err)?
    } else {
        let parent = other.parent().unwrap_or_else(|| Path::new("."));
        fs::canonicalize(parent)
            .map_err(io_err)?
            .join(other.file_name().unwrap_or_default())
    };
    let is_dir = fs::metadata(&root).map_err(io_err)?.is_dir();
    if other == root || (is_dir && other.starts_with(&root)) {
        return Err((2, "place the lockfile outside the scanned artifact".into()));
    }
    Ok(())
}

fn read_hex(path: &Path, expected: usize) -> Result<Vec<u8>, (i32, String)> {
    let raw = fs::read_to_string(path).map_err(io_err)?;
    let bytes = hex::decode(raw.trim()).map_err(err)?;
    if bytes.len() != expected {
        return Err((
            2,
            format!(
                "{} must contain {expected} hexadecimal bytes",
                path.display()
            ),
        ));
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), (i32, String)> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;
    file.write_all(bytes).map_err(io_err)?;
    file.write_all(b"\n").map_err(io_err)
}
fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), (i32, String)> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io_err)?;
    file.write_all(bytes).map_err(io_err)?;
    file.write_all(b"\n").map_err(io_err)
}
fn io_err(e: std::io::Error) -> (i32, String) {
    (2, e.to_string())
}
fn err(e: impl std::fmt::Display) -> (i32, String) {
    (2, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{
        SeedableRng,
        rngs::{StdRng, SysRng},
    };

    #[test]
    fn ed25519_signature_verifies_and_rejects_tampering() {
        let mut entropy = SysRng;
        let mut rng = StdRng::try_from_rng(&mut entropy).unwrap();
        let signing = SigningKey::generate(&mut rng);
        let payload = b"deterministic scan report bytes";
        let signature = signing.sign(payload);
        assert!(
            signing
                .verifying_key()
                .verify_strict(payload, &signature)
                .is_ok()
        );
        assert!(
            signing
                .verifying_key()
                .verify_strict(b"changed report bytes", &signature)
                .is_err()
        );
    }

    #[test]
    fn lockfile_cannot_be_written_inside_scanned_directory() {
        let path =
            std::env::temp_dir().join(format!("agentguard-lock-test-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        let lock = path.join("agentguard.lock.json");
        assert!(ensure_separate_output(&path, &lock).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn lock_serialization_is_stable() {
        let lock = ArtifactLock {
            schema_version: "agentguard.lock.v1".into(),
            artifact: "sample-skill".into(),
            sha256: "sha256:abc".into(),
            files_scanned: 2,
            decision: "review".into(),
        };
        assert_eq!(
            serde_json::to_vec(&lock).unwrap(),
            serde_json::to_vec(&lock).unwrap()
        );
    }
}
