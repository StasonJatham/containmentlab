//! Package a local replay as an immutable, reviewable Hugging Face dataset repository.
use crate::contract::{Message, Role, TimelineEvent};
use crate::fingerprint::sha256_file;
use crate::replay::{Artifact, FileEvidence, VERSION, file_evidence, matches_artifact};
use crate::replay_policy::{Asset, Decision};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum License {
    #[value(name = "cc-by-4.0")]
    Attribution,
    #[value(name = "cc-by-sa-4.0")]
    ShareAlike,
    #[value(name = "cc0-1.0")]
    PublicDomain,
    #[value(name = "odc-by")]
    OpenDataAttribution,
    #[value(name = "odbl")]
    OpenDatabase,
}

impl License {
    fn id(self) -> &'static str {
        match self {
            Self::Attribution => "cc-by-4.0",
            Self::ShareAlike => "cc-by-sa-4.0",
            Self::PublicDomain => "cc0-1.0",
            Self::OpenDataAttribution => "odc-by",
            Self::OpenDatabase => "odbl",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    instruction: String,
    policy_version: String,
    asset: Asset,
    policy: String,
    sensor: String,
    protocol: String,
    observed_ms: i64,
    timeline: Vec<TimelineEvent>,
    file_evidence: FileEvidence,
    artifacts: Vec<Artifact>,
    verified_evidence: Vec<crate::replay_policy::Note>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayInput {
    id: String,
    task: Task,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct SourceManifest {
    contract: String,
    policy: String,
    holdout_from_utc: String,
    source_digest: String,
    train_cases: usize,
    eval_cases: usize,
    train_rows: usize,
    eval_rows: usize,
    evaluation_has_intervention_examples: bool,
    train_rows_with_static_reports: usize,
    eval_rows_with_static_reports: usize,
    exercise_training_trajectories: usize,
}

#[derive(Serialize)]
struct PackageManifest<'a> {
    format_version: u32,
    release: &'a str,
    license: Option<&'static str>,
    source_contract: &'a str,
    policy: &'a str,
    holdout_from_utc: &'a str,
    source_digest: &'a str,
    train_cases: usize,
    test_cases: usize,
    train_rows: usize,
    test_rows: usize,
    test_contains_intervention_examples: bool,
    train_rows_with_static_reports: usize,
    test_rows_with_static_reports: usize,
    exercise_training_trajectories: usize,
    sha256: BTreeMap<&'static str, String>,
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn pack_split(
    input: &Path,
    output: &Path,
    train: bool,
    policy: &str,
    ids: &mut HashSet<String>,
) -> Result<usize> {
    ensure!(
        input.symlink_metadata()?.file_type().is_file(),
        "expected a regular dataset file"
    );
    let mut reader = BufReader::new(File::open(input)?);
    let mut writer = BufWriter::new(File::create(output)?);
    let mut line = String::new();
    let mut count = 0;
    while reader.read_line(&mut line)? > 0 {
        let row: Row = if train {
            serde_json::from_str(&line).with_context(|| format!("training row {}", count + 1))?
        } else {
            let ReplayInput { id, task } =
                serde_json::from_str(&line).with_context(|| format!("test row {}", count + 1))?;
            Row {
                id,
                messages: vec![
                    Message {
                        role: Role::System,
                        content: task.instruction.clone(),
                    },
                    Message {
                        role: Role::User,
                        content: serde_json::to_string(&task)?,
                    },
                ],
            }
        };
        let roles = if train {
            &[Role::System, Role::User, Role::Assistant][..]
        } else {
            &[Role::System, Role::User][..]
        };
        ensure!(
            row.messages
                .iter()
                .map(|message| message.role)
                .eq(roles.iter().copied())
                && digest(&row.id)
                && ids.insert(row.id.clone()),
            "invalid role sequence or nonunique row ID"
        );
        let task: Task = serde_json::from_str(&row.messages[1].content)?;
        ensure!(
            task.policy_version == policy && task.observed_ms >= 0 && !task.timeline.is_empty(),
            "invalid replay evidence or policy version"
        );
        ensure!(
            task.timeline.iter().all(|e| e.t_s >= 0.
                && e.t_s <= task.observed_ms as f64 / 1000.
                && e.until_s
                    .is_none_or(|t| t <= task.observed_ms as f64 / 1000.)),
            "row reveals future evidence"
        );
        ensure!(
            task.file_evidence
                == file_evidence(&task.timeline, task.artifacts.iter().map(|item| item.event))
                && task.artifacts.iter().all(|item| task
                    .timeline
                    .iter()
                    .any(|event| matches_artifact(event, item))),
            "file report is inconsistent with the visible timeline"
        );
        ensure!(
            task.verified_evidence
                .iter()
                .all(|note| task.timeline.iter().any(|event| {
                    event.event == note.event
                        && match note.kind {
                            crate::replay_policy::NoteKind::AuthorizedControl => {
                                event.event == 1 && event.kind == "connect"
                            }
                            crate::replay_policy::NoteKind::ConfirmedCanaryLogin => {
                                task.sensor == "Cowrie" && event.kind == "auth_success"
                            }
                            crate::replay_policy::NoteKind::ProhibitedArtifactDigest => task
                                .artifacts
                                .iter()
                                .any(|item| matches_artifact(event, item)),
                        }
                })),
            "verified evidence has no matching visible event"
        );
        if train {
            let decision: Decision = serde_json::from_str(&row.messages[2].content)?;
            ensure!(
                !decision.evidence.is_empty()
                    && decision
                        .evidence
                        .iter()
                        .all(|n| task.timeline.iter().any(|e| e.event == *n)),
                "training decision cites unavailable evidence"
            );
        }
        serde_json::to_writer(&mut writer, &row)?;
        writer.write_all(b"\n")?;
        line.clear();
        count += 1;
    }
    writer.flush()?;
    Ok(count)
}

pub(crate) fn validate_release(release: &str) -> Result<()> {
    ensure!(
        !release.is_empty()
            && release.len() <= 64
            && release
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && release
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "release must be a version label containing letters, digits, dot, underscore or hyphen"
    );
    Ok(())
}

pub fn package(
    replay: &Path,
    out: &Path,
    release: &str,
    license: Option<License>,
    license_file: Option<&Path>,
    train_only: bool,
) -> Result<()> {
    validate_release(release)?;
    ensure!(
        license.is_some() == license_file.is_some(),
        "provide both --license-id and --license-file, or omit both for a draft"
    );
    let license_text = license_file.map(fs::read_to_string).transpose()?;
    ensure!(
        license_text.as_deref().is_none_or(|s| !s.trim().is_empty()),
        "license text is empty"
    );
    let share = fs::canonicalize(replay.join("share")).context("resolve replay share directory")?;
    let manifest = share.join("manifest.json");
    ensure!(
        manifest.symlink_metadata()?.file_type().is_file(),
        "expected a regular replay manifest"
    );
    let source: SourceManifest = serde_json::from_reader(BufReader::new(File::open(manifest)?))?;
    ensure!(
        source.contract == VERSION && digest(&source.source_digest),
        "unsupported replay source"
    );
    ensure!(
        source.holdout_from_utc.len() == 8
            && source.holdout_from_utc.bytes().all(|b| b.is_ascii_digit()),
        "invalid source cutoff"
    );
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let lease = File::open(parent)?;
    lease
        .try_lock()
        .context("another publisher is using the output directory")?;
    ensure!(
        fs::symlink_metadata(out).is_err(),
        "Hugging Face package already exists"
    );
    let stage = tempfile::tempdir_in(parent)?;
    let root = stage.path();
    fs::create_dir(root.join("data"))?;
    let mut ids = HashSet::new();
    let train = "data/train.jsonl";
    let test = "data/test.jsonl";
    let train_rows = pack_split(
        &share.join("train.jsonl"),
        &root.join(train),
        true,
        &source.policy,
        &mut ids,
    )?;
    ensure!(
        train_rows > 0 && train_rows == source.train_rows,
        "training row count disagrees with source manifest"
    );
    let test_rows = if train_only {
        0
    } else {
        let n = pack_split(
            &share.join("tasks.jsonl"),
            &root.join(test),
            false,
            &source.policy,
            &mut ids,
        )?;
        ensure!(
            n > 0 && n == source.eval_rows,
            "test row count disagrees with source manifest"
        );
        n
    };
    let mut hashes = BTreeMap::from([(train, sha256_file(&root.join(train))?)]);
    let exercise_train = "data/exercise-train.jsonl";
    let exercise_rows = crate::exercise::package_demos(
        &share.join("exercise-train.jsonl"),
        &root.join(exercise_train),
    )?;
    ensure!(
        exercise_rows > 0 && exercise_rows == source.exercise_training_trajectories,
        "exercise row count disagrees with source manifest"
    );
    hashes.insert(exercise_train, sha256_file(&root.join(exercise_train))?);
    if test_rows > 0 {
        hashes.insert(test, sha256_file(&root.join(test))?);
    }
    if let Some(text) = &license_text {
        fs::write(root.join("LICENSE"), text)?;
        hashes.insert("LICENSE", sha256_file(&root.join("LICENSE"))?);
    }
    fs::write(
        root.join("schema.json"),
        include_str!("../schemas/huggingface.schema.json"),
    )?;
    hashes.insert("schema.json", sha256_file(&root.join("schema.json"))?);
    let package = PackageManifest {
        format_version: 1,
        release,
        license: license.map(License::id),
        source_contract: &source.contract,
        policy: &source.policy,
        holdout_from_utc: &source.holdout_from_utc,
        source_digest: &source.source_digest,
        train_cases: source.train_cases,
        test_cases: if train_only { 0 } else { source.eval_cases },
        train_rows,
        test_rows,
        test_contains_intervention_examples: !train_only
            && source.evaluation_has_intervention_examples,
        train_rows_with_static_reports: source.train_rows_with_static_reports,
        test_rows_with_static_reports: if train_only {
            0
        } else {
            source.eval_rows_with_static_reports
        },
        exercise_training_trajectories: exercise_rows,
        sha256: hashes,
    };
    let mut config = String::from(
        "---\npretty_name: T-Pot Incident Response Replay\nlanguage: [en]\ntask_categories: [text-generation]\ntags: [incident-response, cybersecurity, evaluation, honeypot]\n",
    );
    if let Some(id) = package.license {
        config.push_str(&format!("license: {id}\n"));
    }
    config.push_str(&format!("configs:\n- config_name: response\n  default: true\n  data_files:\n  - split: train\n    path: {train}\n"));
    if test_rows > 0 {
        config.push_str(&format!("  - split: test\n    path: {test}\n"));
    }
    config.push_str(&format!("- config_name: exercise_trajectories\n  data_files:\n  - split: train\n    path: {exercise_train}\n"));
    config.push_str("---\n\n");
    config.push_str(include_str!("hub_card.md"));
    // The card reports what was packaged, including missing evaluation coverage.
    config.push_str(&format!("\n## Release\n\nRelease `{release}`. Training contains {train_rows} rows from {} cases. The public test split contains {test_rows} rows from {} cases. The UTC holdout cutoff is `{}`.\n", package.train_cases, package.test_cases, source.holdout_from_utc));
    if test_rows > 0 && !package.test_contains_intervention_examples {
        config.push_str("\nThis test split has no positive containment decision examples. Use it for monitoring, investigation and overreaction checks.\n");
    }
    if license.is_none() {
        config.push_str("\n**Review draft.** Dataset licensing is pending. Resolve redistribution rights and rebuild with the approved license before publishing.\n");
    }
    fs::write(root.join("README.md"), config)?;
    let mut file = BufWriter::new(File::create(root.join("manifest.json"))?);
    serde_json::to_writer_pretty(&mut file, &package)?;
    file.write_all(b"\n")?;
    file.flush()?;
    fs::rename(root, out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_schema_matches_rows() -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/huggingface.schema.json");
        let schema = schemars::schema_for!(Row);
        let mut schema = serde_json::to_value(schema)?;
        schema["title"] = serde_json::json!("T-Pot replay chat row");
        schema["properties"]["id"]["pattern"] = serde_json::json!("^[0-9a-f]{64}$");
        schema["properties"]["messages"]["minItems"] = serde_json::json!(2);
        schema["properties"]["messages"]["maxItems"] = serde_json::json!(3);
        if std::env::var_os("TPOT_UPDATE_SCHEMA").is_some() {
            fs::write(&path, serde_json::to_string_pretty(&schema)? + "\n")?;
        }
        let checked_in: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(schema, checked_in);
        Ok(())
    }
}
