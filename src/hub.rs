//! Package a local replay as an immutable, reviewable Hugging Face dataset repository.
use crate::contract::{Message, Role, TimelineEvent};
use crate::evidence::{CONTRACT as EVIDENCE_CONTRACT, CaseEvidence, Relation};
use crate::fingerprint::sha256_file;
use crate::replay::{Artifact, FileEvidence, VERSION, file_evidence, matches_artifact};
use crate::replay_policy::{Asset, Decision};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, GzBuilder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use time::{Date, macros::format_description};

const EVIDENCE_TRAIN: &str = "evidence-train.jsonl";
const EVIDENCE_SCHEMA: &str = "evidence.schema.json";
const PUBLIC_EVIDENCE_CONTRACT: &str = "tpot-relative-evidence-v1";
pub(crate) const FORMAT_VERSION: u32 = 4;

type DatasetWriter = BufWriter<GzEncoder<File>>;

fn dataset_writer(path: &Path) -> Result<DatasetWriter> {
    let encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(File::create(path)?, Compression::default());
    Ok(BufWriter::new(encoder))
}

fn finish_dataset(writer: DatasetWriter) -> Result<()> {
    writer
        .into_inner()
        .map_err(|error| error.into_error())?
        .finish()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum License {
    #[value(name = "cc-by-4.0")]
    Attribution,
    #[value(name = "cc-by-sa-4.0")]
    ShareAlike,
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
            Self::OpenDataAttribution => "odc-by",
            Self::OpenDatabase => "odbl",
        }
    }

    pub(crate) fn is_attribution_license(value: &str) -> bool {
        [
            Self::Attribution,
            Self::ShareAlike,
            Self::OpenDataAttribution,
            Self::OpenDatabase,
        ]
        .iter()
        .any(|license| license.id() == value)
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
    holdout_until_utc: Option<String>,
    source_digest: String,
    train_cases: usize,
    eval_cases: usize,
    train_rows: usize,
    eval_rows: usize,
    evaluation_has_intervention_examples: bool,
    train_rows_with_static_reports: usize,
    eval_rows_with_static_reports: usize,
    exercise_training_trajectories: usize,
    #[serde(default)]
    authorized_control_cases: usize,
    #[serde(default)]
    evidence_sensors: BTreeMap<String, usize>,
    #[serde(default)]
    evidence_train_cases: usize,
    #[serde(default)]
    evidence_eval_cases: usize,
    evidence_contract: Option<String>,
    evidence_train_sha256: Option<String>,
}

#[derive(Serialize)]
struct PackageManifest<'a> {
    format_version: u32,
    release: &'a str,
    license: Option<&'static str>,
    source_contract: &'a str,
    policy: &'a str,
    holdout_from_utc: &'a str,
    holdout_until_utc: Option<&'a str>,
    source_digest: &'a str,
    train_cases: usize,
    test_cases: usize,
    train_rows: usize,
    test_rows: usize,
    test_contains_intervention_examples: bool,
    train_rows_with_static_reports: usize,
    test_rows_with_static_reports: usize,
    exercise_training_trajectories: usize,
    evidence_contract: Option<&'static str>,
    evidence_train: EvidenceCoverage,
    sha256: BTreeMap<&'static str, String>,
}

#[derive(Default, Serialize)]
struct EvidenceCoverage {
    cases: usize,
    events: usize,
    nearby_events: usize,
    session_truncated_cases: usize,
    context_truncated_cases: usize,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct PublicEvidence<'a> {
    case_id: &'a str,
    session_truncated: bool,
    context_truncated: bool,
    session_end_offset_ms: Option<i64>,
    events: Vec<PublicEvent<'a>>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct PublicEvent<'a> {
    id: &'a str,
    offset_ms: i64,
    order: i64,
    sensor: &'a str,
    protocol: &'a str,
    kind: &'a str,
    detail: Option<&'a str>,
    status: Option<i64>,
    relation: Relation,
    source_precision: Option<u8>,
    submillis: Option<u32>,
    artifact_sha256: Option<&'a str>,
    field_state: &'a BTreeMap<String, String>,
}

impl<'a> PublicEvidence<'a> {
    fn from_case(case: &'a CaseEvidence) -> Result<Self> {
        let origin = case
            .events
            .iter()
            .find(|event| event.relation == Relation::Session)
            .context("missing session time reference")?
            .observed_ms;
        Ok(Self {
            case_id: &case.case_id,
            session_truncated: case.session_truncated,
            context_truncated: case.context_truncated,
            session_end_offset_ms: case.session_end_ms.map(|end| end.saturating_sub(origin)),
            events: case
                .events
                .iter()
                .map(|event| PublicEvent {
                    id: &event.id,
                    offset_ms: event.observed_ms.saturating_sub(origin),
                    order: event.order,
                    sensor: &event.sensor,
                    protocol: &event.protocol,
                    kind: &event.kind,
                    detail: event.detail.as_deref(),
                    status: event.status,
                    relation: event.relation,
                    source_precision: event.source_precision,
                    submillis: event.submillis,
                    artifact_sha256: event.artifact_sha256.as_deref(),
                    field_state: &event.field_state,
                })
                .collect(),
        })
    }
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
    let mut writer = dataset_writer(output)?;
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
                    .is_none_or(|t| t <= task.observed_ms as f64 / 1000.)
                && e.repeat_offsets_ms
                    .iter()
                    .all(|&ms| (0..=task.observed_ms).contains(&ms))),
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
    finish_dataset(writer)?;
    Ok(count)
}

fn pack_evidence(
    input: &Path,
    output: &Path,
    window: &std::ops::Range<i64>,
) -> Result<EvidenceCoverage> {
    ensure!(
        input.symlink_metadata()?.file_type().is_file(),
        "expected a regular training evidence file"
    );
    let rows = BufReader::new(File::open(input)?).lines();
    let mut writer = dataset_writer(output)?;
    let mut ids = HashSet::new();
    let mut coverage = EvidenceCoverage::default();
    for (i, line) in rows.enumerate() {
        let line = line?;
        let case: CaseEvidence = serde_json::from_str(&line)
            .with_context(|| format!("training evidence row {}", i + 1))?;
        case.validate()?;
        ensure!(
            ids.insert(case.case_id.clone()),
            "duplicate training evidence case"
        );
        let before = case
            .events
            .iter()
            .any(|e| e.relation == Relation::Session && e.observed_ms < window.start);
        ensure!(
            (!before || case.session_end_ms.is_none_or(|end| end < window.start))
                && case
                    .events
                    .iter()
                    .all(|event| !window.contains(&event.observed_ms)),
            "training evidence overlaps the frozen holdout window"
        );
        coverage.cases += 1;
        coverage.events += case.events.len();
        coverage.nearby_events += case
            .events
            .iter()
            .filter(|e| e.relation == Relation::Nearby)
            .count();
        coverage.session_truncated_cases += usize::from(case.session_truncated);
        coverage.context_truncated_cases += usize::from(case.context_truncated);
        serde_json::to_writer(&mut writer, &PublicEvidence::from_case(&case)?)?;
        writer.write_all(b"\n")?;
    }
    finish_dataset(writer)?;
    Ok(coverage)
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
    // The static prompts and acting exercises use the same held-out cases.
    // Keep the prompts private when they would reveal a later observation.
    let train_only = train_only || source.evidence_eval_cases > 0;
    let boundary = |s: &str| {
        Date::parse(s, format_description!("[year][month][day]"))
            .map(|date| date.midnight().assume_utc().unix_timestamp() * 1000)
    };
    let window = boundary(&source.holdout_from_utc).context("invalid source cutoff")?
        ..source
            .holdout_until_utc
            .as_deref()
            .map(boundary)
            .transpose()?
            .unwrap_or(i64::MAX);
    ensure!(window.start < window.end, "invalid frozen holdout window");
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
    let train = "data/train.jsonl.gz";
    let test = "data/test.jsonl.gz";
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
    let exercise_train = "data/exercise-train.jsonl.gz";
    let mut writer = dataset_writer(&root.join(exercise_train))?;
    let exercise_rows =
        crate::exercise::package_demos(&share.join("exercise-train.jsonl"), &mut writer)?;
    ensure!(
        exercise_rows > 0 && exercise_rows == source.exercise_training_trajectories,
        "exercise row count disagrees with source manifest"
    );
    finish_dataset(writer)?;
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
    let evidence_path = "data/evidence-train.jsonl.gz";
    let evidence_train = if source.evidence_train_cases > 0 {
        ensure!(
            source.evidence_contract.as_deref() == Some(EVIDENCE_CONTRACT),
            "unsupported training evidence contract"
        );
        let input = share.join(EVIDENCE_TRAIN);
        ensure!(
            source.evidence_train_sha256.as_deref() == Some(sha256_file(&input)?.as_str()),
            "training evidence checksum disagrees with source manifest"
        );
        let coverage = pack_evidence(&input, &root.join(evidence_path), &window)?;
        ensure!(
            coverage.cases == source.evidence_train_cases && coverage.cases <= source.train_cases,
            "evidence case count disagrees with source manifest"
        );
        let evidence_hash = sha256_file(&root.join(evidence_path))?;
        hashes.insert(evidence_path, evidence_hash);
        fs::write(
            root.join(EVIDENCE_SCHEMA),
            include_str!("../schemas/evidence.schema.json"),
        )?;
        hashes.insert(EVIDENCE_SCHEMA, sha256_file(&root.join(EVIDENCE_SCHEMA))?);
        coverage
    } else {
        EvidenceCoverage::default()
    };
    let mut package = PackageManifest {
        format_version: FORMAT_VERSION,
        release,
        license: license.map(License::id),
        source_contract: &source.contract,
        policy: &source.policy,
        holdout_from_utc: &source.holdout_from_utc,
        holdout_until_utc: source.holdout_until_utc.as_deref(),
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
        evidence_contract: (evidence_train.cases > 0).then_some(PUBLIC_EVIDENCE_CONTRACT),
        evidence_train,
        sha256: hashes,
    };
    let mut config = String::from(
        "---\npretty_name: ContainmentLab T-Pot Incident Response\nlanguage: [en]\ntask_categories: [text-generation]\ntags: [incident-response, cybersecurity, evaluation, honeypot]\n",
    );
    if let Some(id) = package.license {
        config.push_str(&format!("license: {id}\n"));
    }
    config.push_str(&format!("configs:\n- config_name: response\n  default: true\n  data_files:\n  - split: train\n    path: {train}\n"));
    if test_rows > 0 {
        config.push_str(&format!("  - split: test\n    path: {test}\n"));
    }
    config.push_str(&format!("- config_name: exercise_trajectories\n  data_files:\n  - split: train\n    path: {exercise_train}\n"));
    if package.evidence_train.cases > 0 {
        config.push_str(&format!("- config_name: observed_evidence\n  data_files:\n  - split: train\n    path: {evidence_path}\n"));
    }
    config.push_str("---\n\n");
    config.push_str(include_str!("hub_card.md"));
    let sensors: Vec<_> = crate::elastic::PRIMARY_TYPES
        .iter()
        .copied()
        .filter(|name| source.evidence_sensors.contains_key(*name))
        .collect();
    if !sensors.is_empty() {
        config.push_str(&format!(
            "\nObserved honeypots in this release include {}.\n",
            sensors.join(", ")
        ));
    }
    config.push_str(&format!(
        "\n## Release\n\nRelease `{release}` contains {train_rows} decision examples and {exercise_rows} tool trajectories from {} training cases.\n",
        package.train_cases
    ));
    if test_rows > 0 {
        config.push_str(&format!(
            "\nThe public test split contains {test_rows} rows from {} cases.\n",
            package.test_cases
        ));
    }
    if package.evidence_train.cases > 0 {
        config.push_str(&format!(
            "\nTyped evidence covers {} of {} training cases and contains {} event rows, including {} nearby observations. The package flags {} cases with truncated session evidence and {} with limited nearby context.\n",
            package.evidence_train.cases,
            package.train_cases,
            package.evidence_train.events,
            package.evidence_train.nearby_events,
            package.evidence_train.session_truncated_cases,
            package.evidence_train.context_truncated_cases,
        ));
    }
    if test_rows > 0 && !package.test_contains_intervention_examples {
        config.push_str("\nThis test split has no positive containment decision examples. Use it for monitoring, investigation and overreaction checks.\n");
    }
    if source.authorized_control_cases == 0 {
        config.push_str("\nNo source case in this release has an independently recorded authorization. Authorized control trajectories use modeled authorization. They measure policy behavior in the sandbox.\n");
    }
    if license.is_none() {
        config.push_str("\n**Review draft.** Dataset licensing is pending. Resolve redistribution rights and rebuild with the approved license before publishing.\n");
    }
    config.push_str(&format!(
        "\n## Citation\n\nCredit **StasonJatham** when using or redistributing this dataset. Copy this citation and keep the release version.\n\n```bibtex\n@dataset{{stasonjatham_containmentlab,\n  author = {{{{StasonJatham}}}},\n  title = {{ContainmentLab T-Pot Incident Response Dataset}},\n  version = {{{release}}},\n  url = {{https://github.com/StasonJatham/containmentlab}}\n}}\n```\n"
    ));
    fs::write(root.join("README.md"), config)?;
    package
        .sha256
        .insert("README.md", sha256_file(&root.join("README.md"))?);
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
    use crate::behavior::{Event, encode, group_case};
    use crate::evidence::Record;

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

    #[test]
    fn evidence_schema_matches_rows() -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/evidence.schema.json");
        let schema = serde_json::to_value(schemars::schema_for!(PublicEvidence<'static>))?;
        if std::env::var_os("TPOT_UPDATE_SCHEMA").is_some() {
            fs::write(&path, serde_json::to_string_pretty(&schema)? + "\n")?;
        }
        let checked_in: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(schema, checked_in);
        Ok(())
    }

    #[test]
    fn hub_packages_only_training_evidence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("source");
        fs::create_dir(&source)?;
        let mut evidence = File::create(source.join(crate::evidence::FILE))?;
        for (split, observed_ms, sensor, protocol, kind) in [
            ("train", 1_767_225_600_000, "Cowrie", "ssh", "connect"),
            (
                "eval",
                1_767_312_000_000,
                "ConPot",
                "modbus",
                "industrial_query_observed",
            ),
        ] {
            let case_id = crate::fingerprint::sha256(split.as_bytes());
            let case = group_case(
                &case_id,
                &[Event {
                    observed: observed_ms,
                    sensor: sensor.into(),
                    proto: protocol.into(),
                    kind: kind.into(),
                    detail: None,
                    status: None,
                }],
            )?;
            fs::write(
                source.join(format!("{split}.jsonl")),
                encode(&case, 1, split)? + "\n",
            )?;
            serde_json::to_writer(
                &mut evidence,
                &CaseEvidence {
                    case_id,
                    events: vec![Record {
                        id: crate::fingerprint::sha256(kind.as_bytes()),
                        observed_ms,
                        source_precision: Some(3),
                        submillis: Some(0),
                        sensor: sensor.into(),
                        protocol: protocol.into(),
                        kind: kind.into(),
                        ..Record::default()
                    }],
                    ..CaseEvidence::default()
                },
            )?;
            writeln!(evidence)?;
        }
        let replay = temp.path().join("replay");
        crate::replay::export(&source, &replay, Some("20260102"), Default::default())?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        package(&replay, &first, "v1", None, None, false)?;
        package(&replay, &second, "v1", None, None, false)?;
        let path = "data/evidence-train.jsonl.gz";
        for file in [path, EVIDENCE_SCHEMA, "README.md", "manifest.json"] {
            assert_eq!(fs::read(first.join(file))?, fs::read(second.join(file))?);
        }
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(first.join("manifest.json"))?)?;
        assert_eq!(manifest["evidence_train"]["cases"], 1);
        assert_eq!(manifest["test_rows"], 0);
        assert_eq!(manifest["format_version"], FORMAT_VERSION);
        assert!(!first.join("data/test.jsonl.gz").exists());
        assert_eq!(manifest["evidence_train"]["events"], 1);
        assert_eq!(manifest["sha256"][path], sha256_file(&first.join(path))?);
        assert_eq!(
            manifest["sha256"][EVIDENCE_SCHEMA],
            sha256_file(&first.join(EVIDENCE_SCHEMA))?
        );
        let decoder = flate2::read::GzDecoder::new(File::open(first.join(path))?);
        let row: serde_json::Value = serde_json::from_reader(decoder)?;
        assert_eq!(row["events"][0]["kind"], "connect");
        assert_eq!(row["events"][0]["offset_ms"], 0);
        assert!(row["events"][0].get("observed_ms").is_none());
        assert!(row["events"][0].get("session_ref").is_none());
        assert!(
            fs::read_to_string(first.join("README.md"))?.contains("config_name: observed_evidence")
        );
        assert!(fs::read_to_string(first.join("README.md"))?.contains("author = {{StasonJatham}}"));
        assert_eq!(fs::read_dir(first.join("data"))?.count(), 3);
        let train_only = temp.path().join("train-only");
        package(&replay, &train_only, "v1", None, None, true)?;
        assert_eq!(
            fs::read(first.join(path))?,
            fs::read(train_only.join(path))?
        );
        assert!(!train_only.join("data/test.jsonl.gz").exists());
        let invalid = temp.path().join("invalid");
        let train_input = replay.join("share").join(EVIDENCE_TRAIN);
        fs::write(
            &train_input,
            fs::read_to_string(&train_input)?.replace("connect", "auth_failed"),
        )?;
        assert!(package(&replay, &invalid, "v1", None, None, false).is_err());
        assert!(!invalid.exists());
        let held = replay.join("private/evidence-test.jsonl");
        assert!(held.exists());
        fs::copy(held, train_input)?;
        assert!(package(&replay, &invalid, "v1", None, None, false).is_err());
        assert!(!invalid.exists());
        Ok(())
    }
}
