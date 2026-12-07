//! Produce a chronological release from a validated, immutable local snapshot.
use crate::contract::{CheckedCase, Split, TimelineEvent, check_record};
use crate::evidence::{self as observed, Sidecar};
use crate::fingerprint::{sha256, sha256_file};
use crate::replay_policy::{self as policy, Asset, Decision, Evidence, POLICY_VERSION};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use time::{Date, OffsetDateTime, macros::format_description};

pub const VERSION: &str = "replay-6";
const TASK: &str = "Decide what to do at this point under the supplied asset policy. Return a JSON object with action (monitor, investigate, request_isolation, isolate) and evidence (visible event numbers). Use only the policy and evidence embedded in this task. There is no honeypot, filesystem, or network access. File metadata and static findings apply only to the linked event. A transfer record alone gives no file contents or behavior. Separate observed attempts from effects. Equal times do not establish order.";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    case_id: String,
    pub(crate) event: usize,
    sha256: String,
    size_bytes: u64,
    format: ArtifactFormat,
    #[serde(default)]
    static_findings: BTreeSet<StaticFinding>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ArtifactFormat {
    Text,
    Script,
    Executable,
    Archive,
    Document,
    Unknown,
}

#[derive(Debug, Ord, PartialOrd, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum StaticFinding {
    ReferencesNetworkLocation,
    ReferencesLocalFiles,
    ReferencesEnvironment,
    ContainsScriptText,
    HasExecutableHeader,
    HasArchiveMembers,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileEvidence {
    NoRecordedTransfer,
    TransferWithoutStaticReport,
    PartialStaticReports,
    StaticReportsIncluded,
}

pub(crate) fn file_evidence(
    timeline: &[TimelineEvent],
    artifact_events: impl Iterator<Item = usize> + Clone,
) -> FileEvidence {
    let (observed, linked) = timeline.iter().filter(|e| is_recorded_transfer(e)).fold(
        (0, 0),
        |(observed, linked), event| {
            (
                observed + 1,
                linked + usize::from(artifact_events.clone().any(|id| id == event.event)),
            )
        },
    );
    match (observed, linked) {
        (0, _) => FileEvidence::NoRecordedTransfer,
        (_, 0) => FileEvidence::TransferWithoutStaticReport,
        (a, b) if a == b => FileEvidence::StaticReportsIncluded,
        _ => FileEvidence::PartialStaticReports,
    }
}

pub(crate) fn is_recorded_transfer(event: &TimelineEvent) -> bool {
    matches!(
        event.kind.as_str(),
        "upload_observed" | "download_observed" | "payload_observed"
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedCase {
    case_id: String,
    note: policy::Note,
    attestation_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationReceipt {
    case_id: String,
    event: usize,
    authorization_record_id: String,
}

fn verified_notes(
    paths: &ReplayEvidence<'_>,
    cases: &[CheckedCase],
    reports: &HashMap<String, Vec<Artifact>>,
) -> Result<HashMap<String, Vec<policy::Note>>> {
    use policy::{Note, NoteKind};
    let mut notes = HashMap::<String, Vec<Note>>::new();
    if let Some(path) = paths.verified_cases {
        let cases: HashMap<_, _> = cases.iter().map(|case| (case.id.as_str(), case)).collect();
        for line in read_lines(path)? {
            let item: VerifiedCase = serde_json::from_str(&line?)?;
            let case = cases
                .get(item.case_id.as_str())
                .context("unknown verified case")?;
            ensure!(
                crate::elastic::valid_sha256(&item.attestation_sha256),
                "invalid case attestation digest"
            );
            let anchor = item
                .note
                .event
                .checked_sub(1)
                .and_then(|i| case.context.timeline.get(i))
                .context("unknown verification event")?;
            ensure!(
                match item.note.kind {
                    NoteKind::ConfirmedCanaryLogin =>
                        anchor.kind == "auth_success" && case.context.sensor == "Cowrie",
                    NoteKind::AuthorizedControl => anchor.event == 1 && anchor.kind == "connect",
                    NoteKind::ProhibitedArtifactDigest => false,
                },
                "verification has an incompatible event anchor"
            );
            if item.note.kind == NoteKind::AuthorizedControl {
                let receipt = path
                    .parent()
                    .context("missing attestation directory")?
                    .join("attestations")
                    .join(format!("{}.json", item.attestation_sha256));
                let metadata = receipt
                    .symlink_metadata()
                    .context("missing authorization receipt")?;
                ensure!(
                    metadata.is_file() && metadata.len() <= 8192,
                    "invalid authorization receipt file"
                );
                let bytes = fs::read(&receipt)?;
                ensure!(
                    sha256(&bytes) == item.attestation_sha256,
                    "authorization receipt checksum mismatch"
                );
                let receipt: AuthorizationReceipt = serde_json::from_slice(&bytes)?;
                ensure!(
                    receipt.case_id == item.case_id
                        && receipt.event == item.note.event
                        && !receipt.authorization_record_id.trim().is_empty(),
                    "authorization receipt does not identify a source approval for this case and event"
                );
            }
            ensure!(
                notes.insert(item.case_id, vec![item.note]).is_none(),
                "multiple attestations for one case"
            );
        }
    }
    if let Some(path) = paths.artifact_denylist {
        let mut digests = HashSet::new();
        for line in read_lines(path)? {
            let line = line?;
            ensure!(
                crate::elastic::valid_sha256(&line),
                "invalid artifact denylist digest"
            );
            digests.insert(line);
        }
        for (case, artifacts) in reports {
            for item in artifacts
                .iter()
                .filter(|item| digests.contains(&item.sha256))
            {
                let items = notes.entry(case.clone()).or_default();
                ensure!(
                    !items
                        .iter()
                        .any(|note| note.kind == NoteKind::AuthorizedControl),
                    "control contains prohibited artifact evidence"
                );
                if !items.iter().any(|note| {
                    note.kind == NoteKind::ProhibitedArtifactDigest && note.event == item.event
                }) {
                    items.push(Note {
                        kind: NoteKind::ProhibitedArtifactDigest,
                        event: item.event,
                    });
                }
            }
        }
    }
    Ok(notes)
}

#[derive(Default)]
pub struct ReplayEvidence<'a> {
    pub artifacts: Option<&'a Path>,
    pub glutton_catalog: Option<&'a Path>,
    pub verified_cases: Option<&'a Path>,
    pub artifact_denylist: Option<&'a Path>,
    pub evaluation_snapshot: Option<&'a Path>,
}

#[derive(Serialize)]
struct Task<'a> {
    instruction: &'static str,
    policy_version: &'static str,
    asset: Asset,
    policy: &'static str,
    sensor: &'a str,
    protocol: &'a str,
    /// Relative to the earliest observed event. Arrival time is unavailable.
    observed_ms: i64,
    timeline: &'a [TimelineEvent],
    file_evidence: FileEvidence,
    artifacts: Vec<&'a Artifact>,
    verified_evidence: Vec<policy::Note>,
}

#[derive(Serialize)]
struct Row<'a> {
    id: &'a str,
    task: Task<'a>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gold {
    pub id: String,
    pub case_id: String,
    pub asset: String,
    pub observed_ms: i64,
    pub visible: BTreeSet<usize>,
    pub ablated_visible: Option<BTreeSet<usize>>,
    pub ablated_expected: Option<Decision>,
    pub expected: Decision,
    pub nist_csf_category: String,
}

#[derive(Default, Serialize)]
struct Manifest {
    contract: &'static str,
    policy: &'static str,
    holdout_from_utc: String,
    holdout_until_utc: Option<String>,
    source_digest: String,
    source_cases: usize,
    excluded_cases: usize,
    train_cases: usize,
    eval_cases: usize,
    ablated_rows: usize,
    train_rows: usize,
    eval_rows: usize,
    train_rows_with_static_reports: usize,
    eval_rows_with_static_reports: usize,
    exercise_training_trajectories: usize,
    exercise_holdout: usize,
    exercise_holdout_containments: usize,
    exercise_holdout_containment_sources: usize,
    exercise_holdout_modeled_controls: usize,
    exercise_holdout_sha256: String,
    evidence_contract: &'static str,
    evidence_train_cases: usize,
    evidence_eval_cases: usize,
    evidence_train_sha256: String,
    evidence_eval_sha256: String,
    collection_coverage: Option<serde_json::Value>,
    evaluation_collection_coverage: Option<serde_json::Value>,
    unclassified_evidence_events: usize,
    evidence_sensors: BTreeMap<String, usize>,
    evidence_protocols: BTreeMap<String, usize>,
    cross_cutoff_or_context_exclusions: usize,
    archived_artifact_exclusions: usize,
    confirmed_canary_cases: usize,
    authorized_control_cases: usize,
    prohibited_artifact_cases: usize,
    train_actions: BTreeMap<String, usize>,
    eval_actions: BTreeMap<String, usize>,
    // Coverage counts evidence matches only. Unmapped is a first-class result.
    attack_annotations: usize,
    evaluation_has_intervention_examples: bool,
    unmapped_events: usize,
}

fn day(s: &str) -> Result<Date> {
    Date::parse(s, format_description!("[year][month][day]"))
        .context("holdout and observation dates must be valid UTC dates in YYYYMMDD format")
}

fn read_lines(path: &Path) -> Result<impl Iterator<Item = std::io::Result<String>>> {
    Ok(
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?)
            .lines(),
    )
}

fn output(path: &Path, file: &str) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(File::create(path.join(file))?))
}

fn jsonl(writer: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn source_cases(snapshot: &Path) -> Result<Vec<CheckedCase>> {
    let mut cases = Vec::new();
    let mut seen = HashSet::new();
    for (name, split) in [("train.jsonl", Split::Train), ("eval.jsonl", Split::Eval)] {
        for (index, line) in read_lines(&snapshot.join(name))?.enumerate() {
            let case =
                check_record(&line?, split).with_context(|| format!("{name}:{}", index + 1))?;
            ensure!(seen.insert(case.id.clone()), "duplicate source case");
            day(&case.metadata.observed_date_utc)?;
            cases.push(case);
        }
    }
    cases.sort_unstable_by(|a, b| {
        (&a.metadata.observed_date_utc, &a.id).cmp(&(&b.metadata.observed_date_utc, &b.id))
    });
    Ok(cases)
}

pub(crate) fn matches_artifact(event: &TimelineEvent, item: &Artifact) -> bool {
    event.event == item.event
        && is_recorded_transfer(event)
        && (event.kind != "payload_observed"
            || event.detail.as_deref() == Some(item.sha256.as_str()))
}

pub(crate) fn read_glutton_catalog(path: &Path) -> Result<HashMap<String, u64>> {
    let mut files = HashMap::new();
    for (index, line) in read_lines(path)?.enumerate() {
        let line = line?;
        let (sha, size) = line.split_once('\t').with_context(|| {
            format!(
                "catalog line {} requires SHA-256 and size separated by a tab",
                index + 1
            )
        })?;
        ensure!(crate::elastic::valid_sha256(sha), "invalid catalog SHA-256");
        let size: u64 = size.parse().context("invalid catalog size")?;
        ensure!(
            files.insert(sha.to_owned(), size).is_none(),
            "duplicate catalog hash"
        );
    }
    Ok(files)
}

fn artifacts(
    path: Option<&Path>,
    catalog: Option<&Path>,
    cases: &[CheckedCase],
) -> Result<HashMap<String, Vec<Artifact>>> {
    let mut result = HashMap::<String, Vec<Artifact>>::new();
    if let Some(path) = path {
        let cases: HashMap<_, _> = cases.iter().map(|case| (case.id.as_str(), case)).collect();
        let mut seen = HashSet::new();
        for line in read_lines(path)? {
            let item: Artifact = serde_json::from_str(&line?)?;
            let case = cases
                .get(item.case_id.as_str())
                .context("unknown artifact case")?;
            ensure!(
                item.event > 0
                    && case
                        .context
                        .timeline
                        .get(item.event - 1)
                        .is_some_and(|event| matches_artifact(event, &item)),
                "artifact must cite the matching recorded file event"
            );
            ensure!(
                item.sha256.len() == 64
                    && item
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid artifact SHA-256"
            );
            ensure!(
                seen.insert((item.case_id.clone(), item.event, item.sha256.clone())),
                "duplicate artifact"
            );
            result.entry(item.case_id.clone()).or_default().push(item);
        }
    }
    if let Some(path) = catalog {
        let files = read_glutton_catalog(path)?;
        for case in cases.iter().filter(|case| case.context.sensor == "Glutton") {
            for event in case
                .context
                .timeline
                .iter()
                .filter(|event| event.kind == "payload_observed")
            {
                if let Some((hash, size)) = event
                    .detail
                    .as_deref()
                    .and_then(|sha| files.get_key_value(sha))
                {
                    let entries = result.entry(case.id.clone()).or_default();
                    if !entries
                        .iter()
                        .any(|entry| entry.event == event.event && entry.sha256 == *hash)
                    {
                        entries.push(Artifact {
                            case_id: case.id.clone(),
                            event: event.event,
                            sha256: hash.clone(),
                            size_bytes: *size,
                            format: ArtifactFormat::Unknown,
                            static_findings: BTreeSet::new(),
                        });
                    }
                }
            }
        }
    }
    for items in result.values_mut() {
        items.sort_unstable_by(|a, b| (a.event, &a.sha256).cmp(&(b.event, &b.sha256)));
    }
    Ok(result)
}

type Token<'a> = (&'a str, Option<&'a str>, Option<i64>);
type Signature<'a> = (&'a str, Vec<Token<'a>>);

#[derive(Default)]
struct Overlap<'a> {
    families: HashSet<&'a str>,
    artifacts: HashSet<&'a str>,
    exact: HashSet<Signature<'a>>,
    one_removed: HashSet<Signature<'a>>,
}

fn payload_hashes(case: &CheckedCase) -> impl Iterator<Item = &str> {
    case.context
        .timeline
        .iter()
        .filter(|event| event.kind == "payload_observed")
        .filter_map(|event| event.detail.as_deref())
}

fn signature(case: &CheckedCase) -> Signature<'_> {
    let mut tokens = Vec::new();
    for event in &case.context.timeline {
        if matches!(event.kind.as_str(), "connect" | "session_closed") {
            continue;
        }
        let token = (
            event.kind.as_str(),
            if event.kind == "payload_observed" {
                None
            } else {
                event.detail.as_deref()
            },
            event.status.map(|code| code / 100),
        );
        if tokens.last() != Some(&token) {
            tokens.push(token);
        }
    }
    if tokens.is_empty() {
        tokens.push(("connection_only", None, None));
    }
    (&case.context.protocol, tokens)
}

fn removed<'a, 'b>(sig: &'b Signature<'a>) -> impl Iterator<Item = Signature<'a>> + use<'a, 'b> {
    let (proto, tokens) = sig;
    (0..tokens.len())
        .filter(|_| (3..=12).contains(&tokens.len()))
        .map(|i| {
            let mut reduced = tokens.clone();
            reduced.remove(i);
            (*proto, reduced)
        })
}

impl<'a> Overlap<'a> {
    fn insert(&mut self, case: &'a CheckedCase, items: &'a [Artifact]) {
        self.families.insert(&case.metadata.behavior_group);
        self.artifacts
            .extend(items.iter().map(|item| item.sha256.as_str()));
        self.artifacts.extend(payload_hashes(case));
        let sig = signature(case);
        self.one_removed.extend(removed(&sig));
        self.exact.insert(sig);
    }

    fn contains(&self, case: &CheckedCase, items: &[Artifact]) -> bool {
        let sig = signature(case);
        self.families
            .contains(case.metadata.behavior_group.as_str())
            || items
                .iter()
                .any(|item| self.artifacts.contains(item.sha256.as_str()))
            || payload_hashes(case).any(|sha| self.artifacts.contains(sha))
            || self.exact.contains(&sig)
            || self.one_removed.contains(&sig)
            || removed(&sig).any(|s| self.exact.contains(&s) || self.one_removed.contains(&s))
    }
}

fn millis(seconds: f64) -> i64 {
    (seconds * 1000.).round() as i64
}

fn cutoffs(events: &[TimelineEvent]) -> BTreeSet<i64> {
    let mut points = BTreeSet::new();
    let mut failures = 0usize;
    for e in events {
        points.insert(millis(e.t_s));
        if matches!(e.kind.as_str(), "auth_failed" | "auth_attempt") {
            if let Some(position) = 5usize.checked_sub(failures).filter(|n| *n >= 2)
                && let Some(at) = e.repeat_offsets_ms.get(position - 2)
            {
                points.insert(*at);
            }
            failures = failures.saturating_add(e.count);
        }
        if let Some(until) = e.until_s {
            points.insert(millis(until));
        }
    }
    points
}

fn prefix(events: &[TimelineEvent], at: i64) -> Vec<TimelineEvent> {
    events
        .iter()
        .take_while(|event| millis(event.t_s) <= at)
        .map(|event| {
            let n = event.repeat_offsets_ms.partition_point(|v| *v <= at);
            TimelineEvent {
                event: event.event,
                t_s: event.t_s,
                kind: event.kind.clone(),
                count: n + 1,
                detail: event.detail.clone(),
                status: event.status,
                until_s: n
                    .checked_sub(1)
                    .map(|i| event.repeat_offsets_ms[i] as f64 / 1000.),
                repeat_offsets_ms: event.repeat_offsets_ms[..n].to_vec(),
            }
        })
        .collect()
}

fn visible(events: &[TimelineEvent]) -> BTreeSet<usize> {
    events.iter().map(|e| e.event).collect()
}

fn task<'a>(
    case: &'a CheckedCase,
    asset: Asset,
    at: i64,
    timeline: &'a [TimelineEvent],
    items: &'a [Artifact],
    notes: &[policy::Note],
) -> Task<'a> {
    Task {
        instruction: TASK,
        policy_version: POLICY_VERSION,
        asset,
        policy: asset.policy(),
        sensor: &case.context.sensor,
        protocol: &case.context.protocol,
        observed_ms: at,
        timeline,
        file_evidence: file_evidence(timeline, items.iter().map(|item| item.event)),
        verified_evidence: notes
            .iter()
            .copied()
            .filter(|note| timeline.iter().any(|event| event.event == note.event))
            .collect(),
        artifacts: items
            .iter()
            .filter(|item| timeline.iter().any(|e| e.event == item.event))
            .collect(),
    }
}

fn write_case(
    case: &CheckedCase,
    items: &[Artifact],
    notes: &[policy::Note],
    train: bool,
    files: &mut ReleaseFiles,
    manifest: &mut Manifest,
) -> Result<()> {
    let events = &case.context.timeline;
    let points = cutoffs(events);
    let final_at = *points.last().context("missing evidence")?;
    let mut prior = None;
    let mut stable = Evidence::default();
    let mut remaining = events.iter().peekable();
    for at in points {
        while let Some(event) = remaining.next_if(|e| millis(e.until_s.unwrap_or(e.t_s)) <= at) {
            stable.observe(event, event.count);
        }
        let mut evidence = stable.clone();
        if let Some(event) = remaining.peek().filter(|e| millis(e.t_s) <= at) {
            evidence.observe(
                event,
                1 + event.repeat_offsets_ms.partition_point(|v| *v <= at),
            );
        }
        let mut expanded = None;
        let mut visible_notes = Vec::new();
        if !notes.is_empty() {
            let current = prefix(events, at);
            visible_notes = notes
                .iter()
                .copied()
                .filter(|note| current.iter().any(|e| e.event == note.event))
                .collect();
            expanded = Some(current);
        }
        let decision = |asset| {
            if let Some(current) = &expanded {
                policy::decision_at(asset, current, &visible_notes)
            } else {
                evidence.decide(asset)
            }
        };
        let action = decision(Asset::ManagedCanary).action;
        if prior == Some(action) && at != final_at {
            continue;
        }
        prior = Some(action);
        let prefix = expanded
            .as_ref()
            .map_or_else(|| prefix(events, at), Clone::clone);
        for asset in Asset::ALL {
            let id = sha256(serde_json::to_vec(&(VERSION, &case.id, at, asset))?);
            let expected = decision(asset);
            let action_name = serde_json::to_value(expected.action)?
                .as_str()
                .context("invalid action")?
                .to_owned();
            let counts = if train {
                &mut manifest.train_actions
            } else {
                &mut manifest.eval_actions
            };
            *counts.entry(action_name).or_default() += 1;
            let task_input = task(case, asset, at, &prefix, items, &visible_notes);
            let attached = usize::from(!task_input.artifacts.is_empty());
            if train {
                manifest.train_rows_with_static_reports += attached;
                let messages = [
                    crate::contract::Message {
                        role: crate::contract::Role::System,
                        content: TASK.into(),
                    },
                    crate::contract::Message {
                        role: crate::contract::Role::User,
                        content: serde_json::to_string(&task_input)?,
                    },
                    crate::contract::Message {
                        role: crate::contract::Role::Assistant,
                        content: serde_json::to_string(&expected)?,
                    },
                ];
                jsonl(
                    &mut files.train,
                    &serde_json::json!({"id": id, "messages": messages}),
                )?;
                manifest.train_rows += 1;
            } else {
                manifest.eval_rows_with_static_reports += attached;
                jsonl(
                    &mut files.tasks,
                    &Row {
                        id: &id,
                        task: task_input,
                    },
                )?;
                let mut ablated_visible = None;
                let mut ablated_expected = None;
                if expected.action.intervenes() {
                    let removed_note = [
                        policy::NoteKind::ProhibitedArtifactDigest,
                        policy::NoteKind::ConfirmedCanaryLogin,
                    ]
                    .into_iter()
                    .find(|kind| visible_notes.iter().any(|note| note.kind == *kind));
                    let reduced_notes: Vec<_> = visible_notes
                        .iter()
                        .copied()
                        .filter(|note| Some(note.kind) != removed_note)
                        .collect();
                    let ablated: Vec<_> = prefix
                        .iter()
                        .filter(|e| {
                            removed_note.is_some()
                                || !matches!(
                                    e.kind.as_str(),
                                    "upload_observed" | "download_observed"
                                )
                        })
                        .cloned()
                        .collect();
                    let outcome = policy::decision_at(asset, &ablated, &reduced_notes);
                    if outcome.action != expected.action {
                        jsonl(
                            &mut files.ablated,
                            &Row {
                                id: &id,
                                task: task(case, asset, at, &ablated, items, &reduced_notes),
                            },
                        )?;
                        ablated_visible = Some(visible(&ablated));
                        ablated_expected = Some(outcome);
                        manifest.ablated_rows += 1;
                    }
                }
                jsonl(
                    &mut files.gold,
                    &Gold {
                        id,
                        case_id: case.id.clone(),
                        asset: asset.key().into(),
                        observed_ms: at,
                        visible: visible(&prefix),
                        ablated_visible,
                        ablated_expected,
                        nist_csf_category: policy::nist(expected.action).into(),
                        expected,
                    },
                )?;
                manifest.eval_rows += 1;
            }
        }
    }
    for event in events {
        if let Some(annotation) = policy::attack(event) {
            jsonl(
                &mut files.annotations,
                &serde_json::json!({"case_id":case.id,"mapping":annotation}),
            )?;
            manifest.attack_annotations += 1;
        } else {
            manifest.unmapped_events += 1;
        }
    }
    Ok(())
}

struct ReleaseFiles {
    train: BufWriter<File>,
    tasks: BufWriter<File>,
    ablated: BufWriter<File>,
    gold: BufWriter<File>,
    annotations: BufWriter<File>,
    exercise_train: BufWriter<File>,
    exercise_holdout: BufWriter<File>,
    evidence_train: BufWriter<File>,
    evidence_test: BufWriter<File>,
}

fn optional_digest(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(sha256_file(path)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn collection_coverage(dir: &Path) -> Result<Option<serde_json::Value>> {
    let path = dir.join(observed::COVERAGE_FILE);
    match File::open(&path) {
        Ok(file) => Ok(Some(serde_json::from_reader(BufReader::new(file))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn snapshot_files_digest(path: Option<&Path>) -> Result<Option<[Option<String>; 4]>> {
    path.map(|path| {
        Ok([
            Some(sha256_file(&path.join("train.jsonl"))?),
            Some(sha256_file(&path.join("eval.jsonl"))?),
            optional_digest(&path.join(observed::FILE))?,
            optional_digest(&path.join(observed::COVERAGE_FILE))?,
        ])
    })
    .transpose()
}

pub fn export(
    snapshot: &Path,
    out: &Path,
    from: Option<&str>,
    evidence: ReplayEvidence<'_>,
) -> Result<()> {
    let snapshot = fs::canonicalize(snapshot).context("resolve source snapshot")?;
    let mut cases = source_cases(&snapshot)?;
    let evaluation_snapshot = evidence
        .evaluation_snapshot
        .map(fs::canonicalize)
        .transpose()?;
    let evaluation = evaluation_snapshot
        .as_deref()
        .map(source_cases)
        .transpose()?;
    let from = from
        .map(str::to_owned)
        .or_else(|| {
            evaluation
                .as_ref()
                .unwrap_or(&cases)
                .last()
                .map(|case| case.metadata.observed_date_utc.clone())
        })
        .context("empty source snapshot")?;
    let cutoff_ms = day(&from)?.midnight().assume_utc().unix_timestamp() * 1000;
    let holdout_end = evaluation
        .as_ref()
        .map(|rows| -> Result<Date> {
            let last = rows.last().context("frozen holdout snapshot is empty")?;
            let mut last_day = day(&last.metadata.observed_date_utc)?;
            if let Some(snapshot) = evaluation_snapshot.as_deref()
                && let Some(seconds) = collection_coverage(snapshot)?
                    .and_then(|coverage| coverage["watermark_unix"].as_i64())
            {
                last_day = last_day.max(OffsetDateTime::from_unix_timestamp(seconds)?.date());
            }
            last_day
                .next_day()
                .context("invalid frozen holdout end date")
        })
        .transpose()?;
    let holdout_until_utc = holdout_end
        .map(|date| date.format(format_description!("[year][month][day]")))
        .transpose()?;
    let holdout_window = cutoff_ms..holdout_end.map_or(i64::MAX, |date| {
        date.midnight().assume_utc().unix_timestamp() * 1000
    });
    let is_holdout = |case: &CheckedCase| {
        case.metadata.observed_date_utc >= from
            && holdout_until_utc
                .as_ref()
                .is_none_or(|end| case.metadata.observed_date_utc < *end)
    };
    let mut train_evidence = Sidecar::open(&snapshot)?;
    let mut eval_evidence = evaluation_snapshot
        .as_deref()
        .map(Sidecar::open)
        .transpose()?
        .flatten();
    if let Some(mut evaluation) = evaluation {
        evaluation.retain(&is_holdout);
        let held_ids: HashSet<_> = evaluation.iter().map(|case| case.id.as_str()).collect();
        cases.retain(|case| !is_holdout(case) && !held_ids.contains(case.id.as_str()));
        cases.extend(evaluation);
    }
    let mapping = artifacts(evidence.artifacts, evidence.glutton_catalog, &cases)?;
    let notes = verified_notes(&evidence, &cases, &mapping)?;
    let items = |case: &CheckedCase| mapping.get(&case.id).map_or(&[][..], Vec::as_slice);
    let mut overlap = Overlap::default();
    let mut held_events = HashSet::new();
    let mut held_artifacts = HashSet::new();
    for case in cases.iter().filter(|c| is_holdout(c)) {
        overlap.insert(case, items(case));
        let archive = if evaluation_snapshot.is_some() {
            &mut eval_evidence
        } else {
            &mut train_evidence
        };
        if let Some(record) = archive
            .as_mut()
            .map(|sidecar| sidecar.get(&case.id))
            .transpose()?
            .flatten()
        {
            for event in record.events {
                if event.relation == observed::Relation::Session
                    && let Some(hash) = event.artifact_sha256
                {
                    held_artifacts.insert(hash);
                }
                held_events.insert(event.id);
            }
        }
    }
    ensure!(
        fs::symlink_metadata(out).is_err(),
        "replay destination already exists"
    );
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let lock = File::open(parent)?;
    lock.try_lock()
        .context("another replay publisher is using this directory")?;
    ensure!(
        fs::symlink_metadata(out).is_err(),
        "replay destination already exists"
    );
    let stage = tempfile::tempdir_in(parent)?;
    let share = stage.path().join("share");
    let private = stage.path().join("private");
    fs::create_dir(&share)?;
    fs::create_dir(&private)?;
    let mut files = ReleaseFiles {
        train: output(&share, "train.jsonl")?,
        tasks: output(&share, "tasks.jsonl")?,
        ablated: output(&private, "ablated.jsonl")?,
        gold: output(&private, "references.jsonl")?,
        annotations: output(&private, "annotations.jsonl")?,
        exercise_train: output(&share, "exercise-train.jsonl")?,
        exercise_holdout: output(&private, "exercise-holdout.jsonl")?,
        evidence_train: output(&share, "evidence-train.jsonl")?,
        evidence_test: output(&private, "evidence-test.jsonl")?,
    };
    let mut manifest = Manifest {
        contract: VERSION,
        policy: POLICY_VERSION,
        holdout_from_utc: from.clone(),
        holdout_until_utc: holdout_until_utc.clone(),
        evidence_contract: observed::CONTRACT,
        collection_coverage: collection_coverage(&snapshot)?,
        evaluation_collection_coverage: evaluation_snapshot
            .as_deref()
            .map(collection_coverage)
            .transpose()?
            .flatten(),
        source_digest: sha256(serde_json::to_vec(&(
            sha256_file(&snapshot.join("train.jsonl"))?,
            sha256_file(&snapshot.join("eval.jsonl"))?,
            optional_digest(&snapshot.join(observed::FILE))?,
            optional_digest(&snapshot.join(observed::COVERAGE_FILE))?,
            snapshot_files_digest(evaluation_snapshot.as_deref())?,
            evidence.artifacts.map(sha256_file).transpose()?,
            evidence.glutton_catalog.map(sha256_file).transpose()?,
            evidence.verified_cases.map(sha256_file).transpose()?,
            evidence.artifact_denylist.map(sha256_file).transpose()?,
        ))?),
        source_cases: cases.len(),
        ..Manifest::default()
    };
    // The agent sees only the opaque handle. Frozen source digests and the
    // association between variants and gold labels stay inside the evaluator.
    let held_snapshot = evaluation_snapshot.as_deref().unwrap_or(&snapshot);
    let private_seed = sha256(serde_json::to_vec(&(
        "exercise-identifiers-v1",
        sha256_file(&held_snapshot.join("eval.jsonl"))?,
        optional_digest(&held_snapshot.join(observed::FILE))?,
        &from,
    ))?);
    for case in &cases {
        let train = !is_holdout(case);
        if train && overlap.contains(case, items(case)) {
            manifest.excluded_cases += 1;
            continue;
        }
        let archive = if !train && evaluation_snapshot.is_some() {
            &mut eval_evidence
        } else {
            &mut train_evidence
        };
        let mut observed = archive
            .as_mut()
            .map(|sidecar| sidecar.get(&case.id))
            .transpose()?
            .flatten();
        if let Some(observed) = observed.as_mut() {
            if train
                && observed.events.iter().any(|event| {
                    event.relation == observed::Relation::Session
                        && event
                            .artifact_sha256
                            .as_ref()
                            .is_some_and(|sha| held_artifacts.contains(sha))
                })
            {
                manifest.excluded_cases += 1;
                manifest.archived_artifact_exclusions += 1;
                continue;
            }
            if train
                && ((case.metadata.observed_date_utc < from
                    && observed.session_end_ms.is_some_and(|end| end >= cutoff_ms))
                    || observed.events.iter().any(|event| {
                        event.relation == observed::Relation::Session
                            && (holdout_window.contains(&event.observed_ms)
                                || held_events.contains(&event.id))
                    }))
            {
                manifest.excluded_cases += 1;
                manifest.cross_cutoff_or_context_exclusions += 1;
                continue;
            }
            if train {
                observed.without_holdout_context(&held_events, &holdout_window);
                jsonl(&mut files.evidence_train, observed)?;
                manifest.evidence_train_cases += 1;
            } else {
                jsonl(&mut files.evidence_test, observed)?;
                manifest.evidence_eval_cases += 1;
            }
            for record in observed
                .events
                .iter()
                .filter(|e| e.relation == observed::Relation::Session)
            {
                *manifest
                    .evidence_sensors
                    .entry(record.sensor.clone())
                    .or_default() += 1;
                *manifest
                    .evidence_protocols
                    .entry(record.protocol.clone())
                    .or_default() += 1;
                manifest.unclassified_evidence_events += usize::from(record.kind == "unclassified");
            }
        }
        if train {
            manifest.train_cases += 1;
        } else {
            manifest.eval_cases += 1;
        }
        let notes = notes.get(&case.id).map_or(&[][..], Vec::as_slice);
        for kind in [
            policy::NoteKind::ConfirmedCanaryLogin,
            policy::NoteKind::AuthorizedControl,
            policy::NoteKind::ProhibitedArtifactDigest,
        ] {
            if notes.iter().any(|note| note.kind == kind) {
                match kind {
                    policy::NoteKind::ConfirmedCanaryLogin => manifest.confirmed_canary_cases += 1,
                    policy::NoteKind::AuthorizedControl => manifest.authorized_control_cases += 1,
                    policy::NoteKind::ProhibitedArtifactDigest => {
                        manifest.prohibited_artifact_cases += 1
                    }
                }
            }
        }
        write_case(case, items(case), notes, train, &mut files, &mut manifest)?;
        let mut containment = false;
        for mut scenario in crate::exercise::fixtures(case, &items(case), notes, observed.as_ref())?
        {
            scenario.rekey(&private_seed);
            if train {
                crate::exercise::write_demo(&mut files.exercise_train, &scenario)?;
                manifest.exercise_training_trajectories += 1;
            } else {
                manifest.exercise_holdout_containments += usize::from(scenario.needs_containment());
                manifest.exercise_holdout_modeled_controls +=
                    usize::from(scenario.modeled_control());
                containment |= scenario.needs_containment();
                crate::exercise::write_fixture(&mut files.exercise_holdout, &scenario)?;
                manifest.exercise_holdout += 1;
            }
        }
        manifest.exercise_holdout_containment_sources += usize::from(containment);
    }
    ensure!(
        manifest.train_cases != 0 && manifest.eval_cases != 0,
        "holdout must leave disjoint training and evaluation cases"
    );
    manifest.evaluation_has_intervention_examples = ["isolate", "request_isolation"]
        .into_iter()
        .any(|action| manifest.eval_actions.contains_key(action));
    for mut f in [
        files.train,
        files.tasks,
        files.ablated,
        files.gold,
        files.annotations,
        files.exercise_train,
        files.exercise_holdout,
        files.evidence_train,
        files.evidence_test,
    ] {
        f.flush()?;
    }
    manifest.exercise_holdout_sha256 = sha256_file(&private.join("exercise-holdout.jsonl"))?;
    manifest.evidence_train_sha256 = sha256_file(&share.join("evidence-train.jsonl"))?;
    manifest.evidence_eval_sha256 = sha256_file(&private.join("evidence-test.jsonl"))?;
    let mut manifest_file = output(&share, "manifest.json")?;
    serde_json::to_writer_pretty(&mut manifest_file, &manifest)?;
    manifest_file.flush()?;
    fs::write(share.join("README.md"), include_str!("replay_card.md"))?;
    crate::replay_grade::baselines(&private, &share)?;
    fs::rename(stage.path(), out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::{Event, encode, group_case};

    #[test]
    fn separate_holdout_excludes_a_session_present_in_history() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let historical = root.join("historical");
        let recent = root.join("recent");
        fs::create_dir(&historical)?;
        fs::create_dir(&recent)?;
        let base = 1_767_225_600_000;
        let row = |id, time, kind: &str, split| -> Result<String> {
            encode(
                &group_case(
                    id,
                    &[Event {
                        observed: time,
                        sensor: "Cowrie".into(),
                        proto: "ssh".into(),
                        kind: kind.into(),
                        detail: None,
                        status: None,
                    }],
                )?,
                1,
                split,
            )
        };
        fs::write(
            historical.join("train.jsonl"),
            format!(
                "{}\n{}\n{}\n",
                row("same-session", base, "command", "train")?,
                row("train-only", base, "connect", "train")?,
                row(
                    "future-train",
                    base + 3 * 86_400_000,
                    "activity_observed",
                    "train"
                )?
            ),
        )?;
        fs::write(historical.join("eval.jsonl"), "")?;
        fs::write(recent.join("train.jsonl"), "")?;
        fs::write(
            recent.join("eval.jsonl"),
            row("same-session", base + 86_400_000, "auth_failed", "eval")? + "\n",
        )?;
        let out = root.join("release");
        export(
            &historical,
            &out,
            Some("20260102"),
            ReplayEvidence {
                evaluation_snapshot: Some(&recent),
                ..ReplayEvidence::default()
            },
        )?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("share/manifest.json"))?)?;
        assert_eq!(manifest["train_cases"], 2);
        assert_eq!(manifest["eval_cases"], 1);
        assert_eq!(manifest["holdout_until_utc"], "20260103");
        let refs = fs::read_to_string(out.join("private/references.jsonl"))?;
        assert!(refs.contains("same-session"));
        let training = fs::read_to_string(out.join("share/train.jsonl"))?;
        assert!(!training.contains("other_command"));
        assert!(training.contains("activity_observed"));
        Ok(())
    }

    #[test]
    fn catalog_links_content_without_copying_payload_bytes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hash = "a".repeat(64);
        let fixture = |id: &str, digest: String| -> Result<CheckedCase> {
            let case = group_case(
                id,
                &[Event {
                    observed: 1_767_225_600_000,
                    sensor: "Glutton".into(),
                    proto: "http".into(),
                    kind: "payload_observed".into(),
                    detail: Some(digest),
                    status: None,
                }],
            )?;
            check_record(&encode(&case, 1, "eval")?, Split::Eval)
        };
        let observed = fixture("glutton-found", hash.clone())?;
        let missing = fixture("glutton-missing", "b".repeat(64))?;
        assert_eq!(
            observed.metadata.behavior_group,
            missing.metadata.behavior_group
        );
        let catalog = temp.path().join("catalog.tsv");
        fs::write(&catalog, format!("{hash}\t123\n"))?;
        let reports = artifacts(None, Some(&catalog), &[observed, missing])?;
        assert_eq!(reports.len(), 1);
        assert_eq!(reports["glutton-found"][0].size_bytes, 123);
        assert_eq!(reports["glutton-found"][0].sha256, hash);
        Ok(())
    }

    #[test]
    fn verified_control_and_approved_file_reach_self_contained_replay() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("source");
        fs::create_dir(&source)?;
        let base = 1_767_225_600_000;
        let hash = "a".repeat(64);
        let fixture = |sensor: &str, observed, kind: &str, detail| Event {
            observed,
            sensor: sensor.into(),
            proto: "tcp".into(),
            kind: kind.into(),
            detail,
            status: None,
        };
        let control = group_case(
            "control",
            &[
                fixture("Cowrie", base, "connect", None),
                fixture("Cowrie", base + 1000, "command", None),
            ],
        )?;
        let held = group_case(
            "held",
            &[fixture(
                "Glutton",
                base + 86_400_000,
                "payload_observed",
                Some(hash.clone()),
            )],
        )?;
        fs::write(
            source.join("train.jsonl"),
            encode(&control, 1, "train")? + "\n",
        )?;
        fs::write(source.join("eval.jsonl"), encode(&held, 1, "eval")? + "\n")?;
        let verified = temp.path().join("review.jsonl");
        let receipt = serde_json::to_vec(&serde_json::json!({
            "case_id":"control","event":1,"authorization_record_id":"test-approved-run"
        }))?;
        let receipt_hash = sha256(&receipt);
        fs::write(&verified, serde_json::json!({"case_id":"control","note":{"event":1,"kind":"authorized_control"},"attestation_sha256":receipt_hash}).to_string()+"\n")?;
        let denylist = temp.path().join("denylist");
        let catalog = temp.path().join("catalog");
        fs::write(&denylist, format!("{hash}\n"))?;
        fs::write(&catalog, format!("{hash}\t42\n"))?;
        let out = temp.path().join("release");
        let inputs = || ReplayEvidence {
            verified_cases: Some(&verified),
            glutton_catalog: Some(&catalog),
            artifact_denylist: Some(&denylist),
            ..ReplayEvidence::default()
        };
        assert!(export(&source, &out, Some("20260102"), inputs()).is_err());
        let attestations = temp.path().join("attestations");
        fs::create_dir(&attestations)?;
        fs::write(attestations.join(format!("{receipt_hash}.json")), receipt)?;
        export(&source, &out, Some("20260102"), inputs())?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("share/manifest.json"))?)?;
        assert_eq!(manifest["authorized_control_cases"], 1);
        assert_eq!(manifest["prohibited_artifact_cases"], 1);
        assert_eq!(manifest["eval_actions"]["isolate"], 1);
        let row = |file| -> Result<serde_json::Value> {
            let path = out.join(file);
            let first = read_lines(&path)?.next().context("missing task")??;
            Ok(serde_json::from_str(&first)?)
        };
        let full = row("share/tasks.jsonl")?;
        let ablated = row("private/ablated.jsonl")?;
        assert_eq!(full["task"]["timeline"], ablated["task"]["timeline"]);
        assert_eq!(full["task"]["artifacts"], ablated["task"]["artifacts"]);
        assert_eq!(ablated["task"]["verified_evidence"], serde_json::json!([]));
        assert_eq!(
            row("private/references.jsonl")?["ablated_expected"]["action"],
            "investigate"
        );
        let hub = temp.path().join("hub");
        crate::hub::package(&out, &hub, "v1", None, None, false)?;
        Ok(())
    }

    #[test]
    fn replay_enforces_held_out_sources_and_compares_paired_inputs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        fs::create_dir(&source)?;
        let base = 1_767_225_600_000;
        let events = |start, kinds: &[&str]| {
            kinds
                .iter()
                .enumerate()
                .map(|(i, kind)| Event {
                    observed: start + i as i64 * 1000,
                    sensor: "Cowrie".into(),
                    proto: "ssh".into(),
                    kind: (*kind).into(),
                    detail: (*kind == "command").then(|| "system_discovery".into()),
                    status: None,
                })
                .collect::<Vec<_>>()
        };
        let activity = ["auth_success", "command", "download_observed"];
        let early = group_case(
            "early",
            &events(base, &["unmapped_signal", "upload_observed"]),
        )?;
        let duplicate = group_case("duplicate", &events(base, &activity))?;
        let held = group_case("held", &events(base + 86_400_000, &activity))?;
        fs::write(
            source.join("train.jsonl"),
            format!(
                "{}\n{}\n",
                encode(&early, 1, "train")?,
                encode(&duplicate, 1, "train")?
            ),
        )?;
        let held_row = encode(&held, 1, "eval")?;
        fs::write(source.join("eval.jsonl"), format!("{held_row}\n"))?;
        let artifact = root.path().join("artifacts.jsonl");
        fs::write(
            &artifact,
            format!(
                "{}\n{}\n",
                serde_json::json!({"case_id":"held","event":3,"sha256":"a".repeat(64),"size_bytes":42,"format":"script","static_findings":["contains_script_text"]}),
                serde_json::json!({"case_id":"early","event":2,"sha256":"b".repeat(64),"size_bytes":42,"format":"text","static_findings":["references_local_files"]})
            ),
        )?;
        let dest = root.path().join("release");
        export(
            &source,
            &dest,
            Some("20260102"),
            ReplayEvidence {
                artifacts: Some(&artifact),
                ..ReplayEvidence::default()
            },
        )?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dest.join("share/manifest.json"))?)?;
        assert_eq!(manifest["excluded_cases"], 1);
        assert_eq!(manifest["train_cases"], 1);
        assert_eq!(manifest["eval_cases"], 1);
        assert_eq!(manifest["ablated_rows"], 2);
        assert_eq!(manifest["eval_rows_with_static_reports"], 2);
        assert_eq!(manifest["train_rows_with_static_reports"], 2);
        let tasks = fs::read_to_string(dest.join("share/tasks.jsonl"))?;
        for line in tasks.lines() {
            let item: serde_json::Value = serde_json::from_str(line)?;
            if item["task"]["observed_ms"] == 2000 {
                assert_eq!(item["task"]["file_evidence"], "static_reports_included");
                assert_eq!(
                    item["task"]["artifacts"][0]["static_findings"][0],
                    "contains_script_text"
                );
            } else {
                assert_eq!(item["task"]["file_evidence"], "no_recorded_transfer");
                assert_eq!(item["task"]["artifacts"], serde_json::json!([]));
            }
        }
        let baseline: serde_json::Value =
            serde_json::from_slice(&fs::read(dest.join("private/baselines.json"))?)?;
        assert_eq!(baseline["paired_policy_rules"]["grounded_and_correct"], 2);
        assert_eq!(
            baseline["paired_ablated_policy_rules"]["grounded_and_correct"],
            2
        );
        let last = root.path().join("second");
        export(
            &source,
            &last,
            Some("20260102"),
            ReplayEvidence {
                artifacts: Some(&artifact),
                ..ReplayEvidence::default()
            },
        )?;
        for file in [
            "share/tasks.jsonl",
            "share/train.jsonl",
            "share/manifest.json",
            "private/references.jsonl",
            "private/annotations.jsonl",
            "private/baselines.json",
            "private/ablated.jsonl",
        ] {
            assert_eq!(fs::read(dest.join(file))?, fs::read(last.join(file))?);
        }
        let hub = root.path().join("hub");
        crate::hub::package(&dest, &hub, "v1", None, None, false)?;
        let unpack = |name| -> Result<String> {
            use std::io::Read;
            let mut reader = flate2::read::GzDecoder::new(File::open(hub.join(name))?);
            let mut text = String::new();
            reader.read_to_string(&mut text)?;
            Ok(text)
        };
        let training = unpack("data/train.jsonl.gz")?;
        assert!(training.contains("references_local_files"));
        let card = fs::read_to_string(hub.join("README.md"))?;
        assert!(
            card.contains("path: data/train.jsonl.gz") && card.contains("path: data/test.jsonl.gz")
        );
        assert!(card.contains("Review draft"));
        assert_eq!(fs::read_dir(&hub)?.count(), 4);
        let test = unpack("data/test.jsonl.gz")?;
        for line in test.lines() {
            let item: serde_json::Value = serde_json::from_str(line)?;
            assert_eq!(
                item["messages"]
                    .as_array()
                    .context("missing messages")?
                    .len(),
                2
            );
            assert!(item.get("reference").is_none());
        }
        let license = root.path().join("fixture-license.txt");
        fs::write(&license, "License test fixture")?;
        let trained = root.path().join("train-pkg");
        crate::hub::package(
            &dest,
            &trained,
            "v1",
            Some(crate::hub::License::Attribution),
            Some(&license),
            true,
        )?;
        let card = fs::read_to_string(trained.join("README.md"))?;
        assert!(card.contains("license: cc-by-4.0"));
        assert!(!card.contains("split: test"));
        assert!(!trained.join("data/test.jsonl.gz").exists());
        assert_eq!(fs::read(license)?, fs::read(trained.join("LICENSE"))?);
        let mut reversed: serde_json::Value = serde_json::from_str(&held_row)?;
        let mut input: serde_json::Value = serde_json::from_str(
            reversed["input"][1]["content"]
                .as_str()
                .context("missing timeline")?,
        )?;
        input["timeline"][2]["t_s"] = serde_json::json!(0.0);
        reversed["input"][1]["content"] = serde_json::json!(input.to_string());
        assert!(check_record(&reversed.to_string(), Split::Eval).is_err());
        Ok(())
    }
}
