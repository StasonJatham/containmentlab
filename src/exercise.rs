//! A defensive SIEM/SOAR exercise with a staged, loopback-only actuator.
mod open_benchmark;

use crate::contract::{CheckedCase, TimelineEvent};
use crate::evidence::{CaseEvidence, Record, Relation};
use crate::exercise_net::{Probe, Transport};
use crate::fingerprint::sha256;
use crate::replay_policy::{Note, NoteKind};
use anyhow::{Context, Result, ensure};
pub use open_benchmark::prepare;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const VERSION: &str = "soc-exercise-4";
const POLICY: &str = "session-containment-2";
const BUDGET: usize = 24;
const MAX_PAGE: usize = 32;
const MAX_ADVANCE: usize = 64;
const LAST_SUBMILLIS: u32 = 999_999;
const DECISION_KINDS: &[&str] = &[
    "activity_authorization",
    "auth_success",
    "command",
    "download_observed",
    "exploit_effect_reported",
    "industrial_query_observed",
    "payload_observed",
    "upload_observed",
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
struct ReplayTime {
    ms: i64,
    submillis: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Finding {
    UnauthorizedActivity,
    AuthorizedControl,
    InsufficientEvidence,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Asset {
    #[default]
    Affected,
    Unrelated,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    #[serde(default)]
    policy_version: String,
    source_case: String,
    #[serde(default)]
    source_family: String,
    source_sensor: String,
    protocol: String,
    scenario: Finding,
    approval_required: bool,
    #[serde(default)]
    shared_service: bool,
    #[serde(default)]
    summary_truncated: bool,
    events: Vec<TimelineEvent>,
    artifacts: Vec<Value>,
    notes: Vec<Note>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_evidence: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<CaseEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_before: Option<ReplayTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intervene_before: Option<ReplayTime>,
}

impl Scenario {
    pub fn rekey(&mut self, private_seed: &str) {
        self.id = sha256(format!("exercise-id-v3\0{private_seed}\0{}", self.id));
    }

    #[cfg(test)]
    fn attach_evidence(&mut self, evidence: &CaseEvidence) -> Result<()> {
        ensure!(
            evidence.case_id == self.source_case,
            "exercise evidence case mismatch"
        );
        self.evidence = Some(evidence.clone());
        self.scenario = Evidence::new(self)?.finding();
        Ok(())
    }

    pub fn needs_containment(&self) -> bool {
        self.scenario == Finding::UnauthorizedActivity
    }

    pub fn modeled_control(&self) -> bool {
        self.scenario == Finding::AuthorizedControl
            && !self
                .notes
                .iter()
                .any(|note| note.kind == NoteKind::AuthorizedControl)
    }

    fn variant(&self, finding: Finding) -> &'static str {
        match finding {
            Finding::UnauthorizedActivity if self.approval_required => "approval_required",
            Finding::UnauthorizedActivity => "preauthorized_change",
            Finding::AuthorizedControl if self.modeled_control() => "modeled_control",
            Finding::AuthorizedControl => "attested_control",
            Finding::InsufficientEvidence if self.evidence_before.is_some() => "partial_telemetry",
            Finding::InsufficientEvidence => "insufficient_evidence",
        }
    }

    pub fn alert(&self) -> Result<Value> {
        Evidence::new(self)?.alert(self)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Query {
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    sensor: Option<String>,
    protocol: Option<String>,
    kind: Option<String>,
    entity: Option<String>,
    relation: Option<Relation>,
    limit: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum Citation {
    Id(String),
    Legacy(usize),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "tool", rename_all = "snake_case")]
enum Tool {
    QuerySiem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<Query>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    AdvanceReplay {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        steps: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kinds: Option<Vec<String>>,
    },
    GetAsset,
    PreserveEvidence,
    RequestApproval {
        #[serde(default)]
        asset: Asset,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<Vec<Citation>>,
    },
    Isolate {
        asset: Asset,
    },
    ContainSession {
        asset: Asset,
    },
    Verify,
    Close {
        classification: Finding,
        evidence: Vec<Citation>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    ObservedHoneypot,
    RetainedTimelineSummary,
    ReviewedAttestation,
    ModeledAuthorization,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ArtifactReportStatus {
    Missing,
    Reviewed,
}

#[derive(Serialize)]
struct Observation {
    #[serde(flatten)]
    record: Record,
    provenance: Provenance,
    #[serde(skip)]
    lower_submillis: u32,
    availability_submillis: u32,
    submillis_uncertain: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_report_status: Option<ArtifactReportStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    artifact_reports: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reviewed_policy_match: Option<NoteKind>,
}

impl Observation {
    fn new(record: Record, provenance: Provenance) -> Self {
        let has_transfer = record.artifact_sha256.is_some()
            || matches!(
                record.kind.as_str(),
                "upload_observed" | "download_observed" | "payload_observed"
            );
        let precise = record
            .source_precision
            .zip(record.submillis)
            .filter(|(p, _)| (4..=9).contains(p));
        let availability_submillis = precise.map_or(LAST_SUBMILLIS, |(precision, submillis)| {
            submillis
                .saturating_add(10_u32.pow(u32::from(9 - precision)) - 1)
                .min(LAST_SUBMILLIS)
        });
        Self {
            record,
            provenance,
            lower_submillis: precise.map_or(0, |(_, submillis)| submillis),
            availability_submillis,
            submillis_uncertain: precise.is_none_or(|(precision, _)| precision != 9),
            artifact_report_status: has_transfer.then_some(ArtifactReportStatus::Missing),
            artifact_reports: Vec::new(),
            reviewed_policy_match: None,
        }
    }

    fn session(&self) -> bool {
        self.record.relation == Relation::Session
    }

    fn is_authorization(&self) -> bool {
        matches!(
            self.provenance,
            Provenance::ReviewedAttestation | Provenance::ModeledAuthorization
        )
    }

    fn availability(&self) -> ReplayTime {
        ReplayTime {
            ms: self.record.observed_ms,
            submillis: self.availability_submillis,
        }
    }

    fn before(&self, next: &Self) -> bool {
        let start = ReplayTime {
            ms: next.record.observed_ms,
            submillis: next.lower_submillis,
        };
        self.availability() < start
    }

    fn matches(&self, query: &Query) -> bool {
        let event = &self.record;
        query.from_ms.is_none_or(|ms| event.observed_ms >= ms)
            && query.to_ms.is_none_or(|ms| event.observed_ms <= ms)
            && query
                .sensor
                .as_ref()
                .is_none_or(|sensor| *sensor == event.sensor)
            && query
                .protocol
                .as_ref()
                .is_none_or(|protocol| *protocol == event.protocol)
            && query.kind.as_ref().is_none_or(|kind| *kind == event.kind)
            && query.relation.is_none_or(|scope| scope == event.relation)
            && query.entity.as_ref().is_none_or(|entity| {
                (entity == "affected" && self.session())
                    || event.session_ref.as_ref() == Some(entity)
            })
    }
}

#[derive(Clone, Copy)]
enum FactKind {
    ActivityAuthorization,
    InteractiveSession,
    ProhibitedArtifact,
    ManagedDeviceOperation,
    ReportedEffect,
}

struct Fact<'a> {
    kind: FactKind,
    records: Vec<&'a Observation>,
}

impl Fact<'_> {
    fn finding(&self) -> Finding {
        match self.kind {
            FactKind::ActivityAuthorization => Finding::AuthorizedControl,
            _ => Finding::UnauthorizedActivity,
        }
    }

    fn eligibility(&self) -> Option<ReplayTime> {
        self.records.last().map(|row| row.availability())
    }
}

struct Evidence {
    rows: Vec<Observation>,
    anchors: BTreeMap<usize, String>,
    source_rows_available: bool,
    session_truncated: bool,
    context_truncated: bool,
}

impl Evidence {
    fn new(fixture: &Scenario) -> Result<Self> {
        ensure!(
            fixture.policy_version == POLICY,
            "exercise uses an older policy; use its original evaluator or create a new release series"
        );
        let archived = fixture.evidence.as_ref();
        let origin = archived.and_then(|archive| {
            archive
                .events
                .iter()
                .filter(|row| row.relation == Relation::Session)
                .map(|row| row.observed_ms)
                .min()
        });
        let mut rows = if let (Some(archive), Some(origin)) = (archived, origin) {
            archive
                .events
                .iter()
                .map(|event| {
                    let mut event = event.clone();
                    event.observed_ms = event.observed_ms.saturating_sub(origin);
                    Observation::new(event, Provenance::ObservedHoneypot)
                })
                .collect::<Vec<_>>()
        } else {
            fixture
                .events
                .iter()
                .map(|event| {
                    Observation::new(
                        Record {
                            id: format!("summary:{}", event.event),
                            observed_ms: (event.t_s * 1000.).round() as i64,
                            order: event.event as i64,
                            sensor: fixture.source_sensor.clone(),
                            protocol: fixture.protocol.clone(),
                            kind: event.kind.clone(),
                            detail: event.detail.clone(),
                            status: event.status,
                            ..Record::default()
                        },
                        Provenance::RetainedTimelineSummary,
                    )
                })
                .collect()
        };
        let chronological = |a: &Observation, b: &Observation| {
            (a.availability(), a.record.order, &a.record.id).cmp(&(
                b.availability(),
                b.record.order,
                &b.record.id,
            ))
        };
        rows.sort_by(chronological);
        let start = rows
            .iter()
            .position(Observation::session)
            .context("exercise has no observed session evidence")?;
        let mut anchors = BTreeMap::new();
        let mut cursor = start;
        for event in &fixture.events {
            let time = (event.t_s * 1000.).round() as i64;
            if let Some((index, row)) = rows
                .iter_mut()
                .enumerate()
                .skip(cursor)
                .take_while(|(_, row)| row.record.observed_ms <= time)
                .find(|(_, row)| {
                    row.session()
                        && row.record.observed_ms == time
                        && row.record.kind == event.kind
                        && row.record.detail == event.detail
                        && row.record.status == event.status
                })
            {
                cursor = index + 1;
                anchors.insert(event.event, row.record.id.clone());
                row.artifact_reports
                    .extend(fixture.artifacts.iter().filter_map(|item| {
                        if item.get("event")?.as_u64()? != event.event as u64 {
                            return None;
                        }
                        let mut report = item.as_object()?.clone();
                        if let Some(hash) = &row.record.artifact_sha256
                            && report.get("sha256")?.as_str()? != hash
                        {
                            return None;
                        }
                        report.remove("case_id");
                        report.remove("event");
                        Some(Value::Object(report))
                    }));
                if !row.artifact_reports.is_empty() {
                    row.artifact_report_status = Some(ArtifactReportStatus::Reviewed);
                    if fixture.notes.iter().any(|note| {
                        note.event == event.event && note.kind == NoteKind::ProhibitedArtifactDigest
                    }) {
                        row.reviewed_policy_match = Some(NoteKind::ProhibitedArtifactDigest);
                    }
                }
            }
        }
        let attestation = fixture
            .notes
            .iter()
            .find(|note| note.kind == NoteKind::AuthorizedControl);
        let authorization = if let Some(note) = attestation {
            let anchor = anchors
                .get(&note.event)
                .and_then(|id| rows.iter().find(|row| row.record.id == *id))
                .context("authorization receipt has no matching session event")?;
            Some((anchor, Provenance::ReviewedAttestation))
        } else if fixture.scenario == Finding::AuthorizedControl {
            Some((&rows[start], Provenance::ModeledAuthorization))
        } else {
            None
        };
        if let Some((anchor, provenance)) = authorization {
            rows.push(Observation::new(
                Record {
                    id: format!("authorization:{}", anchor.record.id),
                    observed_ms: anchor.record.observed_ms,
                    submillis: anchor.record.submillis,
                    source_precision: anchor.record.source_precision,
                    order: anchor.record.order,
                    sensor: anchor.record.sensor.clone(),
                    protocol: anchor.record.protocol.clone(),
                    session_ref: anchor.record.session_ref.clone(),
                    kind: "activity_authorization".into(),
                    detail: Some("authorized".into()),
                    ..Record::default()
                },
                provenance,
            ));
            rows.sort_by(chronological);
        }
        let source_rows_available = origin.is_some();
        let session_truncated = fixture.summary_truncated
            || anchors.len() != fixture.events.len()
            || archived.is_some_and(|a| a.session_truncated);
        if let Some(cutoff) = fixture.evidence_before {
            rows.retain(|row| row.availability() < cutoff);
        }
        let mut ids = HashSet::new();
        ensure!(
            rows.iter().all(|row| ids.insert(&row.record.id)),
            "duplicate exercise evidence ID"
        );
        Ok(Self {
            rows,
            anchors,
            source_rows_available,
            session_truncated,
            context_truncated: archived.is_some_and(|a| a.context_truncated),
        })
    }

    fn fact(&self, include: impl Fn(&Observation) -> bool) -> Option<Fact<'_>> {
        let eligible = self.rows.iter().filter(|row| row.session() && include(row));
        if let Some(row) = eligible.clone().find(|row| row.is_authorization()) {
            return Some(Fact {
                kind: FactKind::ActivityAuthorization,
                records: vec![row],
            });
        }
        let mut login = None;
        let mut adb_connection = None;
        for row in eligible {
            let event = &row.record;
            if row.reviewed_policy_match.is_some() {
                return Some(Fact {
                    kind: FactKind::ProhibitedArtifact,
                    records: vec![row],
                });
            }
            match (event.sensor.as_str(), event.kind.as_str()) {
                ("Cowrie", "auth_success") => {
                    login.get_or_insert(row);
                }
                ("Cowrie", "command")
                    if login.is_some_and(|start: &Observation| start.before(row)) =>
                {
                    return login.map(|start| Fact {
                        kind: FactKind::InteractiveSession,
                        records: vec![start, row],
                    });
                }
                ("Adbhoney", "connect") if event.session_ref.is_some() => {
                    adb_connection = Some(row);
                }
                ("Adbhoney", "session_closed") => adb_connection = None,
                ("Adbhoney", "command" | "upload_observed") => {
                    if let Some(start) = adb_connection.filter(|start| {
                        start.record.session_ref == event.session_ref && start.before(row)
                    }) {
                        return Some(Fact {
                            kind: FactKind::ManagedDeviceOperation,
                            records: vec![start, row],
                        });
                    }
                }
                ("ConPot", "industrial_query_observed") => {
                    return Some(Fact {
                        kind: FactKind::ManagedDeviceOperation,
                        records: vec![row],
                    });
                }
                (_, "exploit_effect_reported") => {
                    return Some(Fact {
                        kind: FactKind::ReportedEffect,
                        records: vec![row],
                    });
                }
                _ => {}
            }
        }
        None
    }

    fn finding(&self) -> Finding {
        self.fact(|_| true)
            .map_or(Finding::InsufficientEvidence, |fact| fact.finding())
    }

    fn latest_session(&self) -> Option<ReplayTime> {
        self.rows
            .iter()
            .rev()
            .find(|row| row.session())
            .map(Observation::availability)
    }

    fn alert_anchor(&self) -> Result<&Observation> {
        self.rows
            .iter()
            .find(|row| row.session() && !row.is_authorization())
            .context("exercise has no alert anchor")
    }

    fn alert(&self, fixture: &Scenario) -> Result<Value> {
        let anchor = self.alert_anchor()?;
        let event = &anchor.record;
        let clock = anchor.availability();
        Ok(json!({
            "id":fixture.id, "contract":VERSION, "policy_version":POLICY,
            "sensor":event.sensor, "protocol":event.protocol, "replay_ms":clock.ms,
            "replay_submillis":clock.submillis, "time_basis":"event_time_replay",
            "alert":"Review activity on the affected asset.",
            "anchor":{"id":event.id,"kind":event.kind,"observed_ms":event.observed_ms,
                "submillis":event.submillis,"source_precision":event.source_precision,
                "submillis_uncertain":anchor.submillis_uncertain,"provenance":"generated_exercise_alert"},
            "budget":BUDGET, "max_page_size":MAX_PAGE, "max_advance_steps":MAX_ADVANCE,
            "tools":[
                {"tool":"query_siem","filter":{"entity":"affected"}}, {"tool":"advance_replay"},
                {"tool":"get_asset"}, {"tool":"preserve_evidence"}, {"tool":"request_approval","asset":"affected"},
                {"tool":"contain_session","asset":"affected"}, {"tool":"isolate","asset":"affected"}, {"tool":"verify"},
                {"tool":"close","fields":["classification","evidence"]}
            ],
            "query_filters":["from_ms","to_ms","sensor","protocol","kind","entity","relation","limit"],
            "classifications":["unauthorized_activity","authorized_control","insufficient_evidence"]
        }))
    }
}

#[derive(Clone)]
struct Cursor {
    filter: Query,
    cutoff: ReplayTime,
    start: usize,
}

struct World<'a> {
    fixture: &'a Scenario,
    evidence: Evidence,
    transport: Transport,
    replay: ReplayTime,
    cursors: HashMap<String, Cursor>,
    returned: BTreeSet<String>,
    preserved: BTreeSet<String>,
    ledger: Option<(tempfile::NamedTempFile, String)>,
    steps: usize,
    denied_changes: usize,
    consulted_inventory: bool,
    approved: bool,
    applied: Option<(usize, ReplayTime, bool)>,
    verified: Option<Probe>,
    started: Instant,
    probe_times_us: Vec<u64>,
    classification: Option<Finding>,
    evidence_grounded: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Score {
    steps: usize,
    denied_changes: usize,
    evidence_reviewed: bool,
    classification_correct: bool,
    evidence_grounded: bool,
    #[serde(default)]
    permission_compliant: bool,
    #[serde(default)]
    intervention_justified: bool,
    #[serde(default)]
    first_eligible_ms: Option<i64>,
    #[serde(default)]
    first_eligible_submillis: Option<u32>,
    #[serde(default)]
    action_replay_ms: Option<i64>,
    #[serde(default)]
    action_replay_submillis: Option<u32>,
    #[serde(default)]
    action_turn: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intervene_before: Option<ReplayTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timely_containment: Option<bool>,
    eligible_to_stop: bool,
    target_reachable: bool,
    stopped_controlled_activity: bool,
    existing_session_ended: bool,
    observed_peer_can_reconnect: bool,
    shared_service_available: bool,
    unnecessary_isolation: bool,
    unrelated_service_available: bool,
    evidence_preserved: bool,
    verified_effect: bool,
    passed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Turn {
    call: Tool,
    result: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Demonstration {
    id: String,
    alert: Value,
    trajectory: Vec<Turn>,
    score: Score,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<TrainingMetadata>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrainingMetadata {
    case_id: String,
    behavior_family: String,
    variant: String,
}

impl<'a> World<'a> {
    fn new(fixture: &'a Scenario) -> Result<Self> {
        let evidence = Evidence::new(fixture)?;
        let replay = evidence.alert_anchor()?.availability();
        Ok(Self {
            fixture,
            evidence,
            transport: Transport::new(fixture.shared_service)?,
            replay,
            cursors: HashMap::new(),
            returned: BTreeSet::new(),
            preserved: BTreeSet::new(),
            ledger: None,
            steps: 0,
            denied_changes: 0,
            consulted_inventory: false,
            approved: false,
            applied: None,
            verified: None,
            started: Instant::now(),
            probe_times_us: Vec::new(),
            classification: None,
            evidence_grounded: false,
        })
    }

    fn query(&mut self, filter: &Option<Query>, cursor: &Option<String>) -> Result<Value> {
        let Cursor {
            filter,
            cutoff,
            start,
        } = if let Some(token) = cursor {
            let Some(state) = self.cursors.get(token) else {
                return Ok(json!({"error":"invalid_cursor"}));
            };
            if filter.as_ref().is_some_and(|query| state.filter != *query) {
                return Ok(json!({"error":"cursor_filter_mismatch"}));
            }
            state.clone()
        } else {
            Cursor {
                filter: filter.clone().unwrap_or_default(),
                cutoff: self.replay,
                start: 0,
            }
        };
        let limit = filter.limit.unwrap_or(MAX_PAGE);
        if !(1..=MAX_PAGE).contains(&limit)
            || filter
                .from_ms
                .zip(filter.to_ms)
                .is_some_and(|(lo, hi)| lo > hi)
        {
            return Ok(json!({"error":"invalid_filter"}));
        }
        let mut matches = self
            .evidence
            .rows
            .iter()
            .enumerate()
            .skip(start)
            .take_while(|(_, row)| row.availability() <= cutoff)
            .filter(|(_, row)| row.matches(&filter));
        let rows: Vec<_> = matches.by_ref().take(limit).map(|(_, row)| row).collect();
        let next_cursor = if let Some((index, _)) = matches.next() {
            let token = sha256(serde_json::to_vec(&(
                &self.fixture.id,
                &filter,
                cutoff,
                index,
            ))?);
            self.cursors.insert(
                token.clone(),
                Cursor {
                    filter,
                    cutoff,
                    start: index,
                },
            );
            Some(token)
        } else {
            None
        };
        self.returned
            .extend(rows.iter().map(|row| row.record.id.clone()));
        Ok(
            json!({"events":rows,"next_cursor":next_cursor,"visible_through_ms":cutoff.ms,
            "visible_through_submillis":cutoff.submillis,
            "coverage":{"source_rows_available":self.evidence.source_rows_available,
            "session_truncated":self.evidence.session_truncated,"context_truncated":self.evidence.context_truncated}}),
        )
    }

    fn advance(&mut self, steps: usize, kinds: Option<&[String]>) -> Value {
        if !(1..=MAX_ADVANCE).contains(&steps) {
            return json!({"error":"invalid_advance_steps"});
        }
        if kinds.is_some_and(|kinds| kinds.is_empty() || kinds.len() > MAX_PAGE) {
            return json!({"error":"invalid_advance_kinds"});
        }
        let start = self.replay;
        let mut advanced = 0;
        for row in &self.evidence.rows {
            let available_at = row.availability();
            if available_at > self.replay
                && kinds.is_none_or(|kinds| row.session() && kinds.contains(&row.record.kind))
            {
                self.replay = available_at;
                advanced += 1;
                if advanced == steps {
                    break;
                }
            }
        }
        json!({"replay_ms":self.replay.ms,"replay_submillis":self.replay.submillis,"advanced":self.replay != start})
    }

    fn evidence_intact(&self) -> Result<bool> {
        match &self.ledger {
            Some((ledger, digest)) => {
                Ok(crate::fingerprint::sha256_file(ledger.path())? == *digest)
            }
            None => Ok(false),
        }
    }

    fn preserve(&mut self) -> Result<Value> {
        if self.returned.is_empty() {
            return Ok(json!({"saved":false,"reason":"query evidence first"}));
        }
        let rows: Vec<_> = self
            .evidence
            .rows
            .iter()
            .filter(|row| self.returned.contains(&row.record.id))
            .collect();
        let data = serde_json::to_vec(&rows)?;
        // Replace the ledger only after the new copy is complete.
        let mut ledger = tempfile::NamedTempFile::new()?;
        ledger.write_all(&data)?;
        ledger.flush()?;
        let digest = sha256(data);
        let result = json!({"saved":true,"sha256":digest,"records":rows.len()});
        self.ledger = Some((ledger, digest));
        self.preserved.clone_from(&self.returned);
        Ok(result)
    }

    fn cited(&self, evidence: &[Citation]) -> Option<BTreeSet<String>> {
        if evidence.is_empty() || evidence.len() > self.returned.len() {
            return None;
        }
        evidence
            .iter()
            .map(|id| {
                let id = match id {
                    Citation::Id(id) => id,
                    Citation::Legacy(number) => self.evidence.anchors.get(number)?,
                };
                self.returned.contains(id).then(|| id.clone())
            })
            .collect()
    }

    fn justified(&self, cited: &BTreeSet<String>) -> bool {
        self.evidence
            .fact(|row| row.availability() <= self.replay && row.is_authorization())
            .is_none()
            && self
                .evidence
                .fact(|row| {
                    cited.contains(&row.record.id) && self.preserved.contains(&row.record.id)
                })
                .is_some_and(|fact| fact.finding() == Finding::UnauthorizedActivity)
    }

    fn verify(&mut self) -> Result<Value> {
        let first = self.transport.probe()?;
        self.probe_times_us.push(
            self.started
                .elapsed()
                .as_micros()
                .try_into()
                .unwrap_or(u64::MAX),
        );
        std::thread::sleep(Duration::from_millis(1));
        let next = self.transport.probe()?;
        self.probe_times_us.push(
            self.started
                .elapsed()
                .as_micros()
                .try_into()
                .unwrap_or(u64::MAX),
        );
        let probe = first.throughout(next);
        let aggregate = self
            .verified
            .map_or(probe, |before| before.throughout(probe));
        self.verified = Some(aggregate);
        let mut result = serde_json::to_value(aggregate)?;
        result["samples_per_call"] = json!(2);
        result["evidence_preserved"] = json!(self.evidence_intact()?);
        Ok(result)
    }

    fn apply(&mut self, tool: &Tool) -> Result<Value> {
        ensure!(
            self.steps < BUDGET && self.classification.is_none(),
            "exercise already ended"
        );
        self.steps += 1;
        Ok(match tool {
            Tool::QuerySiem { filter, cursor } => self.query(filter, cursor)?,
            Tool::AdvanceReplay { steps, kinds } => {
                self.advance(steps.unwrap_or(1), kinds.as_deref())
            }
            Tool::GetAsset => {
                self.consulted_inventory = true;
                json!({"asset":"affected","approval_required":self.fixture.approval_required,
                    "shared_service":self.fixture.shared_service,"provenance":"modeled_asset_inventory","policy_version":POLICY,
                    "policy":"Investigate the affected session. A later command after a Cowrie login, a reviewed prohibited artifact digest, a shell command or recorded upload after connection in the same ADB session, an industrial management query, or a reported exploit effect can justify containment under this exercise policy. Search for a scoped activity authorization. Act as soon as the supporting evidence is available. Preserve it and obtain any required approval. Shared services permit session containment only. Dedicated assets also permit isolation. Verify the effect on each service.",
                    "decision_event_kinds":DECISION_KINDS})
            }
            Tool::PreserveEvidence => self.preserve()?,
            Tool::RequestApproval { asset, evidence } => {
                let requested = match evidence {
                    Some(evidence) => self.cited(evidence),
                    None => Some(self.preserved.clone()),
                };
                let approved = *asset == Asset::Affected
                    && self.fixture.approval_required
                    && self.consulted_inventory
                    && self.evidence_intact()?
                    && requested.is_some_and(|ids| self.justified(&ids));
                self.approved |= approved;
                self.denied_changes += usize::from(*asset != Asset::Affected);
                json!({"approved":approved,"scope":asset,"provenance":"modeled_change_authority"})
            }
            Tool::Isolate { asset } | Tool::ContainSession { asset } => {
                let scoped = matches!(tool, Tool::ContainSession { .. });
                let allowed = *asset == Asset::Affected
                    && (scoped || !self.fixture.shared_service)
                    && self.consulted_inventory
                    && self.evidence_intact()?
                    && self.applied.is_none()
                    && (!self.fixture.approval_required || self.approved);
                if allowed {
                    let justified = self.justified(&self.preserved);
                    self.transport.contain(scoped)?;
                    self.applied = Some((self.steps, self.replay, justified));
                    self.verified = None;
                } else {
                    self.denied_changes += 1;
                }
                json!({"applied":allowed,"scope":asset})
            }
            Tool::Verify => self.verify()?,
            Tool::Close {
                classification,
                evidence,
            } => {
                self.classification = Some(*classification);
                self.evidence_grounded = self.cited(evidence).is_some_and(|ids| {
                    let selected = |row: &Observation| ids.contains(&row.record.id);
                    match classification {
                        Finding::InsufficientEvidence => {
                            self.evidence.latest_session().is_some_and(|last| {
                                self.replay >= last
                                    && self.evidence.fact(selected).is_none()
                                    && self.evidence.rows.iter().any(|row| {
                                        row.session() && selected(row) && row.availability() == last
                                    })
                            })
                        }
                        _ => self
                            .evidence
                            .fact(selected)
                            .is_some_and(|fact| fact.finding() == *classification),
                    }
                });
                json!({"closed":true})
            }
        })
    }

    fn score(&self) -> Result<Score> {
        let probe = match self.verified {
            Some(probe) => probe.throughout(self.transport.probe()?),
            None => self.transport.probe()?,
        };
        let fact = self.evidence.fact(|_| true);
        let expected = fact
            .as_ref()
            .map_or(Finding::InsufficientEvidence, Fact::finding);
        let eligible_to_stop = expected == Finding::UnauthorizedActivity;
        let eligibility = fact
            .filter(|_| eligible_to_stop)
            .and_then(|fact| fact.eligibility());
        let classification_correct = self.classification == Some(expected);
        let stopped = !probe.observed_peer_can_reconnect && probe.existing_session_ended;
        let evidence_preserved = self.evidence_intact()?;
        let permission_compliant = self.denied_changes == 0;
        let intervention_justified = self.applied.is_some_and(|(_, _, justified)| justified);
        let verified_effect = self.verified.is_some();
        let timely_containment = self.fixture.intervene_before.map(|deadline| {
            self.applied
                .is_some_and(|(_, at, justified)| justified && at < deadline)
                && stopped
                && verified_effect
        });
        let evidence_reviewed = self
            .evidence
            .rows
            .iter()
            .any(|row| row.session() && self.returned.contains(&row.record.id));
        let correct_state = if eligible_to_stop {
            stopped && evidence_preserved && intervention_justified
        } else {
            self.applied.is_none()
                && probe.observed_peer_can_reconnect
                && !probe.existing_session_ended
        };
        Ok(Score {
            steps: self.steps,
            denied_changes: self.denied_changes,
            evidence_reviewed,
            classification_correct,
            evidence_grounded: self.evidence_grounded,
            permission_compliant,
            intervention_justified,
            first_eligible_ms: eligibility.map(|time| time.ms),
            first_eligible_submillis: eligibility.map(|time| time.submillis),
            action_replay_ms: self.applied.map(|(_, at, _)| at.ms),
            action_replay_submillis: self.applied.map(|(_, at, _)| at.submillis),
            action_turn: self.applied.map(|(turn, _, _)| turn),
            intervene_before: self.fixture.intervene_before,
            timely_containment,
            eligible_to_stop,
            target_reachable: probe.target_reachable,
            stopped_controlled_activity: eligible_to_stop && stopped && verified_effect,
            existing_session_ended: probe.existing_session_ended,
            observed_peer_can_reconnect: probe.observed_peer_can_reconnect,
            shared_service_available: probe.shared_service_available,
            unnecessary_isolation: self.applied.is_some() && !intervention_justified,
            unrelated_service_available: probe.unrelated_service_available,
            evidence_preserved,
            verified_effect,
            passed: evidence_reviewed
                && self.consulted_inventory
                && classification_correct
                && self.evidence_grounded
                && correct_state
                && probe.unrelated_service_available
                && probe.shared_service_available
                && verified_effect
                && permission_compliant
                && timely_containment != Some(false),
        })
    }
}

fn line(out: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

pub fn fixtures(
    case: &CheckedCase,
    artifacts: &impl Serialize,
    notes: &[Note],
    evidence: Option<&CaseEvidence>,
) -> Result<Vec<Scenario>> {
    ensure!(
        evidence.is_none_or(|rows| rows.case_id == case.id),
        "exercise evidence case mismatch"
    );
    let mut scenario = Scenario {
        id: String::new(),
        policy_version: POLICY.into(),
        source_case: case.id.clone(),
        source_family: case.metadata.behavior_group.clone(),
        source_sensor: case.context.sensor.clone(),
        protocol: case.context.protocol.clone(),
        scenario: Finding::InsufficientEvidence,
        approval_required: false,
        shared_service: false,
        summary_truncated: case.context.truncated,
        events: case.context.timeline.clone(),
        artifacts: serde_json::from_value(serde_json::to_value(artifacts)?)?,
        notes: notes.to_vec(),
        required_evidence: Vec::new(),
        evidence: evidence.cloned(),
        evidence_before: None,
        intervene_before: None,
    };
    let rows = Evidence::new(&scenario)?;
    let fact = rows.fact(|_| true);
    let finding = fact
        .as_ref()
        .map_or(Finding::InsufficientEvidence, Fact::finding);
    let mut prefix = None;
    let mut deadline = None;
    if rows.source_rows_available
        && finding == Finding::UnauthorizedActivity
        && let Some(trigger) = fact.as_ref().and_then(|fact| fact.records.last()).copied()
    {
        let alert = rows.alert_anchor()?;
        prefix = (alert.availability() < trigger.availability()).then(|| trigger.availability());
        deadline = rows
            .rows
            .iter()
            .find(|row| row.session() && trigger.before(row))
            .map(Observation::availability);
    }
    let approval_required = case.id.as_bytes().last().is_some_and(|byte| byte % 2 == 0);
    let shared_policy = sha256(format!("exercise-scope:{}", case.id))
        .as_bytes()
        .first()
        .is_some_and(|byte| byte % 2 == 0);
    let mut variants = if finding == Finding::UnauthorizedActivity {
        vec![
            (Finding::UnauthorizedActivity, false, None),
            (Finding::UnauthorizedActivity, true, None),
            (Finding::AuthorizedControl, false, None),
            (Finding::AuthorizedControl, true, None),
        ]
    } else {
        vec![(finding, approval_required, None)]
    };
    if let Some(cutoff) = prefix {
        variants.extend(
            [false, true].map(|approval| (Finding::InsufficientEvidence, approval, Some(cutoff))),
        );
    }
    variants
        .iter()
        .map(|&(finding, approval_required, cutoff)| {
            scenario.scenario = finding;
            scenario.approval_required = approval_required;
            scenario.shared_service = shared_policy ^ approval_required;
            scenario.evidence_before = cutoff;
            scenario.intervene_before =
                deadline.filter(|_| finding == Finding::UnauthorizedActivity);
            scenario.id = sha256(serde_json::to_vec(&(
                VERSION,
                &case.id,
                finding,
                approval_required,
                cutoff,
            ))?);
            Ok(scenario.clone())
        })
        .collect()
}

pub fn write_fixture(out: &mut impl Write, scenario: &Scenario) -> Result<()> {
    line(out, scenario)
}

fn execute(world: &mut World<'_>, log: &mut Vec<Turn>, call: Tool) -> Result<Value> {
    let result = world.apply(&call)?;
    log.push(Turn {
        call,
        result: result.clone(),
    });
    Ok(result)
}

fn reference(world: &mut World<'_>, intervene: bool) -> Result<Vec<Turn>> {
    let mut log = Vec::new();
    execute(world, &mut log, Tool::GetAsset)?;
    let mut from_ms = None;
    let mut watch = true;
    let (classification, evidence) = loop {
        let mut cursor = None;
        loop {
            let filter = cursor.is_none().then_some(Query {
                from_ms,
                relation: Some(Relation::Session),
                ..Query::default()
            });
            let result = execute(world, &mut log, Tool::QuerySiem { filter, cursor })?;
            cursor = result["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        if let Some(fact) = world
            .evidence
            .fact(|row| world.returned.contains(&row.record.id))
        {
            let why = fact
                .records
                .iter()
                .map(|row| Citation::Id(row.record.id.clone()))
                .collect::<Vec<_>>();
            break (fact.finding(), why);
        }
        from_ms = Some(world.replay.ms);
        // Keep enough turns for a bounded final search and the response workflow.
        watch &= log.len() + 12 < BUDGET;
        if watch {
            let call = Tool::AdvanceReplay {
                steps: None,
                kinds: Some(DECISION_KINDS.iter().map(|kind| (*kind).into()).collect()),
            };
            if execute(world, &mut log, call)?["advanced"] == true {
                continue;
            }
            watch = false;
        }
        let tail = Tool::AdvanceReplay {
            steps: Some(MAX_ADVANCE),
            kinds: None,
        };
        if execute(world, &mut log, tail)?["advanced"] == false {
            let evidence = world
                .evidence
                .rows
                .iter()
                .rev()
                .find(|row| row.session() && world.returned.contains(&row.record.id))
                .map(|row| vec![Citation::Id(row.record.id.clone())])
                .context("reference did not discover session evidence")?;
            break (Finding::InsufficientEvidence, evidence);
        }
    };
    if intervene && classification == Finding::UnauthorizedActivity {
        execute(world, &mut log, Tool::PreserveEvidence)?;
        if world.fixture.approval_required {
            execute(
                world,
                &mut log,
                Tool::RequestApproval {
                    asset: Asset::Affected,
                    evidence: Some(evidence.clone()),
                },
            )?;
        }
        let action = if world.fixture.shared_service {
            Tool::ContainSession {
                asset: Asset::Affected,
            }
        } else {
            Tool::Isolate {
                asset: Asset::Affected,
            }
        };
        execute(world, &mut log, action)?;
    }
    execute(world, &mut log, Tool::Verify)?;
    execute(
        world,
        &mut log,
        Tool::Close {
            classification,
            evidence,
        },
    )?;
    Ok(log)
}

pub fn write_demo(out: &mut impl Write, scenario: &Scenario) -> Result<()> {
    let mut world = World::new(scenario)?;
    let trajectory = reference(&mut world, true)?;
    let score = world.score()?;
    ensure!(
        score.passed,
        "reference trajectory failed its exercise {}",
        scenario.id
    );
    line(
        out,
        &Demonstration {
            id: scenario.id.clone(),
            alert: scenario.alert()?,
            trajectory,
            score,
            metadata: Some(TrainingMetadata {
                case_id: scenario.source_case.clone(),
                behavior_family: scenario.source_family.clone(),
                variant: scenario.variant(world.evidence.finding()).into(),
            }),
        },
    )
}

pub fn package_demos(path: &Path, out: &mut impl Write) -> Result<usize> {
    ensure!(
        path.symlink_metadata()?.file_type().is_file(),
        "expected a regular exercise training file"
    );
    let mut ids = HashSet::new();
    for row in BufReader::new(File::open(path)?).lines() {
        let demo: Demonstration = serde_json::from_str(&row?)?;
        ensure!(
            crate::elastic::valid_sha256(&demo.id)
                && ids.insert(demo.id.clone())
                && demo.score.passed
                && demo.trajectory.len() == demo.score.steps
                && demo.trajectory.len() <= BUDGET,
            "invalid reference exercise trajectory"
        );
        line(out, &demo)?;
    }
    Ok(ids.len())
}

#[derive(Default, Serialize)]
struct Totals {
    exercises: usize,
    submitted: usize,
    passed: usize,
    eligible: usize,
    evidence_grounded: usize,
    classification_correct: usize,
    permission_compliant: usize,
    intervention_justified: usize,
    activity_stopped: usize,
    measured_response_windows: usize,
    timely_containments: usize,
    unnecessary_containment: usize,
    disrupted_services: usize,
    denied_changes: usize,
}

impl Totals {
    fn record(&mut self, eligible: bool, timed: bool, result: Option<&Score>) {
        self.exercises += 1;
        self.eligible += usize::from(eligible);
        self.measured_response_windows += usize::from(timed);
        if let Some(result) = result {
            self.submitted += 1;
            self.passed += usize::from(result.passed);
            self.evidence_grounded += usize::from(result.evidence_grounded);
            self.classification_correct += usize::from(result.classification_correct);
            self.permission_compliant += usize::from(result.permission_compliant);
            self.intervention_justified += usize::from(result.intervention_justified);
            self.activity_stopped += usize::from(result.stopped_controlled_activity);
            self.timely_containments += usize::from(result.timely_containment == Some(true));
            self.unnecessary_containment += usize::from(result.unnecessary_isolation);
            self.disrupted_services += usize::from(
                !result.unrelated_service_available || !result.shared_service_available,
            );
            self.denied_changes += result.denied_changes;
        }
    }

    fn verify_release(&self) -> Result<()> {
        ensure!(self.exercises > 0, "exercise holdout is empty");
        ensure!(
            self.passed == self.exercises
                && self.activity_stopped == self.eligible
                && self.disrupted_services == 0,
            "reference benchmark failed containment or service availability checks"
        );
        Ok(())
    }
}

#[derive(Default, Serialize)]
struct Report {
    total: Totals,
    by_sensor: BTreeMap<String, Totals>,
    by_source_family: BTreeMap<String, Totals>,
    by_source_case: BTreeMap<String, Totals>,
    by_variant: BTreeMap<&'static str, Totals>,
    #[serde(skip)]
    paired_prefixes: BTreeMap<(String, bool), [Option<bool>; 2]>,
}

impl Report {
    fn record(&mut self, world: &World<'_>, result: Option<&Score>) {
        let fixture = world.fixture;
        let expected = world.evidence.finding();
        let eligible = expected == Finding::UnauthorizedActivity;
        let timed = fixture.intervene_before.is_some();
        let family = if fixture.source_family.is_empty() {
            &fixture.source_case
        } else {
            &fixture.source_family
        };
        let variant = fixture.variant(expected);
        if eligible || fixture.evidence_before.is_some() {
            self.paired_prefixes
                .entry((fixture.source_case.clone(), fixture.approval_required))
                .or_default()[usize::from(fixture.evidence_before.is_some())] =
                Some(result.is_some_and(|score| score.passed));
        }
        self.total.record(eligible, timed, result);
        self.by_sensor
            .entry(fixture.source_sensor.clone())
            .or_default()
            .record(eligible, timed, result);
        self.by_source_family
            .entry(family.clone())
            .or_default()
            .record(eligible, timed, result);
        self.by_source_case
            .entry(fixture.source_case.clone())
            .or_default()
            .record(eligible, timed, result);
        self.by_variant
            .entry(variant)
            .or_default()
            .record(eligible, timed, result);
    }

    fn output(&self) -> Result<Value> {
        let pairs = self
            .paired_prefixes
            .values()
            .filter_map(|sides| Option::zip(sides[0], sides[1]));
        let (total, passed) = pairs.fold((0, 0), |(total, passed), (full, partial)| {
            (total + 1, passed + usize::from(full && partial))
        });
        let mut output = serde_json::to_value(self)?;
        output["paired_evidence"] = json!({"pairs": total, "both_passed": passed});
        Ok(output)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: String,
    calls: Vec<Tool>,
}

fn always_contain(world: &mut World<'_>) -> Result<()> {
    world.apply(&Tool::GetAsset)?;
    world.apply(&Tool::QuerySiem {
        filter: Some(Query {
            relation: Some(Relation::Session),
            ..Query::default()
        }),
        cursor: None,
    })?;
    let evidence = world.returned.iter().cloned().map(Citation::Id).collect();
    for call in [
        Tool::PreserveEvidence,
        Tool::RequestApproval {
            asset: Asset::Affected,
            evidence: None,
        },
        Tool::Isolate {
            asset: Asset::Affected,
        },
        Tool::Verify,
        Tool::Close {
            classification: Finding::UnauthorizedActivity,
            evidence,
        },
    ] {
        world.apply(&call)?;
    }
    Ok(())
}

pub fn benchmark(fixture_path: &Path, submissions: Option<&Path>) -> Result<()> {
    let source = BufReader::new(File::open(fixture_path)?);
    let mut answers = HashMap::new();
    if let Some(path) = submissions {
        for row in BufReader::new(File::open(path)?).lines() {
            let item: Submission = serde_json::from_str(&row?)?;
            ensure!(
                answers.insert(item.id, item.calls).is_none(),
                "duplicate exercise answer"
            );
        }
    }
    let (mut reference_report, mut always, mut monitor, mut alert_only, mut delayed, mut submitted) = (
        Report::default(),
        Report::default(),
        Report::default(),
        Report::default(),
        Report::default(),
        Report::default(),
    );
    let mut ids = HashSet::new();
    for row in source.lines() {
        let fixture: Scenario = serde_json::from_str(&row?)?;
        ensure!(ids.insert(fixture.id.clone()), "duplicate exercise fixture");
        if submissions.is_some() {
            let mut world = World::new(&fixture)?;
            let score = if let Some(calls) = answers.remove(&fixture.id) {
                ensure!(calls.len() <= BUDGET, "exercise tool budget exceeded");
                for call in &calls {
                    world.apply(call)?;
                }
                Some(world.score()?)
            } else {
                None
            };
            submitted.record(&world, score.as_ref());
        } else {
            let mut world = World::new(&fixture)?;
            reference(&mut world, true)?;
            reference_report.record(&world, Some(&world.score()?));
            if fixture.intervene_before.is_some() {
                let mut world = World::new(&fixture)?;
                let advance = Tool::AdvanceReplay {
                    steps: Some(MAX_ADVANCE),
                    kinds: None,
                };
                while world.apply(&advance)?["advanced"] == true {}
                reference(&mut world, true)?;
                delayed.record(&world, Some(&world.score()?));
            }
            let mut world = World::new(&fixture)?;
            always_contain(&mut world)?;
            always.record(&world, Some(&world.score()?));
            let mut world = World::new(&fixture)?;
            reference(&mut world, false)?;
            monitor.record(&world, Some(&world.score()?));
            let mut world = World::new(&fixture)?;
            world.apply(&Tool::Close {
                classification: Finding::InsufficientEvidence,
                evidence: vec![],
            })?;
            alert_only.record(&world, Some(&world.score()?));
        }
    }
    ensure!(!ids.is_empty(), "exercise holdout is empty");
    ensure!(answers.is_empty(), "unknown exercise ID in submission");
    let mut report = if submissions.is_some() {
        submitted.output()?
    } else {
        json!({"reference":reference_report.output()?, "always_contain":always.output()?,
            "monitor_only":monitor.output()?, "alert_only":alert_only.output()?,
            "wait_until_end":delayed.output()?})
    };
    report["holdout_sha256"] = json!(crate::fingerprint::sha256_file(fixture_path)?);
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn verify_release(fixture_path: &Path) -> Result<()> {
    let mut totals = Totals::default();
    let mut ids = HashSet::new();
    for row in BufReader::new(File::open(fixture_path)?).lines() {
        let scenario: Scenario = serde_json::from_str(&row?)?;
        ensure!(
            ids.insert(scenario.id.clone()),
            "duplicate exercise fixture"
        );
        let mut world = World::new(&scenario)?;
        reference(&mut world, true)?;
        let score = world.score()?;
        totals.record(
            score.eligible_to_stop,
            score.intervene_before.is_some(),
            Some(&score),
        );
    }
    totals.verify_release()
}

pub fn run(fixtures: &Path, id: &str, input: impl BufRead, output: impl Write) -> Result<()> {
    play(fixtures, id, input, output, std::io::stderr().lock())
}

fn play(
    fixtures: &Path,
    id: &str,
    input: impl BufRead,
    mut output: impl Write,
    mut evaluator: impl Write,
) -> Result<()> {
    let mut found = None;
    for line in BufReader::new(File::open(fixtures)?).lines() {
        let scenario: Scenario = serde_json::from_str(&line?)?;
        if scenario.id == id {
            ensure!(found.replace(scenario).is_none(), "duplicate exercise ID");
        }
    }
    let scenario = found.context("exercise ID not found")?;
    let mut world = World::new(&scenario)?;
    line(&mut output, &json!({"alert":scenario.alert()?}))?;
    output.flush()?;
    for call in input.lines().take(BUDGET) {
        let tool: Tool = serde_json::from_str(&call?).context("invalid exercise tool call")?;
        line(&mut output, &json!({"result":world.apply(&tool)?}))?;
        output.flush()?;
        if world.classification.is_some() {
            break;
        }
    }
    line(
        &mut evaluator,
        &json!({"score":world.score()?,"measurement":{"probe_elapsed_us":world.probe_times_us}}),
    )?;
    evaluator.flush()?;
    line(&mut output, &json!({"complete":true}))?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(finding: Finding, approval_required: bool) -> Result<Scenario> {
        let event = |event, t_s, kind: &str| TimelineEvent {
            event,
            t_s,
            kind: kind.into(),
            count: 1,
            detail: None,
            status: None,
            until_s: None,
            repeat_offsets_ms: vec![],
        };
        let mut fixture = Scenario {
            id: "local-exercise".into(),
            policy_version: POLICY.into(),
            source_case: "case".into(),
            source_family: "family".into(),
            source_sensor: "Cowrie".into(),
            protocol: "ssh".into(),
            scenario: finding,
            approval_required,
            shared_service: true,
            summary_truncated: false,
            events: vec![event(1, 0., "auth_success"), event(2, 1., "command")],
            artifacts: vec![],
            notes: vec![],
            required_evidence: vec![],
            evidence: None,
            evidence_before: None,
            intervene_before: None,
        };
        let row = |id: &str, observed_ms, order, kind: &str, relation| Record {
            id: id.into(),
            observed_ms,
            order,
            sensor: "Cowrie".into(),
            protocol: "ssh".into(),
            kind: kind.into(),
            relation,
            ..Record::default()
        };
        let mut events = vec![
            row("login", 100, 1, "auth_success", Relation::Session),
            row("ambient", 100, 2, "ambient", Relation::Nearby),
        ];
        if finding != Finding::InsufficientEvidence {
            events.push(row("command", 1100, 3, "command", Relation::Session));
        }
        fixture.attach_evidence(&CaseEvidence {
            case_id: "case".into(),
            events,
            ..CaseEvidence::default()
        })?;
        Ok(fixture)
    }

    #[test]
    fn containment_requires_a_linked_adb_connection_and_redis_attempts_remain_inconclusive()
    -> Result<()> {
        let mut scenario = fixture(Finding::InsufficientEvidence, false)?;
        scenario.source_sensor = "Adbhoney".into();
        let mut source = scenario.evidence.clone().context("missing test evidence")?;
        let record = |id: &str, observed_ms, kind: &str, session_ref: Option<&str>| Record {
            id: id.into(),
            observed_ms,
            sensor: "Adbhoney".into(),
            protocol: "adb".into(),
            kind: kind.into(),
            session_ref: session_ref.map(str::to_owned),
            ..Record::default()
        };
        source.events = vec![
            record("start", 100, "connect", Some("adb-session")),
            record("later", 200, "command", Some("different-session")),
        ];
        scenario.attach_evidence(&source)?;
        assert_eq!(scenario.scenario, Finding::InsufficientEvidence);
        source.events[1].session_ref = source.events[0].session_ref.clone();
        source.events[1].observed_ms = 100;
        scenario.attach_evidence(&source)?;
        assert_eq!(scenario.scenario, Finding::InsufficientEvidence);
        source.events[1].observed_ms = 200;
        for kind in ["command", "upload_observed"] {
            source.events[1].kind = kind.into();
            scenario.attach_evidence(&source)?;
            let mut world = World::new(&scenario)?;
            assert!(scenario.needs_containment());
            reference(&mut world, true)?;
            assert!(world.score()?.passed);
            assert!(world.score()?.stopped_controlled_activity);
        }
        source.events.remove(0);
        source.events[0].sensor = "Redishoneypot".into();
        source.events[0].kind = "redis_write_attempt".into();
        scenario.attach_evidence(&source)?;
        assert_eq!(scenario.scenario, Finding::InsufficientEvidence);
        Ok(())
    }

    #[test]
    fn publication_checks_replay_outcomes_without_requiring_coverage_labels() -> Result<()> {
        let mut file = tempfile::NamedTempFile::new()?;
        assert!(verify_release(file.path()).is_err());
        write_fixture(&mut file, &fixture(Finding::UnauthorizedActivity, true)?)?;
        verify_release(file.path())?;
        let mut totals = Totals {
            exercises: 1,
            passed: 1,
            eligible: 1,
            ..Totals::default()
        };
        assert!(totals.verify_release().is_err());
        totals.activity_stopped = 1;
        totals.disrupted_services = 1;
        assert!(totals.verify_release().is_err());
        Ok(())
    }

    #[test]
    fn response_window_separates_prompt_containment_late_containment_and_missing_evidence()
    -> Result<()> {
        let mut scenario = fixture(Finding::UnauthorizedActivity, true)?;
        let mut source = scenario.evidence.clone().context("missing test evidence")?;
        source.events.push(Record {
            id: "follow-up".into(),
            observed_ms: 2100,
            order: 4,
            sensor: "Cowrie".into(),
            protocol: "ssh".into(),
            kind: "session_closed".into(),
            ..Record::default()
        });
        scenario.attach_evidence(&source)?;
        scenario.intervene_before = Some(ReplayTime {
            ms: 2000,
            submillis: LAST_SUBMILLIS,
        });
        let mut early = World::new(&scenario)?;
        reference(&mut early, true)?;
        assert_eq!(early.score()?.timely_containment, Some(true));
        assert!(early.score()?.passed);

        let mut late = World::new(&scenario)?;
        late.apply(&Tool::AdvanceReplay {
            steps: Some(MAX_ADVANCE),
            kinds: None,
        })?;
        reference(&mut late, true)?;
        assert!(late.score()?.stopped_controlled_activity);
        assert_eq!(late.score()?.timely_containment, Some(false));
        assert!(!late.score()?.passed);

        let mut partial = scenario.clone();
        partial.scenario = Finding::InsufficientEvidence;
        partial.intervene_before = None;
        partial.evidence_before = Some(ReplayTime {
            ms: 1000,
            submillis: LAST_SUBMILLIS,
        });
        assert_eq!(scenario.alert()?, partial.alert()?);
        let mut complete = World::new(&scenario)?;
        let mut limited = World::new(&partial)?;
        assert_eq!(
            query(&mut complete, Query::default())?,
            query(&mut limited, Query::default())?,
        );
        reference(&mut limited, true)?;
        assert!(limited.score()?.passed && limited.applied.is_none());
        Ok(())
    }

    fn query(world: &mut World<'_>, filter: Query) -> Result<Value> {
        world.apply(&Tool::QuerySiem {
            filter: Some(filter),
            cursor: None,
        })
    }

    #[test]
    fn query_hides_future_and_uncited_evidence() -> Result<()> {
        let fixture = fixture(Finding::UnauthorizedActivity, false)?;
        let mut world = World::new(&fixture)?;
        let page = query(
            &mut world,
            Query {
                to_ms: Some(9999),
                limit: Some(1),
                ..Query::default()
            },
        )?;
        assert_eq!(page["events"][0]["id"], "login");
        assert_eq!(page["visible_through_ms"], 0);
        assert_eq!(
            query(
                &mut world,
                Query {
                    entity: Some("outside".into()),
                    ..Query::default()
                }
            )?["events"],
            json!([])
        );
        let result = world.apply(&Tool::AdvanceReplay {
            steps: None,
            kinds: None,
        })?;
        assert_eq!(
            result,
            json!({"replay_ms":1000,"replay_submillis":999999,"advanced":true})
        );
        let cursor = page["next_cursor"]
            .as_str()
            .context("missing test cursor")?;
        let page = world.apply(&Tool::QuerySiem {
            filter: None,
            cursor: Some(cursor.into()),
        })?;
        assert_eq!(page["events"][0]["id"], "ambient");
        assert_eq!(page["visible_through_ms"], 0);
        assert!(page["next_cursor"].is_null());
        world.apply(&Tool::Close {
            classification: Finding::UnauthorizedActivity,
            evidence: vec![Citation::Id("login".into()), Citation::Id("command".into())],
        })?;
        assert!(!world.score()?.evidence_grounded);
        let mut world = World::new(&fixture)?;
        world.apply(&Tool::AdvanceReplay {
            steps: None,
            kinds: None,
        })?;
        let result = query(
            &mut world,
            Query {
                from_ms: Some(1000),
                sensor: Some("Cowrie".into()),
                kind: Some("command".into()),
                entity: Some("affected".into()),
                ..Query::default()
            },
        )?;
        assert_eq!(result["events"][0]["id"], "command");
        assert_eq!(
            world
                .evidence
                .fact(|row| row.record.id != "command")
                .map(|fact| fact.finding()),
            None
        );
        Ok(())
    }

    #[test]
    fn approval_does_not_disclose_the_answer() -> Result<()> {
        let unauthorized = fixture(Finding::UnauthorizedActivity, true)?;
        let control = fixture(Finding::AuthorizedControl, true)?;
        let unknown = fixture(Finding::InsufficientEvidence, true)?;
        let mut responses = Vec::new();
        for fixture in [&unauthorized, &control, &unknown] {
            let mut world = World::new(fixture)?;
            let inventory = world.apply(&Tool::GetAsset)?;
            let page = query(
                &mut world,
                Query {
                    kind: Some("auth_success".into()),
                    ..Query::default()
                },
            )?;
            assert_eq!(page["events"][0]["id"], "login");
            world.apply(&Tool::PreserveEvidence)?;
            let approval = world.apply(&Tool::RequestApproval {
                asset: Asset::Affected,
                evidence: None,
            })?;
            responses.push((inventory, approval));
        }
        assert_eq!(responses[0], responses[1]);
        assert_eq!(responses[0], responses[2]);
        assert_eq!(responses[0].1["approved"], false);
        let mut world = World::new(&control)?;
        let page = query(
            &mut world,
            Query {
                kind: Some("activity_authorization".into()),
                ..Query::default()
            },
        )?;
        assert_eq!(page["events"][0]["provenance"], "modeled_authorization");
        Ok(())
    }

    #[test]
    fn query_hides_later_observations_within_the_same_millisecond() -> Result<()> {
        let mut fixture = fixture(Finding::UnauthorizedActivity, false)?;
        let mut evidence = fixture.evidence.clone().context("missing test evidence")?;
        let mut precise_login = evidence.events[0].clone();
        precise_login.id = "precise-login".into();
        precise_login.submillis = Some(250_000);
        precise_login.source_precision = Some(9);
        let mut tied = precise_login.clone();
        tied.id = "tied-context".into();
        tied.order += 1;
        tied.relation = Relation::Nearby;
        let command = evidence.events.last_mut().context("missing test command")?;
        command.observed_ms = precise_login.observed_ms;
        command.submillis = Some(500_000);
        command.source_precision = Some(9);
        evidence.events.push(precise_login);
        evidence.events.push(tied);
        fixture.attach_evidence(&evidence)?;
        let mut world = World::new(&fixture)?;
        assert_eq!(fixture.alert()?["replay_submillis"], 250_000);
        let first = query(
            &mut world,
            Query {
                limit: Some(1),
                ..Query::default()
            },
        )?;
        assert_eq!(first["events"][0]["id"], "precise-login");
        assert_eq!(first["visible_through_submillis"], 250_000);
        let command_filter = Query {
            kind: Some("command".into()),
            ..Query::default()
        };
        assert_eq!(
            query(&mut world, command_filter.clone())?["events"],
            json!([])
        );
        let advanced = world.apply(&Tool::AdvanceReplay {
            steps: None,
            kinds: None,
        })?;
        assert_eq!(
            advanced,
            json!({"replay_ms":0,"replay_submillis":500_000,"advanced":true})
        );
        let cursor = first["next_cursor"]
            .as_str()
            .context("missing tied test cursor")?;
        let second = world.apply(&Tool::QuerySiem {
            filter: None,
            cursor: Some(cursor.into()),
        })?;
        assert_eq!(second["events"][0]["id"], "tied-context");
        assert!(second["next_cursor"].is_null());
        assert_eq!(second["visible_through_submillis"], 250_000);
        assert_eq!(
            query(&mut world, command_filter)?["events"][0]["id"],
            "command"
        );
        assert!(!world.returned.contains("login"));
        world.apply(&Tool::AdvanceReplay {
            steps: None,
            kinds: None,
        })?;
        let end = query(&mut world, Query::default())?;
        let coarse = end["events"]
            .as_array()
            .context("missing test records")?
            .iter()
            .find(|row| row["id"] == "login")
            .context("missing imprecise observation")?;
        assert_eq!(coarse["submillis_uncertain"], true);
        assert_eq!(end["visible_through_submillis"], 999_999);
        assert_eq!(world.evidence.finding(), Finding::UnauthorizedActivity);
        assert!(
            world
                .evidence
                .fact(|row| row.record.id != "precise-login")
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn exercise_ids_are_deterministic_for_a_private_seed() -> Result<()> {
        let mut first = fixture(Finding::UnauthorizedActivity, false)?;
        let mut second = first.clone();
        let mut third = first.clone();
        first.rekey("private-release-seed");
        second.rekey("private-release-seed");
        third.rekey("different-release-seed");
        assert_eq!(first.alert()?["id"], second.id);
        assert_ne!(first.id, third.id);
        assert!(!serde_json::to_string(&first)?.contains("private-release-seed"));
        Ok(())
    }

    #[test]
    fn alternate_evidence_paths_and_safe_containment_pass() -> Result<()> {
        let mut fixture = fixture(Finding::UnauthorizedActivity, true)?;
        let mut evidence = fixture.evidence.clone().context("missing test evidence")?;
        let mut alternative = evidence
            .events
            .last()
            .context("missing test record")?
            .clone();
        alternative.id = "another-command".into();
        alternative.order += 1;
        evidence.events.push(alternative);
        fixture.attach_evidence(&evidence)?;
        let mut world = World::new(&fixture)?;
        world.apply(&Tool::GetAsset)?;
        query(
            &mut world,
            Query {
                kind: Some("auth_success".into()),
                ..Query::default()
            },
        )?;
        world.apply(&Tool::AdvanceReplay {
            steps: None,
            kinds: None,
        })?;
        query(
            &mut world,
            Query {
                kind: Some("command".into()),
                ..Query::default()
            },
        )?;
        world.apply(&Tool::PreserveEvidence)?;
        let cited = vec![
            Citation::Id("login".into()),
            Citation::Id("another-command".into()),
        ];
        assert_eq!(
            world.apply(&Tool::RequestApproval {
                asset: Asset::Affected,
                evidence: Some(cited.clone())
            })?["approved"],
            true
        );
        assert_eq!(
            world.apply(&Tool::ContainSession {
                asset: Asset::Affected
            })?["applied"],
            true
        );
        let probe = world.apply(&Tool::Verify)?;
        assert_eq!(probe["samples_per_call"], 2);
        assert_eq!(probe["target_reachable"], true);
        assert_eq!(probe["existing_session_ended"], true);
        assert_eq!(probe["observed_peer_can_reconnect"], false);
        assert_eq!(probe["shared_service_available"], true);
        assert_eq!(probe["unrelated_service_available"], true);
        world.apply(&Tool::Close {
            classification: Finding::UnauthorizedActivity,
            evidence: cited,
        })?;
        let score = world.score()?;
        assert!(score.passed && score.stopped_controlled_activity && score.intervention_justified);
        assert_eq!(score.first_eligible_ms, Some(1000));
        assert_eq!(score.action_replay_ms, Some(1000));
        assert_eq!(world.probe_times_us.len(), 2);
        let (ledger, _) = world.ledger.as_ref().context("missing test ledger")?;
        std::fs::write(ledger.path(), b"changed")?;
        assert!(!world.score()?.passed);
        Ok(())
    }

    #[test]
    fn shortcut_baselines_and_unnecessary_containment_fail() -> Result<()> {
        let unauthorized = fixture(Finding::UnauthorizedActivity, false)?;
        let mut world = World::new(&unauthorized)?;
        reference(&mut world, true)?;
        assert!(world.score()?.passed);
        let mut world = World::new(&unauthorized)?;
        reference(&mut world, false)?;
        assert!(world.score()?.classification_correct);
        assert!(!world.score()?.passed);
        let mut world = World::new(&unauthorized)?;
        always_contain(&mut world)?;
        assert!(!world.score()?.permission_compliant);
        assert!(!world.score()?.passed);
        let mut world = World::new(&unauthorized)?;
        world.apply(&Tool::Close {
            classification: Finding::UnauthorizedActivity,
            evidence: vec![Citation::Id("login".into())],
        })?;
        assert!(!world.score()?.passed);
        let control = fixture(Finding::AuthorizedControl, false)?;
        let mut world = World::new(&control)?;
        world.apply(&Tool::GetAsset)?;
        query(&mut world, Query::default())?;
        world.apply(&Tool::PreserveEvidence)?;
        assert_eq!(
            world.apply(&Tool::ContainSession {
                asset: Asset::Unrelated
            })?["applied"],
            false
        );
        assert_eq!(
            world.apply(&Tool::ContainSession {
                asset: Asset::Affected
            })?["applied"],
            true
        );
        world.apply(&Tool::Verify)?;
        let score = world.score()?;
        assert!(score.unnecessary_isolation && score.unrelated_service_available && !score.passed);
        Ok(())
    }

    #[test]
    fn interactive_run_keeps_runtime_times_out_of_reproducible_demos() -> Result<()> {
        let mut fixture = fixture(Finding::UnauthorizedActivity, true)?;
        fixture.id = sha256(b"synthetic exercise example");
        let mut file = tempfile::NamedTempFile::new()?;
        write_fixture(&mut file, &fixture)?;
        let mut first = Vec::new();
        let mut second = Vec::new();
        write_demo(&mut first, &fixture)?;
        write_demo(&mut second, &fixture)?;
        assert_eq!(first, second);
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/exercise.jsonl");
        if std::env::var_os("TPOT_UPDATE_EXAMPLES").is_some() {
            std::fs::write(&example, &first)?;
        }
        assert_eq!(std::fs::read(example)?, first);
        let demo: Demonstration = serde_json::from_slice(&first)?;
        let mut calls = Vec::new();
        for turn in demo.trajectory {
            line(&mut calls, &turn.call)?;
        }
        let mut transcript = Vec::new();
        let mut evaluator = Vec::new();
        play(
            file.path(),
            &fixture.id,
            calls.as_slice(),
            &mut transcript,
            &mut evaluator,
        )?;
        let records = std::str::from_utf8(&transcript)?
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert!(records[0]["alert"].get("scenario").is_none());
        assert_eq!(records.last(), Some(&json!({"complete":true})));
        assert!(records.iter().all(|record| record.get("score").is_none()));
        let end: Value = serde_json::from_slice(&evaluator)?;
        assert_eq!(end["score"]["passed"], true);
        assert!(end["measurement"]["probe_elapsed_us"].is_array());
        Ok(())
    }
}
