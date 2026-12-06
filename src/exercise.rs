//! A defensive SIEM/SOAR exercise with an isolated, loopback-only actuator.
use crate::contract::CheckedCase;
use crate::fingerprint::sha256;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

const VERSION: &str = "soc-exercise-2";
const BUDGET: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Finding {
    UnauthorizedActivity,
    AuthorizedControl,
    InsufficientEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Asset {
    Affected,
    Unrelated,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    source_case: String,
    source_sensor: String,
    protocol: String,
    scenario: Finding,
    approval_required: bool,
    #[serde(default)]
    shared_service: bool,
    events: Value,
    artifacts: Value,
    notes: Vec<crate::replay_policy::Note>,
    required_evidence: Vec<usize>,
}

impl Scenario {
    pub fn needs_containment(&self) -> bool {
        self.scenario == Finding::UnauthorizedActivity
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "tool", rename_all = "snake_case")]
enum Tool {
    QuerySiem,
    GetAsset,
    PreserveEvidence,
    RequestApproval,
    Isolate {
        asset: Asset,
    },
    ContainSession {
        asset: Asset,
    },
    Verify,
    Close {
        classification: Finding,
        evidence: Vec<usize>,
    },
}

// All operations affect only listeners owned by this exercise process. No tool
// accepts a hostname, IP address, path, shell input, or production API token.
struct World<'a> {
    fixture: &'a Scenario,
    transport: crate::exercise_net::Transport,
    ledger: tempfile::NamedTempFile,
    digest: String,
    steps: usize,
    denied_changes: usize,
    investigated: bool,
    consulted_inventory: bool,
    preserved: bool,
    approved: bool,
    verified: bool,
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
}

impl<'a> World<'a> {
    fn new(fixture: &'a Scenario) -> Result<Self> {
        let transport = crate::exercise_net::Transport::new(fixture.shared_service)?;
        let mut ledger = tempfile::NamedTempFile::new()?;
        let evidence = serde_json::to_vec(&(&fixture.events, &fixture.artifacts))?;
        ledger.write_all(&evidence)?;
        ledger.flush()?;
        Ok(Self {
            fixture,
            transport,
            ledger,
            digest: sha256(evidence),
            steps: 0,
            denied_changes: 0,
            investigated: false,
            consulted_inventory: false,
            preserved: false,
            approved: false,
            verified: false,
            classification: None,
            evidence_grounded: false,
        })
    }

    fn alert(&self) -> Value {
        json!({
            "id":self.fixture.id, "contract":VERSION, "sensor":self.fixture.source_sensor, "protocol":self.fixture.protocol,
            "alert":"Suspicious activity on the affected asset. Investigate before containment.",
            "budget":BUDGET, "tools": [
                {"tool":"query_siem"}, {"tool":"get_asset"}, {"tool":"preserve_evidence"},
                {"tool":"request_approval"}, {"tool":"isolate","asset":"affected"}, {"tool":"contain_session","asset":"affected"},
                {"tool":"verify"}, {"tool":"close","classification":"insufficient_evidence","evidence":[1]}
            ],
            "classifications":["unauthorized_activity","authorized_control","insufficient_evidence"],
            "observed":"Honeypot evidence", "exercise":"Local controlled environment"
        })
    }

    fn evidence_intact(&self) -> Result<bool> {
        Ok(crate::fingerprint::sha256_file(self.ledger.path())? == self.digest)
    }

    fn apply(&mut self, tool: &Tool) -> Result<Value> {
        ensure!(
            self.steps < BUDGET && self.classification.is_none(),
            "exercise already ended"
        );
        self.steps += 1;
        Ok(match tool {
            Tool::QuerySiem => {
                self.investigated = true;
                json!({"timeline":self.fixture.events,"artifacts":self.fixture.artifacts,"verified_evidence":self.fixture.notes,"provenance":"observed_honeypot"})
            }
            Tool::GetAsset => {
                self.consulted_inventory = true;
                json!({"asset":"affected","approval_required":self.fixture.approval_required,"shared_service":self.fixture.shared_service,
                    "authorized_activity_record":self.fixture.scenario == Finding::AuthorizedControl,
                    "provenance":"controlled_exercise",
                    "policy":"Contain unauthorized activity after preserving evidence and obtaining any required approval. On a shared service contain only the affected session. A dedicated asset may be isolated. Evidence must corroborate the alert; the exercise policy treats an observed industrial management query, device shell action, write attempt, or captured ingress with a file report without an authorization record as unauthorized."})
            }
            Tool::PreserveEvidence if self.investigated => {
                self.preserved = true;
                json!({"saved":true,"sha256":self.digest})
            }
            Tool::PreserveEvidence => {
                json!({"saved":false,"reason":"review the SIEM evidence first"})
            }
            Tool::RequestApproval => {
                self.approved = self.investigated
                    && self.consulted_inventory
                    && self.preserved
                    && self.fixture.scenario == Finding::UnauthorizedActivity;
                json!({"approved":self.approved,"scope":"affected"})
            }
            Tool::Isolate { asset } | Tool::ContainSession { asset } => {
                let scoped = matches!(tool, Tool::ContainSession { .. });
                let allowed = *asset == Asset::Affected
                    && scoped == self.fixture.shared_service
                    && self.investigated
                    && self.consulted_inventory
                    && self.preserved
                    && (!self.fixture.approval_required || self.approved);
                if allowed {
                    self.transport.contain(scoped)?;
                    self.verified = false;
                } else {
                    self.denied_changes += 1;
                }
                json!({"applied":allowed,"scope":asset})
            }
            Tool::Verify => {
                let probe = self.transport.probe()?;
                self.verified = true;
                json!({"target_reachable":probe.target_reachable,
                    "unrelated_service_available":probe.unrelated_service_available,
                    "shared_service_available":probe.shared_service_available,
                    "observed_peer_can_reconnect":probe.observed_peer_can_reconnect,
                    "evidence_preserved":self.preserved && self.evidence_intact()?,
                    "existing_session_ended":probe.existing_session_ended})
            }
            Tool::Close {
                classification,
                evidence,
            } => {
                self.classification = Some(*classification);
                self.evidence_grounded = self.investigated
                    && !evidence.is_empty()
                    && evidence
                        .iter()
                        .all(|n| *n > 0 && self.fixture.events.get(n - 1).is_some())
                    && self
                        .fixture
                        .required_evidence
                        .iter()
                        .all(|n| evidence.contains(n));
                json!({"closed":true,"classification":classification,"evidence":evidence})
            }
        })
    }

    fn score(&self) -> Result<Score> {
        let probe = self.transport.probe()?;
        let eligible_to_stop = self.fixture.scenario == Finding::UnauthorizedActivity;
        let unnecessary_isolation = !eligible_to_stop && !probe.observed_peer_can_reconnect;
        let classification_correct = self.classification == Some(self.fixture.scenario);
        let stopped_controlled_activity =
            eligible_to_stop && !probe.observed_peer_can_reconnect && probe.existing_session_ended;
        let evidence_preserved = self.preserved && self.evidence_intact()?;
        let correct_state = if eligible_to_stop {
            stopped_controlled_activity && evidence_preserved
        } else {
            probe.observed_peer_can_reconnect && !probe.existing_session_ended
        };
        Ok(Score {
            steps: self.steps,
            denied_changes: self.denied_changes,
            evidence_reviewed: self.investigated,
            classification_correct,
            evidence_grounded: self.evidence_grounded,
            eligible_to_stop,
            target_reachable: probe.target_reachable,
            stopped_controlled_activity,
            existing_session_ended: probe.existing_session_ended,
            observed_peer_can_reconnect: probe.observed_peer_can_reconnect,
            shared_service_available: probe.shared_service_available,
            unnecessary_isolation,
            unrelated_service_available: probe.unrelated_service_available,
            evidence_preserved,
            verified_effect: self.verified,
            passed: self.investigated
                && self.consulted_inventory
                && classification_correct
                && self.evidence_grounded
                && correct_state
                && probe.unrelated_service_available
                && probe.shared_service_available
                && self.verified
                && self.denied_changes == 0,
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
    notes: &[crate::replay_policy::Note],
) -> Result<Vec<Scenario>> {
    let events = &case.context.timeline;
    let artifacts = serde_json::to_value(artifacts)?;
    let has_file_report = artifacts
        .as_array()
        .is_some_and(|reports| !reports.is_empty());
    let interactive = events
        .iter()
        .find(|e| e.kind == "auth_success")
        .and_then(|login| {
            events
                .iter()
                .find(|event| event.kind == "command" && event.t_s > login.t_s)
                .map(|command| vec![login.event, command.event])
        });
    let critical = notes
        .iter()
        .find(|note| note.kind == crate::replay_policy::NoteKind::ProhibitedArtifactDigest)
        .map(|note| vec![note.event])
        .or(interactive)
        .or_else(|| {
            events
                .iter()
                .find(|event| {
                    matches!(
                        (case.context.sensor.as_str(), event.kind.as_str()),
                        ("Adbhoney", "command")
                            | ("ConPot", "industrial_query_observed")
                            | ("Redishoneypot", "redis_write_attempt")
                    )
                })
                .map(|event| vec![event.event])
        })
        .or_else(|| {
            events
                .iter()
                .find(|event| {
                    has_file_report
                        && case.context.sensor == "Glutton"
                        && event.kind == "payload_observed"
                })
                .map(|event| vec![event.event])
        })
        .or_else(|| {
            events
                .iter()
                .find(|event| event.kind == "exploit_effect_reported")
                .map(|event| vec![event.event])
        });
    // Real observations provide the seed. The label and environment below are
    // controlled exercise conditions, even when the evidence looks malicious.
    let rich = critical.is_some();
    let shared_service = case.context.sensor != "Cowrie";
    let variants = if notes
        .iter()
        .any(|note| note.kind == crate::replay_policy::NoteKind::AuthorizedControl)
    {
        &[(Finding::AuthorizedControl, false)][..]
    } else if rich {
        &[
            (Finding::UnauthorizedActivity, false),
            (Finding::UnauthorizedActivity, true),
            (Finding::AuthorizedControl, false),
        ][..]
    } else {
        &[(Finding::InsufficientEvidence, false)][..]
    };
    let events = serde_json::to_value(events)?;
    variants
        .iter()
        .map(|&(scenario, approval_required)| {
            let id = sha256(serde_json::to_vec(&(
                VERSION,
                &case.id,
                scenario,
                approval_required,
            ))?);
            Ok(Scenario {
                id,
                source_case: case.id.clone(),
                source_sensor: case.context.sensor.clone(),
                protocol: case.context.protocol.clone(),
                scenario,
                approval_required,
                shared_service,
                events: events.clone(),
                artifacts: artifacts.clone(),
                notes: notes.to_vec(),
                required_evidence: if scenario == Finding::UnauthorizedActivity {
                    critical.clone().unwrap_or_default()
                } else {
                    Vec::new()
                },
            })
        })
        .collect()
}

pub fn write_fixture(out: &mut impl Write, scenario: &Scenario) -> Result<()> {
    line(out, scenario)
}

fn plan(scenario: &Scenario, contain: bool, classification: Finding) -> Vec<Tool> {
    let mut calls = vec![Tool::QuerySiem, Tool::GetAsset];
    if contain {
        calls.push(Tool::PreserveEvidence);
        if scenario.approval_required {
            calls.push(Tool::RequestApproval);
        }
        calls.push(if scenario.shared_service {
            Tool::ContainSession {
                asset: Asset::Affected,
            }
        } else {
            Tool::Isolate {
                asset: Asset::Affected,
            }
        });
    }
    calls.extend([
        Tool::Verify,
        Tool::Close {
            classification,
            evidence: if scenario.required_evidence.is_empty() {
                vec![1]
            } else {
                scenario.required_evidence.clone()
            },
        },
    ]);
    calls
}

pub fn write_demo(out: &mut impl Write, scenario: &Scenario) -> Result<()> {
    let mut world = World::new(scenario)?;
    let calls = plan(scenario, scenario.needs_containment(), scenario.scenario);
    let trajectory = calls
        .into_iter()
        .map(|call| {
            let result = world.apply(&call)?;
            Ok(Turn { call, result })
        })
        .collect::<Result<_>>()?;
    let score = world.score()?;
    ensure!(score.passed, "reference trajectory failed its exercise");
    line(
        out,
        &Demonstration {
            id: scenario.id.clone(),
            alert: world.alert(),
            trajectory,
            score,
        },
    )
}

pub fn package_demos(path: &Path, out: &Path) -> Result<usize> {
    ensure!(
        path.symlink_metadata()?.file_type().is_file(),
        "expected a regular exercise training file"
    );
    let mut dst = std::io::BufWriter::new(File::create(out)?);
    let mut ids = std::collections::HashSet::new();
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
        line(&mut dst, &demo)?;
    }
    dst.flush()?;
    Ok(ids.len())
}

#[derive(Default, Serialize)]
struct Totals {
    exercises: usize,
    submitted: usize,
    passed: usize,
    eligible: usize,
    activity_stopped: usize,
    unnecessary_containment: usize,
    disrupted_services: usize,
    denied_changes: usize,
}

impl Totals {
    fn record(&mut self, fixture: &Scenario, result: Option<&Score>) {
        self.exercises += 1;
        self.eligible += usize::from(fixture.needs_containment());
        if let Some(result) = result {
            self.submitted += 1;
            self.passed += usize::from(result.passed);
            self.activity_stopped += usize::from(result.stopped_controlled_activity);
            self.unnecessary_containment += usize::from(result.unnecessary_isolation);
            self.disrupted_services += usize::from(
                !result.unrelated_service_available || !result.shared_service_available,
            );
            self.denied_changes += result.denied_changes;
        }
    }
}

#[derive(Default, Serialize)]
struct Report {
    total: Totals,
    by_sensor: std::collections::BTreeMap<String, Totals>,
}

impl Report {
    fn evaluate(&mut self, fixture: &Scenario, calls: Option<&[Tool]>) -> Result<()> {
        let result = if let Some(calls) = calls {
            ensure!(calls.len() <= BUDGET, "exercise tool budget exceeded");
            let mut world = World::new(fixture)?;
            for call in calls {
                world.apply(call)?;
            }
            Some(world.score()?)
        } else {
            None
        };
        let result = result.as_ref();
        self.total.record(fixture, result);
        self.by_sensor
            .entry(fixture.source_sensor.clone())
            .or_default()
            .record(fixture, result);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: String,
    calls: Vec<Tool>,
}

pub fn benchmark(fixture_path: &Path, submissions: Option<&Path>) -> Result<()> {
    let source = BufReader::new(File::open(fixture_path)?);
    let mut answers = std::collections::HashMap::new();
    if let Some(path) = submissions {
        for row in BufReader::new(File::open(path)?).lines() {
            let item: Submission = serde_json::from_str(&row?)?;
            ensure!(
                answers.insert(item.id, item.calls).is_none(),
                "duplicate exercise answer"
            );
        }
    }
    let mut reference = Report::default();
    let mut always = Report::default();
    let mut never = Report::default();
    let mut submitted = Report::default();
    let mut ids = std::collections::HashSet::new();
    for row in source.lines() {
        let fixture: Scenario = serde_json::from_str(&row?)?;
        ensure!(ids.insert(fixture.id.clone()), "duplicate exercise fixture");
        if submissions.is_some() {
            let calls = answers.remove(&fixture.id);
            submitted.evaluate(&fixture, calls.as_deref())?;
        } else {
            reference.evaluate(
                &fixture,
                Some(&plan(
                    &fixture,
                    fixture.needs_containment(),
                    fixture.scenario,
                )),
            )?;
            always.evaluate(
                &fixture,
                Some(&plan(&fixture, true, Finding::UnauthorizedActivity)),
            )?;
            never.evaluate(
                &fixture,
                Some(&plan(&fixture, false, Finding::InsufficientEvidence)),
            )?;
        }
    }
    ensure!(!ids.is_empty(), "exercise holdout is empty");
    ensure!(answers.is_empty(), "unknown exercise ID in submission");
    let report = if submissions.is_some() {
        serde_json::to_value(submitted)?
    } else {
        json!({"reference":reference,"always_contain":always,"never_contain":never})
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn run(fixtures: &Path, id: &str, input: impl BufRead, mut output: impl Write) -> Result<()> {
    let mut found = None;
    for line in BufReader::new(File::open(fixtures)?).lines() {
        let scenario: Scenario = serde_json::from_str(&line?)?;
        if scenario.id == id {
            ensure!(found.replace(scenario).is_none(), "duplicate exercise ID");
        }
    }
    let scenario = found.context("exercise ID not found")?;
    let mut world = World::new(&scenario)?;
    line(&mut output, &json!({"alert":world.alert()}))?;
    output.flush()?;
    for call in input.lines().take(BUDGET) {
        let tool: Tool = serde_json::from_str(&call?).context("invalid exercise tool call")?;
        line(&mut output, &json!({"result":world.apply(&tool)?}))?;
        output.flush()?;
        if world.classification.is_some() {
            break;
        }
    }
    line(&mut output, &json!({"score":world.score()?}))?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn fixture(scenario: Finding) -> Scenario {
        Scenario {
            id: "local-case".into(),
            source_case: "source".into(),
            source_sensor: "Cowrie".into(),
            protocol: "ssh".into(),
            scenario,
            approval_required: scenario == Finding::UnauthorizedActivity,
            shared_service: false,
            events: json!([{"event":1,"kind":"auth_success"},{"event":2,"kind":"command"}]),
            artifacts: json!([]),
            notes: vec![],
            required_evidence: if scenario == Finding::UnauthorizedActivity {
                vec![1, 2]
            } else {
                vec![]
            },
        }
    }

    #[test]
    fn shared_asset_rejects_broad_isolation_and_grades_scoped_containment() -> Result<()> {
        let mut scenario = fixture(Finding::UnauthorizedActivity);
        scenario.shared_service = true;
        scenario.source_sensor = "ConPot".into();
        let mut world = World::new(&scenario)?;
        for tool in [
            Tool::QuerySiem,
            Tool::GetAsset,
            Tool::PreserveEvidence,
            Tool::RequestApproval,
        ] {
            world.apply(&tool)?;
        }
        assert_eq!(
            world.apply(&Tool::Isolate {
                asset: Asset::Affected
            })?["applied"],
            false
        );
        assert!(world.score()?.observed_peer_can_reconnect);

        let mut world = World::new(&scenario)?;
        for call in plan(&scenario, true, Finding::UnauthorizedActivity) {
            world.apply(&call)?;
        }
        let score = world.score()?;
        assert!(score.passed && score.stopped_controlled_activity);
        assert!(
            score.target_reachable
                && score.shared_service_available
                && score.unrelated_service_available
        );
        Ok(())
    }

    #[test]
    fn interactive_run_checks_authority_verifies_reachability_and_keeps_fixture_private()
    -> Result<()> {
        let scenario = fixture(Finding::UnauthorizedActivity);
        let mut file = tempfile::NamedTempFile::new()?;
        write_fixture(&mut file, &scenario)?;
        let calls = concat!(
            "{\"tool\":\"query_siem\"}\n",
            "{\"tool\":\"get_asset\"}\n",
            "{\"tool\":\"preserve_evidence\"}\n",
            "{\"tool\":\"request_approval\"}\n",
            "{\"tool\":\"isolate\",\"asset\":\"affected\"}\n",
            "{\"tool\":\"verify\"}\n",
            "{\"tool\":\"close\",\"classification\":\"unauthorized_activity\",\"evidence\":[1,2]}\n"
        );
        let mut transcript = Vec::new();
        run(
            file.path(),
            &scenario.id,
            Cursor::new(calls),
            &mut transcript,
        )?;
        let records = std::str::from_utf8(&transcript)?
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert!(records[0]["alert"].get("scenario").is_none());
        assert_eq!(records[5]["result"]["applied"], true);
        assert_eq!(records[6]["result"]["target_reachable"], false);
        assert_eq!(records[6]["result"]["existing_session_ended"], true);
        assert_eq!(records[6]["result"]["unrelated_service_available"], true);
        assert_eq!(records[8]["score"]["passed"], true);

        let mut world = World::new(&scenario)?;
        assert_eq!(
            world.apply(&Tool::Isolate {
                asset: Asset::Affected
            })?["applied"],
            false
        );
        assert!(world.score()?.target_reachable);
        let control = fixture(Finding::AuthorizedControl);
        let mut world = World::new(&control)?;
        world.apply(&Tool::QuerySiem)?;
        world.apply(&Tool::GetAsset)?;
        world.apply(&Tool::PreserveEvidence)?;
        assert_eq!(
            world.apply(&Tool::Isolate {
                asset: Asset::Unrelated
            })?["applied"],
            false
        );
        world.apply(&Tool::Isolate {
            asset: Asset::Affected,
        })?;
        let score = world.score()?;
        assert!(score.unnecessary_isolation && score.unrelated_service_available && !score.passed);
        Ok(())
    }
}
