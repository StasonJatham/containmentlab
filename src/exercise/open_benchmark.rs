//! Publish open development cases without exposing protected training or blind evaluation records.
use super::{Demonstration, Scenario, verify_release, write_fixture};
use crate::behavior::{Event, group_case};
use crate::evidence::{CaseEvidence, Relation};
use crate::release::exercise_holdout;
use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

fn rows<T: DeserializeOwned>(path: &Path) -> Result<impl Iterator<Item = Result<T>>> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(BufReader::new(file)
        .lines()
        .map(|line| Ok(serde_json::from_str(&line?)?)))
}

#[derive(Default)]
struct Protected {
    cases: HashSet<String>,
    families: HashSet<String>,
    events: HashSet<String>,
    artifacts: HashSet<String>,
    sessions: HashSet<String>,
}

impl Protected {
    fn add_evidence(&mut self, evidence: &CaseEvidence) {
        self.cases.insert(evidence.case_id.clone());
        for event in &evidence.events {
            self.events.insert(event.id.clone());
            self.artifacts.extend(event.artifact_sha256.iter().cloned());
            self.sessions.extend(event.session_ref.iter().cloned());
        }
    }

    fn add_release(&mut self, release: &Path) -> Result<()> {
        for row in rows::<Scenario>(&exercise_holdout(release)?)? {
            let scenario = row?;
            self.cases.insert(scenario.source_case);
            self.families.insert(scenario.source_family);
            if let Some(evidence) = &scenario.evidence {
                self.add_evidence(evidence);
            }
        }
        let share = release.join("replay/share");
        for row in rows::<Demonstration>(&share.join("exercise-train.jsonl"))? {
            if let Some(metadata) = row?.metadata {
                self.cases.insert(metadata.case_id);
                self.families.insert(metadata.behavior_family);
            }
        }
        for row in rows::<CaseEvidence>(&share.join("evidence-train.jsonl"))? {
            let evidence = row?;
            self.add_evidence(&evidence);
            if !evidence.session_truncated {
                let events: Vec<_> = evidence
                    .events
                    .iter()
                    .filter(|event| event.relation == Relation::Session)
                    .map(|event| Event {
                        observed: event.observed_ms,
                        sensor: event.sensor.clone(),
                        proto: event.protocol.clone(),
                        kind: event.kind.clone(),
                        detail: event.detail.clone(),
                        status: event.status,
                    })
                    .collect();
                self.families
                    .insert(group_case(&evidence.case_id, &events)?.family);
            }
        }
        Ok(())
    }

    fn overlaps(&self, fixture: &Scenario) -> bool {
        self.cases.contains(&fixture.source_case)
            || self.families.contains(&fixture.source_family)
            || fixture.evidence.as_ref().is_none_or(|evidence| {
                evidence.events.iter().any(|event| {
                    event.relation == Relation::Session
                        && (self.events.contains(&event.id)
                            || event
                                .session_ref
                                .as_ref()
                                .is_some_and(|session| self.sessions.contains(session))
                            || event
                                .artifact_sha256
                                .as_ref()
                                .is_some_and(|sha| self.artifacts.contains(sha)))
                })
            })
    }
}

fn rebase(evidence: &mut CaseEvidence) -> Result<()> {
    evidence.validate()?;
    evidence
        .events
        .retain(|event| event.relation == Relation::Session);
    let origin = evidence
        .events
        .first()
        .context("missing observed session")?
        .observed_ms;
    for event in &mut evidence.events {
        event.observed_ms = event.observed_ms.saturating_sub(origin);
    }
    evidence.session_end_ms = evidence
        .session_end_ms
        .map(|end| end.saturating_sub(origin));
    evidence.context_truncated = true;
    evidence.validate()
}

pub fn prepare(output: &Path, sources: &[PathBuf], protected: &[PathBuf]) -> Result<()> {
    ensure!(
        !sources.is_empty() && !protected.is_empty(),
        "provide a benchmark source and the protected training and evaluation releases"
    );
    let mut blocked = Protected::default();
    for path in protected {
        blocked.add_release(path)?;
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut stage = tempfile::NamedTempFile::new_in(parent)?;
    let mut selected = HashSet::new();
    let mut exercises = 0;
    for source in sources {
        let mut cases = BTreeMap::<String, Vec<Scenario>>::new();
        for row in rows::<Scenario>(&exercise_holdout(source)?)? {
            let fixture = row?;
            if !blocked.overlaps(&fixture) {
                cases
                    .entry(fixture.source_case.clone())
                    .or_default()
                    .push(fixture);
            }
        }
        for fixtures in cases.into_values() {
            let first = fixtures.first().context("empty benchmark case")?;
            if !selected.insert(first.source_family.clone()) {
                continue;
            }
            for mut fixture in fixtures {
                let evidence = fixture
                    .evidence
                    .as_mut()
                    .context("missing source evidence")?;
                rebase(evidence)?;
                write_fixture(&mut stage, &fixture)?;
                exercises += 1;
            }
        }
    }
    stage.flush()?;
    verify_release(stage.path()).context("verify open benchmark")?;
    stage.as_file().sync_all()?;
    stage.persist_noclobber(output)?;
    eprintln!(
        "{} source families, {exercises} open benchmark exercises",
        selected.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Record;

    #[test]
    fn open_records_preserve_session_intervals_and_remove_nearby_context() -> Result<()> {
        let record = |id: &str, observed_ms, relation| Record {
            id: id.into(),
            observed_ms,
            sensor: "Cowrie".into(),
            protocol: "ssh".into(),
            kind: "connect".into(),
            relation,
            ..Record::default()
        };
        let mut evidence = CaseEvidence {
            case_id: "case".into(),
            session_end_ms: Some(130),
            events: vec![
                record("nearby", 90, Relation::Nearby),
                record("first", 100, Relation::Session),
                record("last", 120, Relation::Session),
            ],
            ..CaseEvidence::default()
        };
        rebase(&mut evidence)?;
        assert_eq!(
            evidence
                .events
                .iter()
                .map(|event| event.observed_ms)
                .collect::<Vec<_>>(),
            vec![0, 20]
        );
        assert_eq!(evidence.session_end_ms, Some(30));
        assert!(evidence.context_truncated);
        Ok(())
    }
}
