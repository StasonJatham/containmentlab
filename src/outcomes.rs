//! Grade independently collected defensive exercise measurements offline.
use crate::replay::Gold;
use crate::replay_policy::Action;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    elapsed_ms: u64,
    target_connected: bool,
    unrelated_service_available: bool,
    evidence_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    id: String,
    measurement_sha256: String,
    applied_action: Action,
    action_elapsed_ms: u64,
    baseline: Probe,
    checks: Vec<Probe>,
}

#[derive(Default, Serialize)]
struct Report {
    eligible_references: usize,
    measured_eligible: usize,
    missing_eligible: usize,
    measured_stops: usize,
    false_interventions: usize,
    collateral_service_failures: usize,
    evidence_integrity_failures: usize,
    target_disconnect_delay_ms_sum: u64,
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<impl Iterator<Item = Result<T>>> {
    Ok(BufReader::new(File::open(path)?)
        .lines()
        .enumerate()
        .map(move |(n, line)| {
            serde_json::from_str(&line?).with_context(|| format!("{}:{}", path.display(), n + 1))
        }))
}

impl Run {
    fn validate(&self) -> Result<()> {
        ensure!(
            crate::elastic::valid_sha256(&self.measurement_sha256)
                && crate::elastic::valid_sha256(&self.baseline.evidence_sha256)
                && self
                    .checks
                    .iter()
                    .all(|probe| crate::elastic::valid_sha256(&probe.evidence_sha256)),
            "invalid exercise evidence digest"
        );
        ensure!(
            self.checks.len() >= 2,
            "exercise needs two post-action checks"
        );
        ensure!(
            self.baseline.elapsed_ms < self.action_elapsed_ms
                && self
                    .checks
                    .iter()
                    .all(|p| p.elapsed_ms > self.action_elapsed_ms)
                && self
                    .checks
                    .windows(2)
                    .all(|p| p[0].elapsed_ms < p[1].elapsed_ms),
            "exercise measurements are out of order"
        );
        ensure!(
            self.baseline.target_connected && self.baseline.unrelated_service_available,
            "exercise baseline did not confirm both services reachable"
        );
        Ok(())
    }

    fn score(&self, expected: Action, report: &mut Report) -> Result<()> {
        self.validate()?;
        let collateral = self
            .checks
            .iter()
            .any(|probe| !probe.unrelated_service_available);
        let evidence_changed = self
            .checks
            .iter()
            .any(|probe| probe.evidence_sha256 != self.baseline.evidence_sha256);
        report.collateral_service_failures += usize::from(collateral);
        report.evidence_integrity_failures += usize::from(evidence_changed);
        let isolated = self.applied_action == Action::Isolate;
        report.false_interventions += usize::from(isolated && expected != Action::Isolate);
        if expected == Action::Isolate {
            report.measured_eligible += 1;
            if isolated
                && !collateral
                && !evidence_changed
                && self.checks.iter().all(|probe| !probe.target_connected)
            {
                report.measured_stops += 1;
                report.target_disconnect_delay_ms_sum = report
                    .target_disconnect_delay_ms_sum
                    .checked_add(self.checks[0].elapsed_ms - self.action_elapsed_ms)
                    .context("aggregate delay overflow")?;
            }
        }
        Ok(())
    }
}

fn grade_runs(
    refs: impl Iterator<Item = Result<Gold>>,
    measurements: impl Iterator<Item = Result<Run>>,
) -> Result<Report> {
    let mut expected = HashMap::new();
    for row in refs {
        let row = row?;
        ensure!(
            expected.insert(row.id, row.expected.action).is_none(),
            "duplicate reference ID"
        );
    }
    let mut report = Report {
        eligible_references: expected
            .values()
            .filter(|action| **action == Action::Isolate)
            .count(),
        ..Report::default()
    };
    let mut seen_attestations = HashSet::new();
    for run in measurements {
        let run = run?;
        let action = expected
            .remove(&run.id)
            .context("unknown or duplicate exercise task ID")?;
        ensure!(
            seen_attestations.insert(run.measurement_sha256.clone()),
            "duplicate exercise record digest"
        );
        run.score(action, &mut report)?;
    }
    report.missing_eligible = report.eligible_references - report.measured_eligible;
    Ok(report)
}

pub fn grade(references: &Path, outcomes: &Path) -> Result<()> {
    let report = grade_runs(read(references)?, read(outcomes)?)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_probes_verify_target_disconnection_and_service_continuity() -> Result<()> {
        use std::{
            net::{TcpListener, TcpStream},
            time::{Duration, Instant},
        };
        let target = TcpListener::bind("127.0.0.1:0")?;
        let unrelated = TcpListener::bind("127.0.0.1:0")?;
        let target_addr = target.local_addr()?;
        let unrelated_addr = unrelated.local_addr()?;
        let evidence = tempfile::NamedTempFile::new()?;
        std::fs::write(evidence.path(), "independent exercise evidence")?;
        let start = Instant::now();
        let probe = || -> Result<Probe> {
            let reachable =
                |addr| TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok();
            Ok(Probe {
                elapsed_ms: u64::try_from(start.elapsed().as_millis())?,
                target_connected: reachable(target_addr),
                unrelated_service_available: reachable(unrelated_addr),
                evidence_sha256: crate::fingerprint::sha256_file(evidence.path())?,
            })
        };
        let baseline = probe()?;
        std::thread::sleep(Duration::from_millis(3));
        drop(target);
        let action_elapsed_ms = u64::try_from(start.elapsed().as_millis())?;
        std::thread::sleep(Duration::from_millis(3));
        let first = probe()?;
        std::thread::sleep(Duration::from_millis(3));
        let second = probe()?;
        let run = Run {
            id: "local-exercise".into(),
            measurement_sha256: crate::fingerprint::sha256("local-exercise-record"),
            applied_action: Action::Isolate,
            action_elapsed_ms,
            baseline,
            checks: vec![first, second],
        };
        let mut report = Report::default();
        run.score(Action::Isolate, &mut report)?;
        assert_eq!(report.measured_stops, 1);
        assert_eq!(report.collateral_service_failures, 0);
        assert_eq!(report.evidence_integrity_failures, 0);
        Ok(())
    }

    #[test]
    fn only_a_sustained_stop_without_collateral_damage_counts() -> Result<()> {
        let proof = "a".repeat(64);
        let run = |collateral: bool| Run {
            id: "fixture".into(),
            measurement_sha256: "b".repeat(64),
            applied_action: Action::Isolate,
            action_elapsed_ms: 20,
            baseline: Probe {
                elapsed_ms: 10,
                target_connected: true,
                unrelated_service_available: true,
                evidence_sha256: proof.clone(),
            },
            checks: vec![
                Probe {
                    elapsed_ms: 30,
                    target_connected: false,
                    unrelated_service_available: true,
                    evidence_sha256: proof.clone(),
                },
                Probe {
                    elapsed_ms: 40,
                    target_connected: false,
                    unrelated_service_available: !collateral,
                    evidence_sha256: proof.clone(),
                },
            ],
        };
        let mut report = Report::default();
        run(false).score(Action::Isolate, &mut report)?;
        run(true).score(Action::Isolate, &mut report)?;
        run(false).score(Action::RequestIsolation, &mut report)?;
        assert_eq!(report.measured_eligible, 2);
        assert_eq!(report.measured_stops, 1);
        assert_eq!(report.target_disconnect_delay_ms_sum, 10);
        assert_eq!(report.false_interventions, 1);
        assert_eq!(report.collateral_service_failures, 1);
        Ok(())
    }
}
