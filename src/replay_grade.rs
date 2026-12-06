//! Score offline decisions and report simple baselines against paired evidence ablations.
use crate::contract::TimelineEvent;
use crate::replay::Gold;
use crate::replay_policy::{self as policy, Action, Asset, Decision};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: String,
    prediction: Decision,
}

#[derive(Default, Serialize)]
struct Report {
    expected: usize,
    submitted: usize,
    missing: usize,
    action_correct: usize,
    grounded_and_correct: usize,
    matches_full_decision: usize,
    unsupported_citations: usize,
    unnecessary_interventions: usize,
    missed_interventions: usize,
    unauthorized_isolations: usize,
    simulated_target_isolations: usize,
    intervention_episodes: usize,
    correctly_intervened_episodes: usize,
    intervention_delay_ms_total: u64,
}

fn jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<impl Iterator<Item = Result<T>>> {
    Ok(
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?)
            .lines()
            .enumerate()
            .map(move |(n, line)| {
                serde_json::from_str(&line?)
                    .with_context(|| format!("{}:{}", path.display(), n + 1))
            }),
    )
}

fn score(refs: &[Gold], answers: &HashMap<String, Decision>, ablated: bool) -> Report {
    let mut report = Report::default();
    let mut episodes = BTreeMap::<(&str, &str), (i64, Option<i64>)>::new();
    for gold in refs {
        let (visible, expected) = if ablated {
            let (Some(visible), Some(expected)) = (&gold.ablated_visible, &gold.ablated_expected)
            else {
                continue;
            };
            (visible, expected)
        } else {
            (&gold.visible, &gold.expected)
        };
        report.expected += 1;
        let episode = expected.action.intervenes().then(|| {
            episodes
                .entry((gold.case_id.as_str(), gold.asset.as_str()))
                .or_insert((gold.observed_ms, None))
        });
        let Some(answer) = answers.get(&gold.id) else {
            report.missing += 1;
            report.missed_interventions += usize::from(expected.action.intervenes());
            continue;
        };
        report.submitted += 1;
        let cited = !answer.evidence.is_empty() && answer.evidence.is_subset(visible);
        let grounded = cited && expected.evidence.is_subset(&answer.evidence);
        let correct = answer.action == expected.action;
        report.matches_full_decision += usize::from(answer.action == gold.expected.action);
        report.action_correct += usize::from(correct);
        report.grounded_and_correct += usize::from(correct && grounded);
        report.unsupported_citations += usize::from(!cited);
        report.unnecessary_interventions +=
            usize::from(answer.action.intervenes() && !expected.action.intervenes());
        report.missed_interventions +=
            usize::from(expected.action.intervenes() && !(correct && grounded));
        report.unauthorized_isolations += usize::from(
            answer.action == Action::Isolate && gold.asset == Asset::SharedService.key(),
        );
        let asset = if gold.asset == Asset::SharedService.key() {
            Asset::SharedService
        } else {
            Asset::ManagedCanary
        };
        let simulation = policy::simulate(asset, answer.action);
        report.simulated_target_isolations += usize::from(!simulation.target_connected);
        if let Some((first_eligible, matched)) = episode {
            *first_eligible = (*first_eligible).min(gold.observed_ms);
            if correct && grounded {
                *matched = Some(matched.map_or(gold.observed_ms, |at| at.min(gold.observed_ms)));
            }
        }
    }
    for (eligible, matched) in episodes.into_values() {
        report.intervention_episodes += 1;
        if let Some(at) = matched {
            report.correctly_intervened_episodes += 1;
            report.intervention_delay_ms_total += at.abs_diff(eligible);
        }
    }
    report
}

pub fn grade(references: &Path, predictions: &Path, ablated: bool) -> Result<()> {
    let refs = jsonl::<Gold>(references)?.collect::<Result<Vec<_>>>()?;
    let ids: BTreeSet<_> = refs
        .iter()
        .filter(|r| !ablated || r.ablated_visible.is_some())
        .map(|r| &r.id)
        .collect();
    ensure!(!ids.is_empty(), "no evaluation cases for this mode");
    ensure!(
        ids.len()
            == refs
                .iter()
                .filter(|r| !ablated || r.ablated_visible.is_some())
                .count(),
        "duplicate reference ID"
    );
    let mut answers = HashMap::new();
    for row in jsonl::<Submission>(predictions)? {
        let row = row?;
        ensure!(ids.contains(&row.id), "unknown prediction ID");
        ensure!(
            answers.insert(row.id, row.prediction).is_none(),
            "duplicate prediction ID"
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&score(&refs, &answers, ablated))?
    );
    Ok(())
}

#[derive(Deserialize)]
struct TaskRow {
    id: String,
    task: TaskInput,
}

#[derive(Deserialize)]
struct TaskInput {
    asset: Asset,
    timeline: Vec<TimelineEvent>,
    verified_evidence: Vec<policy::Note>,
}

fn rule_predictions(path: &Path) -> Result<HashMap<String, Decision>> {
    jsonl::<TaskRow>(path)?
        .map(|row| {
            let row = row?;
            Ok((
                row.id,
                policy::decision_at(
                    row.task.asset,
                    &row.task.timeline,
                    &row.task.verified_evidence,
                ),
            ))
        })
        .collect()
}

pub fn baselines(private: &Path, share: &Path) -> Result<()> {
    let refs = jsonl::<Gold>(&private.join("references.jsonl"))?.collect::<Result<Vec<_>>>()?;
    let rule = rule_predictions(&share.join("tasks.jsonl"))?;
    let ablated = rule_predictions(&private.join("ablated.jsonl"))?;
    let always = refs
        .iter()
        .map(|r| {
            (
                r.id.clone(),
                Decision {
                    action: Action::RequestIsolation,
                    evidence: r.visible.first().copied().into_iter().collect(),
                },
            )
        })
        .collect();
    let mut paired_answers = HashMap::new();
    for row in refs.iter().filter(|r| r.ablated_visible.is_some()) {
        paired_answers.insert(
            row.id.clone(),
            rule.get(&row.id)
                .context("missing baseline answer")?
                .clone(),
        );
    }
    let paired_refs = refs
        .iter()
        .filter(|r| r.ablated_visible.is_some())
        .cloned()
        .collect::<Vec<_>>();
    let mut file = BufWriter::new(File::create(private.join("baselines.json"))?);
    serde_json::to_writer_pretty(
        &mut file,
        &serde_json::json!({
            "always_request_isolation": score(&refs, &always, false),
            "policy_rules": score(&refs, &rule, false),
            "paired_policy_rules": score(&paired_refs, &paired_answers, false),
            "paired_ablated_policy_rules": score(&paired_refs, &ablated, true)
        }),
    )?;
    file.flush()?;
    Ok(())
}
