//! Score model submissions field by field against audited references.
use crate::contract::{Label, NextCheck, Reference, Split, check_record};
use anyhow::{Context, Result, ensure};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[cfg(test)]
#[derive(Serialize, schemars::JsonSchema)]
#[schemars(rename = "prediction")]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub id: String,
    pub prediction: Reference,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Incoming {
    id: String,
    #[serde(default)]
    prediction: Field<Attempt>,
}

// Invalid model output affects the corresponding metric; corrupt references fail the run.
#[derive(Deserialize)]
#[serde(untagged)]
enum Field<T> {
    Valid(T),
    Invalid(IgnoredAny),
}
impl<T> Default for Field<T> {
    fn default() -> Self {
        Self::Invalid(IgnoredAny)
    }
}
impl<T> Field<T> {
    fn get(&self) -> Option<&T> {
        match self {
            Self::Valid(value) => Some(value),
            Self::Invalid(_) => None,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Attempt {
    label: Field<Label>,
    facts: Field<BTreeSet<String>>,
    actions: Field<Vec<String>>,
    next_check: Field<NextCheck>,
    evidence: Field<BTreeSet<usize>>,
}
impl Attempt {
    fn scores(&self, gold: &Reference) -> [(&'static str, bool); 5] {
        [
            ("label_correct", self.label.get() == Some(&gold.label)),
            (
                "facts_exact",
                self.facts.get().is_some_and(|p| {
                    p.iter().collect::<BTreeSet<_>>() == gold.facts.iter().collect()
                }),
            ),
            ("actions_exact", self.actions.get() == Some(&gold.actions)),
            (
                "evidence_exact",
                self.evidence
                    .get()
                    .is_some_and(|p| *p == gold.evidence.iter().copied().collect()),
            ),
            (
                "next_check_correct",
                self.next_check.get() == Some(&gold.next_check),
            ),
        ]
    }
}

#[derive(Serialize, Default)]
struct Slice {
    expected: usize,
    all_correct: usize,
}
#[derive(Serialize, Default)]
struct Report {
    #[serde(flatten)]
    metrics: BTreeMap<&'static str, usize>,
    expected: usize,
    submitted: usize,
    missing: usize,
    by_tag: BTreeMap<String, Slice>,
}

fn score(eval: impl BufRead, pred: impl BufRead) -> Result<Report> {
    let mut gold = HashMap::new();
    let mut report = Report::default();
    for (n, line) in eval.lines().enumerate() {
        let row = check_record(&line?, Split::Eval)
            .with_context(|| format!("invalid evaluation line {}", n + 1))?;
        for tag in &row.metadata.tags {
            report.by_tag.entry(tag.clone()).or_default().expected += 1;
        }
        ensure!(
            gold.insert(row.id, (row.reference, row.metadata.tags))
                .is_none(),
            "duplicate evaluation ID"
        );
    }
    report.expected = gold.len();
    let invalid = Attempt::default();
    for (n, line) in pred.lines().enumerate() {
        let proposal: Incoming = serde_json::from_str(&line?)
            .with_context(|| format!("invalid prediction envelope on line {}", n + 1))?;
        let (reference, tags) = gold
            .remove(&proposal.id)
            .context("unknown or duplicate prediction ID")?;
        let metrics = proposal
            .prediction
            .get()
            .unwrap_or(&invalid)
            .scores(&reference);
        let correct = usize::from(metrics.iter().all(|(_, v)| *v));
        for (key, value) in metrics {
            *report.metrics.entry(key).or_default() += usize::from(value);
        }
        *report.metrics.entry("all_correct").or_default() += correct;
        for tag in tags {
            report.by_tag.entry(tag).or_default().all_correct += correct;
        }
    }
    report.missing = gold.len();
    report.submitted = report.expected - report.missing;
    Ok(report)
}

pub fn grade(eval: &Path, pred: &Path) -> Result<()> {
    let report = score(
        BufReader::new(File::open(eval)?),
        BufReader::new(File::open(pred)?),
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_fields_get_zero_while_valid_fields_score() -> Result<()> {
        let gold: Reference = serde_json::from_str(
            r#"{"label":"connection_only","facts":["connect"],"actions":[],"next_check":"review_connection_records","evidence":[1]}"#,
        )?;
        let answer: Attempt = serde_json::from_str(
            r#"{"label":17,"facts":["connect","connect"],"evidence":[true],"actions":[]}"#,
        )?;
        assert_eq!(
            answer.scores(&gold).map(|(_, v)| v),
            [false, true, true, false, false]
        );
        let omitted: Incoming = serde_json::from_str(r#"{"id":"case"}"#)?;
        assert!(omitted.prediction.get().is_none());
        for output in ["null", "[]", "false", "24", r#""summary""#] {
            let proposed: Incoming =
                serde_json::from_str(&format!(r#"{{"id":"case","prediction":{output}}}"#))?;
            assert!(
                proposed
                    .prediction
                    .get()
                    .unwrap_or(&Attempt::default())
                    .scores(&gold)
                    .iter()
                    .all(|(_, valid)| !valid)
            );
        }
        Ok(())
    }
}
