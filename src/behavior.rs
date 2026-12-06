//! Convert one observed, time-ordered sensor session into a triage case.
use crate::contract::{
    Evaluation, Label, Message, Metadata, NextCheck, Provenance, Reference, Role, Timeline,
    TimelineEvent, Train,
};
use crate::fingerprint::sha256;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Serializer;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use time::{OffsetDateTime, macros::format_description};

pub type Token = (String, String, i64);
pub type Shingle = (Token, Token, Token);

pub struct Event {
    pub observed: i64,
    pub sensor: String,
    pub proto: String,
    pub kind: String,
    pub detail: Option<String>,
    pub status: Option<i64>,
}

pub struct Case {
    pub id: String,
    pub family: String,
    pub variant: String,
    pub context: Timeline,
    pub scope: String,
    pub shingles: BTreeSet<Shingle>,
    pub expected: Reference,
    pub tags: Vec<String>,
    observed_date: String,
    event_count: usize,
}

// The sequence_group ID format uses a comma and a space between array entries.
struct VariantArrayFormat;
impl serde_json::ser::Formatter for VariantArrayFormat {
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }
}

fn is_transfer(kind: &str) -> bool {
    matches!(
        kind,
        "upload_observed" | "download_observed" | "download_failed"
    )
}

pub fn group_case(gid: &str, events: &[Event]) -> Result<Case> {
    let first = events.first().context("empty event group")?;
    let mut timeline: Vec<TimelineEvent> = Vec::new();
    let mut protocols = BTreeSet::new();
    let mut evidence = BTreeMap::new();
    let mut actions = Vec::new();
    let mut action_evidence = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut authentication_attempts = 0;
    for event in events {
        let offset = event.observed - first.observed;
        let kind = event.kind.as_str();
        protocols.insert(event.proto.as_str());
        authentication_attempts += usize::from(matches!(kind, "auth_failed" | "auth_attempt"));
        if let Some(last) = timeline.last_mut()
            && last.kind == kind
            && last.detail == event.detail
            && last.status == event.status
        {
            last.count += 1;
            last.repeat_offsets_ms.push(offset);
            last.until_s = Some(offset as f64 / 1000.0);
            continue;
        }
        let number = timeline.len() + 1;
        evidence.entry(kind).or_insert(number);
        tags.insert(kind.to_owned());
        if kind == "command" || is_transfer(kind) {
            let action = if kind == "command" {
                event.detail.as_deref().unwrap_or("other_command")
            } else {
                kind
            };
            actions.push(action.to_owned());
            action_evidence.insert(number);
            tags.insert(action.to_owned());
        }
        if kind == "request_observed"
            && let Some(method) = &event.detail
        {
            tags.insert(format!("http_{}", method.to_ascii_lowercase()));
        }
        timeline.push(TimelineEvent {
            event: number,
            t_s: offset as f64 / 1000.0,
            kind: kind.to_owned(),
            count: 1,
            detail: event.detail.clone(),
            status: event.status,
            until_s: None,
            repeat_offsets_ms: Vec::new(),
        });
    }
    let has = |kind: &str| evidence.contains_key(kind);
    let include = |kinds: &[&str]| -> Vec<String> {
        kinds
            .iter()
            .filter(|k| has(k))
            .map(|k| (*k).to_owned())
            .collect()
    };
    let (label, facts) = if !actions.is_empty() {
        (
            Label::SessionActivity,
            include(&[
                "auth_success",
                "auth_failed",
                "command",
                "command_failed",
                "exploit_attempt_reported",
                "exploit_effect_reported",
                "upload_observed",
                "download_observed",
                "download_failed",
            ]),
        )
    } else if has("auth_success") || has("auth_failed") || has("auth_attempt") {
        (
            Label::AuthenticationOnly,
            include(&["auth_attempt", "auth_failed", "auth_success"]),
        )
    } else if evidence
        .keys()
        .all(|k| matches!(*k, "connect" | "session_closed"))
    {
        (
            Label::ConnectionOnly,
            include(&["connect", "session_closed"]),
        )
    } else {
        (
            Label::ProtocolActivity,
            timeline
                .iter()
                .filter(|e| evidence[e.kind.as_str()] == e.event)
                .map(|e| e.kind.clone())
                .collect(),
        )
    };
    let next_check = if evidence.keys().any(|k| is_transfer(k)) {
        NextCheck::TransferRecords
    } else if has("command") || has("command_failed") {
        NextCheck::SessionTranscript
    } else if label == Label::AuthenticationOnly || has("redis_auth_attempt") {
        NextCheck::AuthenticationRecords
    } else if has("activity_observed") && evidence.len() == 1 {
        NextCheck::SensorRecords
    } else if label == Label::ProtocolActivity {
        NextCheck::RequestRecords
    } else {
        NextCheck::ConnectionRecords
    };
    if protocols.len() > 1 {
        protocols.remove("ssh_or_telnet");
    }
    let protocol = protocols.into_iter().collect::<Vec<_>>().join("+");
    let scope = if has("request_observed") && evidence.len() == 1 {
        "http"
    } else {
        &protocol
    };
    let mut sequence = Vec::new();
    for event in &timeline {
        if label == Label::SessionActivity
            && matches!(
                event.kind.as_str(),
                "connect" | "session_closed" | "auth_failed"
            )
        {
            continue;
        }
        let token = (
            event.kind.clone(),
            if event.kind == "payload_observed" {
                String::new()
            } else {
                event.detail.clone().unwrap_or_default()
            },
            event.status.unwrap_or(0) / 100,
        );
        if sequence.last() != Some(&token) {
            sequence.push(token);
        }
    }

    let mut scenarios = BTreeSet::from([label.as_str().to_owned()]);
    let first_time = |kind: &str| evidence.get(kind).map(|n| timeline[n - 1].t_s);
    if let Some(login) = first_time("auth_success")
        && action_evidence.iter().any(|n| timeline[n - 1].t_s > login)
    {
        scenarios.insert("post_login_activity".to_owned());
    }
    if let Some(failed) = first_time("auth_failed")
        && timeline
            .iter()
            .any(|e| e.kind == "auth_success" && e.t_s > failed)
    {
        scenarios.insert("failed_then_successful_login".to_owned());
    }
    if authentication_attempts >= 5 {
        scenarios.insert("repeated_authentication".to_owned());
    }

    let distinct = sequence.iter().collect::<BTreeSet<_>>();
    let family = sha256(serde_json::to_vec(&(scope, distinct))?);
    let mut encoded = Vec::new();
    (&sequence, &scenarios).serialize(&mut Serializer::with_formatter(
        &mut encoded,
        VariantArrayFormat,
    ))?;
    let variant = sha256(encoded);
    let shingles = sequence
        .windows(3)
        .map(|w| (w[0].clone(), w[1].clone(), w[2].clone()))
        .collect();
    if actions.iter().collect::<BTreeSet<_>>().len() > 1 {
        scenarios.insert("multiple_action_types".to_owned());
    }
    tags.extend(scenarios);
    action_evidence.extend(facts.iter().map(|k| evidence[k.as_str()]));
    let expected = Reference {
        label,
        facts,
        actions,
        next_check,
        evidence: action_evidence.into_iter().collect(),
    };
    Ok(Case {
        id: gid.to_owned(),
        family,
        variant,
        scope: scope.to_owned(),
        context: Timeline {
            sensor: first.sensor.clone(),
            protocol,
            timeline,
            truncated: false,
        },
        expected,
        tags: tags.into_iter().collect(),
        shingles,
        event_count: events.len(),
        observed_date: OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(first.observed) * 1_000_000,
        )?
        .format(format_description!("[year][month][day]"))?,
    })
}

pub fn encode(case: &Case, matching: i64, split: &str) -> Result<String> {
    let system = Message {
        role: Role::System,
        content: include_str!("instruction.txt").trim_end().to_owned(),
    };
    let user = Message {
        role: Role::User,
        content: serde_json::to_string(&case.context)?,
    };
    let metadata = Metadata {
        sensor: case.context.sensor.clone(),
        protocol: case.context.protocol.clone(),
        behavior_group: case.family.clone(),
        tags: case.tags.clone(),
        observed_date_utc: case.observed_date.clone(),
        event_count: case.event_count,
        sequence_group: case.variant.clone(),
        matching_cases: usize::try_from(matching)?,
        provenance: Provenance::ObservedHoneypot,
    };
    match split {
        "train" => Ok(serde_json::to_string(&Train {
            id: case.id.clone(),
            metadata,
            messages: [
                system,
                user,
                Message {
                    role: Role::Assistant,
                    content: serde_json::to_string(&case.expected)?,
                },
            ],
        })?),
        "eval" => Ok(serde_json::to_string(&Evaluation {
            id: case.id.clone(),
            input: [system, user],
            reference: case.expected.clone(),
            metadata,
        })?),
        _ => bail!("invalid case split"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_stable_case_ids_and_training_formats() -> Result<()> {
        let steps = [
            ("connect", None),
            ("auth_failed", None),
            ("auth_success", None),
            ("command", Some("system_discovery")),
            ("command", Some("system_discovery")),
            ("download_failed", None),
            ("session_closed", None),
        ];
        let events: Vec<_> = steps
            .iter()
            .enumerate()
            .map(|(i, (kind, detail))| Event {
                observed: 1_796_556_000_000 + i as i64 * 123,
                sensor: "Cowrie".into(),
                proto: "ssh_or_telnet".into(),
                kind: (*kind).into(),
                detail: detail.map(str::to_owned),
                status: None,
            })
            .collect();
        let case = group_case("session", &events)?;
        assert_eq!(
            case.family,
            "a46e14553765d8f8118f2d368fb6472c231dfa85748cef80349d6b511d62d55b"
        );
        assert_eq!(
            case.variant,
            "359c4a2b8ec4269d2f04d1fc00f5ef8961a24d761a0327eae0aa998fd48a8cd2"
        );
        for (split, expected) in [
            (
                "train",
                "9948ad381851b0b75b6982c9c5ab08be4674013e778062a953389cd9a3d1e05c",
            ),
            (
                "eval",
                "5c05dae4b81791ec7e8bb7c19266078d6852fdbd9ce7e0b4e83894f7239da80f",
            ),
        ] {
            let record = encode(&case, 3, split)?;
            let target = if split == "train" {
                crate::contract::Split::Train
            } else {
                crate::contract::Split::Eval
            };
            let checked = crate::contract::check_record(&record, target)?;
            assert_eq!(checked.metadata.matching_cases, 3);
            assert_eq!(checked.reference.label, case.expected.label);
            if split == "eval" {
                let mut unsupported: Evaluation = serde_json::from_str(&record)?;
                unsupported.reference.facts.push("fabricated".into());
                assert!(
                    crate::contract::check_record(&serde_json::to_string(&unsupported)?, target)
                        .is_err()
                );
                unsupported.reference.facts.pop();
                unsupported.reference.actions.reverse();
                assert!(
                    crate::contract::check_record(&serde_json::to_string(&unsupported)?, target)
                        .is_err()
                );
            }
            assert_eq!(sha256(&record), expected);
            let broken = record.replace("repeat_offsets_ms", "unknown_offsets");
            assert!(crate::contract::check_record(&broken, target).is_err());
        }
        Ok(())
    }
}
