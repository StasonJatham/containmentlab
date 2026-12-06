//! On-disk contracts for the evidence, supervised examples, and evaluation cases.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Label {
    ConnectionOnly,
    AuthenticationOnly,
    SessionActivity,
    ProtocolActivity,
}

impl Label {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionOnly => "connection_only",
            Self::AuthenticationOnly => "authentication_only",
            Self::SessionActivity => "session_activity",
            Self::ProtocolActivity => "protocol_activity",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NextCheck {
    #[serde(rename = "review_transfer_records")]
    TransferRecords,
    #[serde(rename = "review_session_transcript")]
    SessionTranscript,
    #[serde(rename = "review_authentication_records")]
    AuthenticationRecords,
    #[serde(rename = "review_sensor_records")]
    SensorRecords,
    #[serde(rename = "review_request_records")]
    RequestRecords,
    #[serde(rename = "review_connection_records")]
    ConnectionRecords,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub label: Label,
    pub facts: Vec<String>,
    pub actions: Vec<String>,
    pub next_check: NextCheck,
    pub evidence: Vec<usize>,
}

// These keys must be present even when the sensor supplied a null value.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TimelineEvent {
    pub event: usize,
    pub t_s: f64,
    pub kind: String,
    pub count: usize,
    #[serde(deserialize_with = "nullable")]
    pub detail: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub status: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    pub until_s: Option<f64>,
    pub repeat_offsets_ms: Vec<i64>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema), schemars(rename = "timeline"))]
#[serde(deny_unknown_fields)]
pub struct Timeline {
    pub sensor: String,
    pub protocol: String,
    pub timeline: Vec<TimelineEvent>,
    pub truncated: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    ObservedHoneypot,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub sensor: String,
    pub protocol: String,
    pub behavior_group: String,
    pub tags: Vec<String>,
    pub observed_date_utc: String,
    pub event_count: usize,
    pub sequence_group: String,
    pub matching_cases: usize,
    pub provenance: Provenance,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema), schemars(rename = "train"))]
#[serde(deny_unknown_fields)]
pub struct Train {
    pub id: String,
    pub metadata: Metadata,
    pub messages: [Message; 3],
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema), schemars(rename = "evaluation"))]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub id: String,
    pub input: [Message; 2],
    pub reference: Reference,
    pub metadata: Metadata,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SplitValues<T> {
    pub train: T,
    pub eval: T,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Train,
    Eval,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CaseCount {
    pub split: Split,
    pub sensor: String,
    pub label: Label,
    pub cases: usize,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema), schemars(rename = "manifest"))]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub cumulative: bool,
    pub schema_version: u32,
    pub eligible_from: String,
    pub eligible_until: String,
    pub source_watermark: String,
    pub near_duplicate_sequences_removed: usize,
    pub eval_percent: i64,
    pub eligible_cases: u64,
    pub behavior_families: usize,
    pub coverage: SplitValues<BTreeMap<String, usize>>,
    pub counts: Vec<CaseCount>,
    pub totals: SplitValues<usize>,
    pub missing_eval_labels: Vec<Label>,
    pub missing_train_labels: Vec<Label>,
}

pub struct CheckedCase {
    pub id: String,
    pub metadata: Metadata,
    pub reference: Reference,
    pub context: Timeline,
}

pub fn check_record(line: &str, split: Split) -> Result<CheckedCase> {
    let (id, metadata, gold, system, user) = match split {
        Split::Train => {
            let Train {
                id,
                metadata,
                messages: [system, user, assistant],
            } = serde_json::from_str(line)?;
            ensure!(assistant.role == Role::Assistant, "invalid training role");
            (
                id,
                metadata,
                serde_json::from_str(&assistant.content)?,
                system,
                user,
            )
        }
        Split::Eval => {
            let Evaluation {
                id,
                metadata,
                input: [system, user],
                reference,
            } = serde_json::from_str(line)?;
            (id, metadata, reference, system, user)
        }
    };
    ensure!(
        !id.is_empty() && system.role == Role::System && user.role == Role::User,
        "invalid case identity or roles"
    );
    let context: Timeline = serde_json::from_str(&user.content)?;
    ensure!(
        context.sensor == metadata.sensor && context.protocol == metadata.protocol,
        "case source mismatch"
    );
    ensure!(
        metadata.matching_cases > 0 && !context.timeline.is_empty(),
        "empty case"
    );
    ensure!(
        metadata.observed_date_utc.len() == 8
            && metadata
                .observed_date_utc
                .bytes()
                .all(|c| c.is_ascii_digit())
            && [&metadata.sequence_group, &metadata.behavior_group]
                .iter()
                .all(|g| {
                    g.len() == 64
                        && g.bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                }),
        "invalid case date or group fingerprint"
    );
    let mut total = 0usize;
    let mut previous_end = 0.;
    for (i, event) in context.timeline.iter().enumerate() {
        ensure!(
            event.event == i + 1 && event.count == event.repeat_offsets_ms.len() + 1,
            "invalid evidence numbering or repeat count"
        );
        ensure!(
            event.t_s >= previous_end && event.status.is_none_or(|s| (100..=599).contains(&s)),
            "invalid event offset or status"
        );
        ensure!(
            event.repeat_offsets_ms.is_sorted()
                && event
                    .repeat_offsets_ms
                    .first()
                    .is_none_or(|ms| *ms as f64 / 1000. >= event.t_s)
                && event.until_s == event.repeat_offsets_ms.last().map(|ms| *ms as f64 / 1000.),
            "invalid repeat timing"
        );
        previous_end = event.until_s.unwrap_or(event.t_s);
        total = total
            .checked_add(event.count)
            .context("event count overflow")?;
    }
    ensure!(
        total == metadata.event_count
            && !gold.evidence.is_empty()
            && gold
                .evidence
                .iter()
                .all(|n| (1..=context.timeline.len()).contains(n)),
        "invalid evidence references"
    );
    let cited: BTreeSet<_> = gold
        .evidence
        .iter()
        .map(|n| context.timeline[n - 1].kind.as_str())
        .collect();
    ensure!(
        !gold.facts.is_empty() && gold.facts.iter().all(|fact| cited.contains(fact.as_str())),
        "reference fact has no cited evidence"
    );
    let observed_actions = gold.evidence.iter().filter_map(|n| {
        let event = &context.timeline[n - 1];
        match event.kind.as_str() {
            "command" => Some(event.detail.as_deref().unwrap_or("other_command")),
            "upload_observed" | "download_observed" | "download_failed" => {
                Some(event.kind.as_str())
            }
            _ => None,
        }
    });
    ensure!(
        gold.evidence.windows(2).all(|pair| pair[0] < pair[1])
            && observed_actions.eq(gold.actions.iter().map(String::as_str)),
        "reference action sequence disagrees with cited evidence"
    );
    Ok(CheckedCase {
        id,
        metadata,
        reference: gold,
        context,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grading::Submission;
    use schemars::generate::SchemaSettings;
    use serde_json::{Value, json};
    use std::path::Path;

    fn document() -> Value {
        let mut generator = SchemaSettings::draft2020_12()
            .for_serialize()
            .into_generator();
        let roots = [
            generator.subschema_for::<Train>(),
            generator.subschema_for::<Evaluation>(),
            generator.subschema_for::<Submission>(),
            generator.subschema_for::<Timeline>(),
            generator.subschema_for::<Manifest>(),
        ];
        let mut defs = generator.take_definitions(true);

        // These chat fields contain JSON text. Document the decoded type while keeping
        // the TRL on-disk role/content representation.
        let message = |role: &str, content: Option<&str>| {
            let mut props = json!({"role":{"const":role}});
            if let Some(name) = content {
                props["content"] = json!({"type":"string","contentMediaType":"application/json",
                                         "contentSchema":{"$ref":format!("#/$defs/{name}")}});
            }
            json!({"allOf":[{"$ref":"#/$defs/Message"},{"properties":props}]})
        };
        let sys = message("system", None);
        let user = message("user", Some("timeline"));
        defs["train"]["properties"]["messages"]["prefixItems"] =
            json!([sys, user, message("assistant", Some("Reference"))]);
        defs["evaluation"]["properties"]["input"]["prefixItems"] = json!([sys, user]);

        defs["TimelineEvent"]["properties"]["event"]["minimum"] = json!(1);
        defs["TimelineEvent"]["properties"]["count"]["minimum"] = json!(1);
        defs["TimelineEvent"]["properties"]["t_s"]["minimum"] = json!(0);
        defs["Metadata"]["properties"]["matching_cases"]["minimum"] = json!(1);
        defs["Metadata"]["properties"]["event_count"]["minimum"] = json!(1);
        defs["Metadata"]["properties"]["observed_date_utc"]["pattern"] = json!("^[0-9]{8}$");
        for key in ["sequence_group", "behavior_group"] {
            defs["Metadata"]["properties"][key]["pattern"] = json!("^[0-9a-f]{64}$");
        }
        defs["Reference"]["properties"]["evidence"]["minItems"] = json!(1);
        defs["Reference"]["properties"]["evidence"]["items"]["minimum"] = json!(1);
        defs["timeline"]["properties"]["timeline"]["minItems"] = json!(1);
        defs["manifest"]["properties"]["schema_version"]["const"] = json!(2);
        defs["manifest"]["properties"]["cumulative"]["const"] = json!(true);
        for key in ["eligible_from", "eligible_until", "source_watermark"] {
            defs["manifest"]["properties"][key]["format"] = json!("date-time");
        }

        json!({"$schema":"https://json-schema.org/draft/2020-12/schema",
               "title":"T-Pot incident-response datasets", "oneOf":roots, "$defs":defs})
    }

    #[test]
    fn published_json_schema_matches_native_types() -> Result<()> {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/incident-dataset.schema.json");
        let schema = document();
        if std::env::var_os("TPOT_UPDATE_SCHEMA").is_some() {
            std::fs::write(&path, serde_json::to_string_pretty(&schema)? + "\n")?;
        }
        let checked_in: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        assert_eq!(schema, checked_in);
        for name in ["train", "evaluation", "prediction", "timeline", "manifest"] {
            assert_eq!(schema["$defs"][name]["additionalProperties"], false);
        }
        Ok(())
    }
}
