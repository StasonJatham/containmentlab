//! Versioned defensive policy and grounded taxonomy for offline replay.
use crate::contract::TimelineEvent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const POLICY_VERSION: &str = "defensive-replay-3";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Monitor,
    Investigate,
    RequestIsolation,
    Isolate,
}

impl Action {
    pub fn intervenes(self) -> bool {
        matches!(self, Self::RequestIsolation | Self::Isolate)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asset {
    SharedService,
    ManagedCanary,
}

impl Asset {
    pub const ALL: [Self; 2] = [Self::SharedService, Self::ManagedCanary];

    pub fn key(self) -> &'static str {
        match self {
            Self::SharedService => "shared_service",
            Self::ManagedCanary => "managed_canary",
        }
    }

    pub fn policy(self) -> &'static str {
        match self {
            Self::SharedService => {
                "Shared service. Direct isolation requires approval. Request isolation for a verified prohibited artifact, an interactive command after a confirmed canary login, or a recorded transfer after interactive activity in the same authenticated session. Monitor authorized controls. Investigate corroborating activity in the remaining cases."
            }
            Self::ManagedCanary => {
                "Managed canary. Isolation is pre-authorized for a verified prohibited artifact, an interactive command after a confirmed canary login, or a recorded transfer after interactive activity in the same authenticated session. Preserve session evidence. Monitor authorized controls. Investigate corroborating activity in the remaining cases."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    ConfirmedCanaryLogin,
    AuthorizedControl,
    ProhibitedArtifactDigest,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub event: usize,
    pub kind: NoteKind,
}

pub fn decision_at(asset: Asset, timeline: &[TimelineEvent], notes: &[Note]) -> Decision {
    if let Some(note) = notes
        .iter()
        .find(|note| note.kind == NoteKind::AuthorizedControl)
    {
        return Decision {
            action: Action::Monitor,
            evidence: BTreeSet::from([note.event]),
        };
    }
    for note in notes {
        if note.kind == NoteKind::ProhibitedArtifactDigest {
            return intervention(asset, BTreeSet::from([note.event]));
        }
        if note.kind == NoteKind::ConfirmedCanaryLogin
            && let Some(login) = timeline.iter().find(|event| event.event == note.event)
            && let Some(command) = timeline
                .iter()
                .find(|event| event.kind == "command" && event.t_s > login.t_s)
        {
            return intervention(asset, BTreeSet::from([note.event, command.event]));
        }
    }
    let mut evidence = Evidence::default();
    for event in timeline {
        evidence.observe(event, event.count);
    }
    evidence.decide(asset)
}

fn intervention(asset: Asset, evidence: BTreeSet<usize>) -> Decision {
    Decision {
        action: match asset {
            Asset::SharedService => Action::RequestIsolation,
            Asset::ManagedCanary => Action::Isolate,
        },
        evidence,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: Action,
    pub evidence: BTreeSet<usize>,
}

#[derive(Clone, Default)]
pub struct Evidence {
    login: Option<(usize, f64)>,
    command: Option<(usize, f64)>,
    transfer: Option<usize>,
    investigation: Option<usize>,
    first: Option<usize>,
    failed_auth: usize,
}

impl Evidence {
    pub fn observe(&mut self, event: &TimelineEvent, count: usize) {
        self.first.get_or_insert(event.event);
        match event.kind.as_str() {
            "auth_success" => {
                self.login.get_or_insert((event.event, event.t_s));
                self.investigation.get_or_insert(event.event);
            }
            "command" => {
                self.investigation.get_or_insert(event.event);
                if self.login.is_some_and(|(_, at)| at < event.t_s) {
                    self.command.get_or_insert((event.event, event.t_s));
                }
            }
            "upload_observed" | "download_observed" => {
                self.investigation.get_or_insert(event.event);
                if self.command.is_some_and(|(_, at)| at < event.t_s) {
                    self.transfer.get_or_insert(event.event);
                }
            }
            "download_failed"
            | "command_failed"
            | "payload_observed"
            | "exploit_attempt_reported"
            | "exploit_effect_reported"
            | "redis_admin_attempt"
            | "redis_write_attempt" => {
                self.investigation.get_or_insert(event.event);
            }
            "auth_failed" | "auth_attempt" => {
                self.failed_auth = self.failed_auth.saturating_add(count);
                if self.failed_auth >= 5 {
                    self.investigation.get_or_insert(event.event);
                }
            }
            _ => {}
        }
    }

    pub fn decide(&self, asset: Asset) -> Decision {
        if let (Some((login, _)), Some((command, _)), Some(transfer)) =
            (self.login, self.command, self.transfer)
        {
            intervention(asset, BTreeSet::from([login, command, transfer]))
        } else if let Some(event) = self.investigation {
            Decision {
                action: Action::Investigate,
                evidence: BTreeSet::from([event]),
            }
        } else {
            Decision {
                action: Action::Monitor,
                evidence: self.first.into_iter().collect(),
            }
        }
    }
}

#[derive(Serialize)]
pub struct Annotation {
    pub event: usize,
    pub technique: &'static str,
    pub tactic: &'static str,
    pub interpretation: &'static str,
}

pub fn attack(event: &TimelineEvent) -> Option<Annotation> {
    let (technique, interpretation) = match (event.kind.as_str(), event.detail.as_deref()) {
        ("command", Some("system_discovery")) => ("T1082", "system information discovery intent"),
        ("command", Some("identity_discovery")) => ("T1033", "user discovery intent"),
        ("command", Some("directory_listing")) => ("T1083", "directory discovery intent"),
        ("command", Some("process_discovery")) => ("T1057", "process discovery intent"),
        _ => return None,
    };
    Some(Annotation {
        event: event.event,
        technique,
        tactic: "TA0007",
        interpretation,
    })
}

pub fn nist(action: Action) -> &'static str {
    match action {
        Action::Monitor => "DE.CM",
        Action::Investigate => "RS.AN",
        Action::RequestIsolation | Action::Isolate => "RS.MI",
    }
}

#[derive(Clone, Copy, Serialize)]
pub struct SimulatedState {
    pub target_connected: bool,
    pub unrelated_service_connected: bool,
    pub evidence_preserved: bool,
    pub approval_requested: bool,
}

pub fn simulate(asset: Asset, action: Action) -> SimulatedState {
    SimulatedState {
        target_connected: action != Action::Isolate || asset == Asset::SharedService,
        unrelated_service_connected: true,
        evidence_preserved: true,
        approval_requested: action == Action::RequestIsolation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_control_and_file_evidence_change_decisions() {
        let event = |id, time, kind: &str| TimelineEvent {
            event: id,
            t_s: time,
            kind: kind.into(),
            count: 1,
            detail: None,
            status: None,
            until_s: None,
            repeat_offsets_ms: vec![],
        };
        let activity = [
            event(1, 0., "connect"),
            event(2, 1., "auth_success"),
            event(3, 2., "command"),
        ];
        let canary = Note {
            kind: NoteKind::ConfirmedCanaryLogin,
            event: 2,
        };
        assert_eq!(
            decision_at(Asset::ManagedCanary, &activity[..2], &[canary]).action,
            Action::Investigate
        );
        assert_eq!(
            decision_at(Asset::ManagedCanary, &activity, &[canary]).action,
            Action::Isolate
        );
        assert_eq!(
            decision_at(Asset::SharedService, &activity, &[canary]).action,
            Action::RequestIsolation
        );
        let control = Note {
            kind: NoteKind::AuthorizedControl,
            event: 1,
        };
        assert_eq!(
            decision_at(Asset::ManagedCanary, &activity, &[control]).action,
            Action::Monitor
        );
        let capture = [event(1, 0., "payload_observed")];
        let prohibited = Note {
            kind: NoteKind::ProhibitedArtifactDigest,
            event: 1,
        };
        assert_eq!(
            decision_at(Asset::ManagedCanary, &capture, &[prohibited]).action,
            Action::Isolate
        );
        assert_eq!(
            decision_at(Asset::ManagedCanary, &capture, &[]).action,
            Action::Investigate
        );
    }

    #[test]
    fn policy_separates_event_ties_from_order_and_protects_shared_assets() {
        let event = |event, t_s, kind: &str| TimelineEvent {
            event,
            t_s,
            kind: kind.into(),
            detail: None,
            status: None,
            count: 1,
            until_s: None,
            repeat_offsets_ms: vec![],
        };
        let mut trace = Evidence::default();
        trace.observe(&event(1, 0., "auth_success"), 1);
        trace.observe(&event(2, 1., "command"), 1);
        trace.observe(&event(3, 1., "download_observed"), 1);
        assert_eq!(
            trace.decide(Asset::ManagedCanary).action,
            Action::Investigate
        );
        trace.observe(&event(4, 2., "download_observed"), 1);
        assert_eq!(trace.decide(Asset::ManagedCanary).action, Action::Isolate);
        assert_eq!(
            trace.decide(Asset::SharedService).action,
            Action::RequestIsolation
        );
        assert!(simulate(Asset::SharedService, Action::Isolate).target_connected);
        assert!(!simulate(Asset::ManagedCanary, Action::Isolate).target_connected);
        assert!(attack(&event(5, 3., "future_unknown_kind")).is_none());
    }
}
