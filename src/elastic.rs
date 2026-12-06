//! Elasticsearch queries over a pinned SSH connection to the remote loopback endpoint.
use crate::fingerprint::sha256;
use crate::options::{Options, Remote};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;
use tempfile::TempDir;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const COWRIE: &[(&str, &str, i64)] = &[
    ("cowrie.session.connect", "connect", 0),
    ("cowrie.login.failed", "auth_failed", 1),
    ("cowrie.login.success", "auth_success", 1),
    ("cowrie.command.input", "command", 2),
    ("cowrie.command.failed", "command_failed", 3),
    (
        "cowrie.telnet.exploit_attempt",
        "exploit_attempt_reported",
        2,
    ),
    (
        "cowrie.telnet.exploit_success",
        "exploit_effect_reported",
        3,
    ),
    ("cowrie.session.file_upload", "upload_observed", 3),
    ("cowrie.session.file_download", "download_observed", 3),
    ("cowrie.session.file_download.failed", "download_failed", 3),
    ("cowrie.session.closed", "session_closed", 9),
];
pub(crate) const PRIMARY_TYPES: &[&str] = &[
    "Cowrie",
    "Heralding",
    "Redishoneypot",
    "Tanner",
    "Wordpot",
    "ElasticPot",
    "Glutton",
    "Dionaea",
    "Mailoney",
    "Adbhoney",
    "ConPot",
    "H0neytr4p",
];
const FIELDS: &[&str] = &[
    "@timestamp",
    "type",
    "t-pot_hostname",
    "eventid",
    "session",
    "session_id",
    "proto",
    "dest_port",
    "method",
    "request_method",
    "status",
    "protocol",
    "handler",
    "payload_hash",
    "shasum",
    "event_type",
    "connection.type",
    "connection.protocol",
    "data_type",
    "id",
    "trapped",
];

fn digest(first: &str, second: &str) -> Result<String> {
    let encoded = serde_json::to_string(&[first, second])?;
    if encoded.bytes().all(|c| c < 127) {
        return Ok(sha256(encoded.as_bytes()));
    }
    // Use compact ASCII-escaped JSON for stable sensor IDs.
    let mut ascii = String::new();
    for c in encoded.chars() {
        if c < '\u{7f}' {
            ascii.push(c);
        } else {
            for word in c.encode_utf16(&mut [0u16; 2]) {
                write!(ascii, "\\u{word:04x}")?;
            }
        }
    }
    Ok(sha256(ascii.as_bytes()))
}

fn native_session(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::String(s) if !s.is_empty() && s.len() <= 256 => Some(Cow::Borrowed(s)),
        Value::Number(n)
            if n.as_i64().is_some_and(|id| id != 0) || n.as_u64().is_some_and(|id| id != 0) =>
        {
            Some(Cow::Owned(n.to_string()))
        }
        _ => None,
    }
}

struct Event<'a> {
    id: String,
    group: String,
    millis: i64,
    submillis: u32,
    precision: u8,
    sequence: i64,
    sensor: Cow<'a, str>,
    proto: &'a str,
    kind: &'a str,
    detail: Option<Cow<'a, str>>,
    status: Option<i64>,
    session_ref: Option<String>,
    artifact_sha256: Option<&'a str>,
    field_state: FieldState,
}

#[derive(Serialize)]
struct FieldState {
    kind: &'static str,
    protocol: &'static str,
    status: &'static str,
    session: &'static str,
    artifact: &'static str,
    source_partition: &'static str,
}

fn field_state(value: Option<&Value>, valid: bool) -> &'static str {
    match (value, valid) {
        (_, true) => "known",
        (None, false) => "absent",
        (Some(_), false) => "invalid",
    }
}

fn discriminator(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
    })
}

fn source_hostname(value: &Value) -> Option<&str> {
    let hostname = value.as_str()?;
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    (hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(hostname)
}

fn document_id(hit: &Value) -> Result<Option<String>> {
    let bounded = |key| {
        hit[key]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024)
    };
    match (bounded("_index"), bounded("_id")) {
        (Some(index), Some(id)) => Ok(Some(digest(index, id)?)),
        _ => Ok(None),
    }
}

pub(crate) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn known_protocol(value: &Value) -> Option<&str> {
    value.as_str().filter(|v| {
        matches!(
            *v,
            "ssh"
                | "http"
                | "https"
                | "tcp"
                | "mongodb"
                | "telnet"
                | "memcache"
                | "iscsi"
                | "jabber"
                | "ftp"
                | "smb"
                | "sip"
                | "mysql"
                | "mssql"
                | "tftp"
                | "smtp"
                | "smtps"
                | "mqtt"
                | "postgresql"
                | "imap"
                | "imaps"
                | "pop3"
                | "pop3s"
                | "rdp"
                | "vnc"
                | "socks5"
        )
    })
}

fn http_method(row: &Value) -> Option<&str> {
    row["method"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or_else(|| row["request_method"].as_str())
        .filter(|v| {
            matches!(
                *v,
                "GET"
                    | "POST"
                    | "HEAD"
                    | "PUT"
                    | "DELETE"
                    | "PATCH"
                    | "OPTIONS"
                    | "CONNECT"
                    | "TRACE"
            )
        })
}

fn sanitize(hit: &Value, id: String) -> Result<Event<'_>> {
    let row = &hit["_source"];
    ensure!(row.is_object(), "invalid source object");
    let sensor = discriminator(&row["type"])
        .filter(|s| s.len() <= 64 && s.as_bytes()[0].is_ascii_alphabetic())
        .context(if row.get("type").is_some() {
            "invalid sensor type"
        } else {
            "missing sensor type"
        })?;
    let at = row["@timestamp"]
        .as_str()
        .context(if row.get("@timestamp").is_some() {
            "invalid event timestamp"
        } else {
            "missing event timestamp"
        })?;
    let nanos = OffsetDateTime::parse(at, &Rfc3339)
        .context("invalid event timestamp")?
        .unix_timestamp_nanos();
    let precision = at.split_once('.').map_or(0, |(_, fraction)| {
        fraction.bytes().take_while(u8::is_ascii_digit).count()
    });
    ensure!(precision <= 9, "unsupported event timestamp precision");
    let mut detail = None;
    let mut sequence = 3;
    let classification = match sensor {
        "ConPot" => row.get("event_type"),
        "Dionaea" => row["connection"].get("type"),
        _ => row.get("eventid").or_else(|| row.get("event_type")),
    };
    let session = match sensor {
        "Cowrie" | "Adbhoney" => row.get("session"),
        "Heralding" => row.get("session_id"),
        "ConPot" => row.get("id"),
        _ => None,
    };
    let partition = row.get("t-pot_hostname");
    let hostname = partition.and_then(source_hostname);
    let native_session = session.and_then(native_session);
    let session_ref = native_session
        .as_deref()
        .filter(|_| partition.is_none() || hostname.is_some())
        .map(|s| {
            if let Some(hostname) = hostname {
                digest(&digest(sensor, &hostname.to_ascii_lowercase())?, s)
            } else {
                digest(sensor, s)
            }
        })
        .transpose()?;
    let protocol = match sensor {
        "Cowrie" => row.get("protocol"),
        "Dionaea" => row["connection"].get("protocol"),
        "Glutton" => row.get("handler"),
        _ => row.get("proto").or_else(|| row.get("protocol")),
    };
    let observed_protocol = protocol
        .and_then(known_protocol)
        .filter(|proto| sensor != "Cowrie" || matches!(*proto, "ssh" | "telnet"));
    let (proto, kind) = match sensor {
        "Cowrie" => {
            let (kind, seq) = COWRIE
                .iter()
                .find(|(key, _, _)| Some(*key) == row["eventid"].as_str())
                .map_or(("unclassified", 3), |(_, kind, seq)| (*kind, *seq));
            sequence = seq;
            if matches!(kind, "command" | "command_failed") {
                detail = Some(Cow::Borrowed(projection(hit, COMMANDS, "other_command")?));
            }
            (
                match observed_protocol {
                    Some(proto @ ("ssh" | "telnet")) => proto,
                    _ if row["dest_port"].as_i64() == Some(23) => "telnet",
                    _ => "ssh_or_telnet",
                },
                kind,
            )
        }
        "Heralding" => (
            observed_protocol.unwrap_or("authentication"),
            "auth_attempt",
        ),
        "Redishoneypot" => ("redis", projection(hit, REDIS, "redis_other_command")?),
        "Adbhoney" => {
            let kind = match row["eventid"].as_str() {
                Some("adbhoney.session.connect") => "connect",
                Some("adbhoney.session.closed") => "session_closed",
                Some("adbhoney.command.input") => "command",
                Some("adbhoney.session.file_upload") => "upload_observed",
                _ => "unclassified",
            };
            ("adb", kind)
        }
        "ConPot" => {
            let kind = match row["event_type"].as_str() {
                Some("NEW_CONNECTION") => "connect",
                Some("CONNECTION_LOST") => "session_closed",
                Some(
                    event @ ("GET_CHANNEL_AUTH_CAPABILITIES" | "SNMPv1 Get" | "SNMPv2 GetNext"),
                ) => {
                    detail = Some(Cow::Borrowed(match event {
                        "SNMPv1 Get" => "snmp_get",
                        "SNMPv2 GetNext" => "snmp_get_next",
                        _ => "management_capability_query",
                    }));
                    "industrial_query_observed"
                }
                _ => "unclassified",
            };
            ("industrial", kind)
        }
        "Dionaea" => {
            let protocol = known_protocol(&row["connection"]["protocol"]).unwrap_or("network");
            let kind = match row["connection"]["type"].as_str() {
                Some("accept") => "connect",
                Some("reject") => "connection_rejected",
                _ => "unclassified",
            };
            (protocol, kind)
        }
        "Glutton" => {
            let protocol = known_protocol(&row["handler"]).unwrap_or("network");
            if let Some(hash) = row["payload_hash"].as_str().filter(|v| valid_sha256(v)) {
                detail = Some(Cow::Borrowed(hash));
                (protocol, "payload_observed")
            } else {
                detail = http_method(row).map(Cow::Borrowed);
                (
                    protocol,
                    if detail.is_some() {
                        "request_observed"
                    } else {
                        "activity_observed"
                    },
                )
            }
        }
        "Tanner" | "Wordpot" | "ElasticPot" | "H0neytr4p" | "Mailoney" => {
            detail = http_method(row).map(Cow::Borrowed);
            let protocol = if sensor == "Mailoney" { "smtp" } else { "web" };
            let kind = match row["trapped"].as_bool() {
                Some(true) if sensor == "H0neytr4p" => "honeypot_trap_reported",
                _ if protocol == "web" || detail.is_some() => "request_observed",
                _ => "activity_observed",
            };
            (protocol, kind)
        }
        _ => (observed_protocol.unwrap_or("unknown"), "unclassified"),
    };
    if kind == "unclassified" {
        detail = classification
            .and_then(discriminator)
            .map(|code| digest(sensor, code).map(Cow::Owned))
            .transpose()?;
    }
    let status = match &row["status"] {
        Value::Number(n) => n.as_i64(),
        Value::String(s) if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
    .filter(|n| (100..=599).contains(n));
    let artifact = match (sensor, kind) {
        ("Cowrie", "upload_observed" | "download_observed") | ("Adbhoney", "upload_observed") => {
            row.get("shasum")
        }
        ("Glutton", _) => row.get("payload_hash"),
        _ => None,
    };
    let artifact_sha256 = artifact
        .and_then(discriminator)
        .filter(|hash| valid_sha256(hash));
    let field_state = FieldState {
        kind: if kind != "unclassified" {
            "known"
        } else if detail.is_some() {
            "unsupported"
        } else {
            field_state(classification, false)
        },
        protocol: if observed_protocol.is_none() && protocol.and_then(discriminator).is_some() {
            "unsupported"
        } else {
            field_state(protocol, observed_protocol.is_some())
        },
        status: field_state(row.get("status"), status.is_some()),
        session: field_state(session, native_session.is_some()),
        artifact: field_state(artifact, artifact_sha256.is_some()),
        source_partition: field_state(partition, hostname.is_some()),
    };
    Ok(Event {
        group: session_ref.clone().unwrap_or_else(|| id.clone()),
        id,
        millis: i64::try_from(nanos.div_euclid(1_000_000))?,
        submillis: u32::try_from(nanos.rem_euclid(1_000_000))?,
        precision: u8::try_from(precision)?,
        sequence,
        sensor: if PRIMARY_TYPES.contains(&sensor) {
            Cow::Borrowed(sensor)
        } else {
            Cow::Owned(format!("tpot_{}", digest("sensor", sensor)?))
        },
        proto,
        kind,
        detail,
        status,
        session_ref,
        artifact_sha256,
        field_state,
    })
}

const COMMANDS: &[(&str, &str)] = &[
    ("uname", "system_discovery"),
    ("hostname", "system_discovery"),
    ("whoami", "identity_discovery"),
    ("id", "identity_discovery"),
    ("ls", "directory_listing"),
    ("pwd", "directory_listing"),
    ("cat", "file_read_attempt"),
    ("head", "file_read_attempt"),
    ("ps", "process_discovery"),
    ("top", "process_discovery"),
    ("curl", "network_tool_invocation"),
    ("wget", "network_tool_invocation"),
    ("echo", "shell_output"),
    ("printf", "shell_output"),
    ("exit", "shell_exit"),
    ("cd", "directory_change"),
];
const REDIS: &[(&str, &str)] = &[
    ("AUTH", "redis_auth_attempt"),
    ("GET", "redis_query"),
    ("MGET", "redis_query"),
    ("EXISTS", "redis_query"),
    ("KEYS", "redis_query"),
    ("SCAN", "redis_query"),
    ("HGET", "redis_query"),
    ("SET", "redis_write_attempt"),
    ("SETEX", "redis_write_attempt"),
    ("MSET", "redis_write_attempt"),
    ("HSET", "redis_write_attempt"),
    ("DEL", "redis_write_attempt"),
    ("INCR", "redis_write_attempt"),
    ("LPUSH", "redis_write_attempt"),
    ("CONFIG", "redis_admin_query"),
    ("INFO", "redis_admin_query"),
    ("MODULE", "redis_admin_attempt"),
    ("COMMAND", "redis_admin_query"),
    ("SAVE", "redis_admin_attempt"),
    ("BGSAVE", "redis_admin_attempt"),
    ("FLUSHALL", "redis_admin_attempt"),
    ("FLUSHDB", "redis_admin_attempt"),
    ("REPLICAOF", "redis_admin_attempt"),
    ("SLAVEOF", "redis_admin_attempt"),
    ("PING", "redis_probe"),
    ("HELLO", "redis_probe"),
    ("ECHO", "redis_probe"),
];

fn projection<'a>(hit: &'a Value, dictionary: &[(&str, &str)], other: &str) -> Result<&'a str> {
    let v = hit["fields"]["ir_operation"][0]
        .as_str()
        .context("missing query-time operation class")?;
    ensure!(
        v == other || dictionary.iter().any(|(_, allowed)| *allowed == v),
        "unrecognized query-time operation class"
    );
    Ok(v)
}

const EXCLUDED_SENSORS: &[&str] = &["Suricata"];
const AUXILIARY_LIMIT: usize = 100;
const EXCLUDED_COUNT_LIMIT: u64 = 10_000;

fn primary_query(range: &Value) -> Value {
    json!({"bool":{"filter":[{"range":{"@timestamp":range}},
        {"terms":{"type.keyword":PRIMARY_TYPES}}]}})
}

fn complete_hits(response: &Value) -> Result<&Vec<Value>> {
    ensure!(
        response["timed_out"] == false
            && response["terminated_early"] != true
            && response["_shards"]["failed"] == 0,
        "incomplete Elasticsearch response"
    );
    response["hits"]["hits"]
        .as_array()
        .context("missing Elasticsearch hits")
}

fn count_hits(response: &Value, minimum: usize) -> Result<(u64, bool)> {
    let total = &response["hits"]["total"];
    let count = total["value"]
        .as_u64()
        .context("missing Elasticsearch hit count")?;
    let relation = total["relation"]
        .as_str()
        .context("missing Elasticsearch count relation")?;
    ensure!(
        matches!(relation, "eq" | "gte") && count >= minimum as u64,
        "invalid Elasticsearch hit count"
    );
    Ok((count, relation == "eq"))
}

const MAX_REPLY: usize = 64 * 1024 * 1024;
const REQUEST_ATTEMPTS: u32 = 3;

#[derive(Default)]
pub struct Collection {
    pub inserted: usize,
    pub accepted: BTreeMap<String, usize>,
    pub rejected: BTreeMap<String, usize>,
    pub unidentified: usize,
    pub auxiliary_omitted: u64,
    pub auxiliary_limited: bool,
    pub excluded_suricata: u64,
    pub excluded_suricata_exact: bool,
}

#[derive(Debug)]
struct PitExpired;

impl std::fmt::Display for PitExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Elasticsearch PIT expired")
    }
}

impl std::error::Error for PitExpired {}

pub struct Session<'a> {
    options: &'a Options,
    remote: &'a Remote,
    private: TempDir,
}

impl<'a> Session<'a> {
    pub fn new(options: &'a Options) -> Result<Self> {
        // Keep the socket path under the Unix domain length limit on both Darwin and Linux.
        Ok(Self {
            options,
            remote: options.remote()?,
            private: tempfile::Builder::new()
                .prefix("tpot-ssh-")
                .tempdir_in("/tmp")?,
        })
    }

    fn ssh(&self) -> Command {
        let mut ssh = Command::new("ssh");
        ssh.args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=15s",
            "-o",
        ])
        .arg(format!(
            "ControlPath={}",
            self.private.path().join("socket").display()
        ));
        if let Some(port) = self.remote.ssh_port {
            ssh.arg("-p").arg(port.to_string());
        }
        ssh
    }

    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let payload = body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let cmd = format!(
            "curl --disable --silent --show-error --globoff --noproxy '*' --proto '=http' --max-time 30 --request {method} --header 'Content-Type: application/json' --data-binary @- --write-out '\\n%{{http_code}}' 'http://{}{path}'",
            std::net::SocketAddr::new(self.remote.elastic_host, self.remote.elastic_port)
        );
        for attempt in 1..=REQUEST_ATTEMPTS {
            let mut child = self
                .ssh()
                .args(["--", &self.remote.host, &cmd])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .context("starting pinned SSH connection")?;
            let result: Result<Vec<u8>> = (|| {
                child
                    .stdin
                    .take()
                    .context("missing SSH input")?
                    .write_all(&payload)?;
                let mut out = Vec::new();
                child
                    .stdout
                    .take()
                    .context("missing SSH output")?
                    .take((MAX_REPLY + 1) as u64)
                    .read_to_end(&mut out)?;
                ensure!(out.len() <= MAX_REPLY, "oversized Elasticsearch response");
                Ok(out)
            })();
            if result.is_err() {
                let _ = child.kill();
            }
            let status = child.wait()?;
            let reason = match result {
                Err(e)
                    if e.downcast_ref::<std::io::Error>().is_some_and(|io| {
                        matches!(
                            io.kind(),
                            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                        )
                    }) =>
                {
                    format!("SSH stream interrupted ({status})")
                }
                Err(e) => return Err(e).context("read Elasticsearch response over SSH"),
                Ok(_) if !status.success() => format!("SSH/curl exited with {status}"),
                Ok(bytes) => {
                    let split = bytes
                        .iter()
                        .rposition(|b| *b == b'\n')
                        .context("missing HTTP status over SSH")?;
                    let code = std::str::from_utf8(&bytes[split + 1..])?.parse::<u16>()?;
                    if (200..300).contains(&code) {
                        let reply: Value = serde_json::from_slice(&bytes[..split])
                            .context("invalid Elasticsearch JSON")?;
                        if reply["timed_out"] == true {
                            "Elasticsearch reported a search timeout".to_owned()
                        } else if let Some(failed) =
                            reply["_shards"]["failed"].as_u64().filter(|n| *n > 0)
                        {
                            format!("Elasticsearch reported {failed} failed shards")
                        } else {
                            return Ok(reply);
                        }
                    } else if code == 404 && method == "POST" && path.starts_with("/_search?") {
                        return Err(PitExpired.into());
                    } else {
                        ensure!(
                            matches!(code, 408 | 429 | 500 | 502 | 503 | 504),
                            "{method} {path}: Elasticsearch returned HTTP {code}"
                        );
                        format!("Elasticsearch returned HTTP {code}")
                    }
                }
            };
            ensure!(
                attempt < REQUEST_ATTEMPTS,
                "{method} {path} failed after {attempt} attempts: {reason}"
            );
            let delay = 1 << (attempt - 1);
            self.options.log("RETRY", &format!(
                "{method} {path} · attempt {attempt}/{REQUEST_ATTEMPTS} failed ({reason}) · retrying in {delay}s"
            ));
            sleep(Duration::from_secs(delay));
        }
        bail!("Elasticsearch retries exhausted")
    }

    fn index(&self) -> Result<&str> {
        let index = &self.remote.index_pattern;
        ensure!(
            !index.is_empty()
                && index != "."
                && index != ".."
                && index
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"*._-".contains(&c)),
            "invalid index pattern"
        );
        Ok(index)
    }

    pub fn oldest(&self, end: &str) -> Result<Option<i64>> {
        let response = self.request(
            "POST",
            &format!(
                "/{}/_search?allow_partial_search_results=false",
                self.index()?
            ),
            Some(&json!({
                "size":1,
                "track_total_hits":false,
                "_source":false,
                "sort":[{"@timestamp":{"order":"asc","format":"epoch_millis"}}],
                "query": {"bool":{"filter":[{"range":{"@timestamp":{"lt":end}}},
                    {"exists":{"field":"type"}}],"must_not":[{"terms":{"type.keyword":EXCLUDED_SENSORS}}]}}
            })),
        )?;
        let hits = complete_hits(&response)?;
        let Some(hit) = hits.first() else {
            return Ok(None);
        };
        let sort = &hit["sort"][0];
        let millis = sort
            .as_i64()
            .or_else(|| sort.as_str()?.parse().ok())
            .context("oldest event did not have a usable timestamp")?;
        Ok(Some(millis.div_euclid(1000)))
    }

    pub fn collect(
        &self,
        db: &mut Connection,
        start: &str,
        end: &str,
        window_end: i64,
    ) -> Result<Collection> {
        let range = json!({"gte": start, "lt": end});
        let mut inserted = 0;
        let mut first = true;
        loop {
            let mut summary = Collection::default();
            match self.collect_pit(db, &range, window_end, &mut summary) {
                Ok(()) => {
                    summary.inserted += inserted;
                    return Ok(summary);
                }
                Err(error) if first && error.downcast_ref::<PitExpired>().is_some() => {
                    inserted += summary.inserted;
                    first = false;
                    self.options.log(
                        "RETRY",
                        "Elasticsearch PIT expired. Restarting the incomplete window.",
                    );
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn collect_pit(
        &self,
        db: &mut Connection,
        range: &Value,
        window_end: i64,
        summary: &mut Collection,
    ) -> Result<()> {
        let index = self.index()?;
        let opened = self.request(
            "POST",
            &format!("/{index}/_pit?keep_alive=2m&allow_partial_search_results=false"),
            None,
        )?;
        let mut pit = opened["id"].as_str().context("missing PIT id")?.to_owned();
        let result = self
            .pages(db, range, window_end, &mut pit, summary)
            .and_then(|()| self.auxiliary(db, range, window_end, &mut pit, summary))
            .and_then(|()| self.excluded(range, &mut pit, summary));
        if let Err(e) = self.request("DELETE", "/_pit", Some(&json!({"id":pit}))) {
            self.options.log(
                "WARN",
                &format!("PIT cleanup failed; expires automatically: {e}"),
            );
        }
        result
    }

    fn pages(
        &self,
        db: &mut Connection,
        range: &Value,
        window_end: i64,
        pit: &mut String,
        summary: &mut Collection,
    ) -> Result<()> {
        let dictionary = |pairs: &[(&str, &str)]| -> Value {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
                .collect::<serde_json::Map<_, _>>()
                .into()
        };
        let mut body = json!({"size":self.options.page_size,"track_total_hits":false,"_source":FIELDS,
            "script_fields":{"ir_operation":{"script":{"lang":"painless","source":include_str!("operation.painless"),
             "params":{"commands":dictionary(COMMANDS),"redis":dictionary(REDIS)}}}},
            "sort":["_shard_doc"],"query":primary_query(range)});
        let mut previous = None;
        let mut page = 0;
        loop {
            page += 1;
            body["pit"] = json!({"id":pit,"keep_alive":"2m"});
            let response = self
                .request(
                    "POST",
                    "/_search?allow_partial_search_results=false",
                    Some(&body),
                )
                .with_context(|| format!("fetch Elasticsearch page {page}"))?;
            if let Some(id) = response["pit_id"].as_str() {
                *pit = id.to_owned();
            }
            let hits = complete_hits(&response)
                .with_context(|| format!("validate Elasticsearch page {page}"))?;
            let Some(last) = hits.last() else {
                return Ok(());
            };
            ensure!(
                hits.len() <= self.options.page_size as usize,
                "oversized Elasticsearch page"
            );
            let next = last["sort"][0]
                .as_u64()
                .context("missing Elasticsearch cursor")?;
            ensure!(
                previous.is_none_or(|value| next > value),
                "Elasticsearch cursor did not advance"
            );
            previous = Some(next);
            body["search_after"] = json!([next]);
            self.save_page(db, hits, window_end, summary)
                .with_context(|| format!("commit Elasticsearch page {page}"))?;
            if hits.len() < self.options.page_size as usize {
                return Ok(());
            }
        }
    }

    fn auxiliary(
        &self,
        db: &mut Connection,
        range: &Value,
        window_end: i64,
        pit: &mut String,
        summary: &mut Collection,
    ) -> Result<()> {
        let response = self.request("POST", "/_search?allow_partial_search_results=false", Some(&json!({
            "size":AUXILIARY_LIMIT,"track_total_hits":AUXILIARY_LIMIT + 1,"_source":FIELDS,
            "sort":[{"@timestamp":{"order":"asc","numeric_type":"date"}}], "pit":{"id":pit,"keep_alive":"2m"},
            "query":{"bool":{"filter":[{"range":{"@timestamp":range}}],
                "must_not":[{"terms":{"type.keyword":PRIMARY_TYPES}},{"terms":{"type.keyword":EXCLUDED_SENSORS}}]}}
        }))).context("fetch bounded auxiliary Elasticsearch observations")?;
        if let Some(id) = response["pit_id"].as_str() {
            *pit = id.to_owned();
        }
        let hits = complete_hits(&response)?;
        ensure!(
            hits.len() <= AUXILIARY_LIMIT,
            "oversized auxiliary Elasticsearch page"
        );
        let (count, exact) = count_hits(&response, hits.len())?;
        summary.auxiliary_limited = !exact || count > hits.len() as u64;
        let hits = if let Some(last) = hits.last().filter(|_| summary.auxiliary_limited) {
            // Omit the potentially split millisecond. Shard tiebreakers can change after reopening a PIT.
            let last = last["sort"][0]
                .as_i64()
                .context("missing auxiliary timestamp cursor")?;
            let mut prefix = 0;
            for hit in hits {
                if hit["sort"][0]
                    .as_i64()
                    .context("missing auxiliary timestamp cursor")?
                    >= last
                {
                    break;
                }
                prefix += 1;
            }
            &hits[..prefix]
        } else {
            hits
        };
        summary.auxiliary_omitted = count - hits.len() as u64;
        self.save_page(db, hits, window_end, summary)
    }

    fn excluded(&self, range: &Value, pit: &mut String, summary: &mut Collection) -> Result<()> {
        let response = self
            .request(
                "POST",
                "/_search?allow_partial_search_results=false",
                Some(&json!({
                    "size":0,"track_total_hits":EXCLUDED_COUNT_LIMIT,"_source":false,
                    "pit":{"id":pit,"keep_alive":"2m"},
                    "query":{"bool":{"filter":[{"range":{"@timestamp":range}},
                        {"terms":{"type.keyword":EXCLUDED_SENSORS}}]}}
                })),
            )
            .context("count excluded Elasticsearch observations")?;
        if let Some(id) = response["pit_id"].as_str() {
            *pit = id.to_owned();
        }
        ensure!(
            complete_hits(&response)?.is_empty(),
            "excluded count returned unexpected documents"
        );
        (summary.excluded_suricata, summary.excluded_suricata_exact) = count_hits(&response, 0)?;
        Ok(())
    }

    fn save_page(
        &self,
        db: &mut Connection,
        hits: &[Value],
        window_end: i64,
        summary: &mut Collection,
    ) -> Result<()> {
        if hits.is_empty() {
            return Ok(());
        }
        let tx = db.transaction().context("start event page transaction")?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
            )?;
            let mut metadata = tx.prepare_cached(
                "INSERT INTO event_source (id,precision,session_ref,artifact_sha256,submillis,field_state)
                 VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
            )?;
            let mut reject = tx.prepare_cached(
                "INSERT INTO source_rejections (id,reason,window_end) VALUES (?,?,?) ON CONFLICT(id) DO NOTHING",
            )?;
            for hit in hits {
                let Some(id) = document_id(hit)? else {
                    summary.unidentified += 1;
                    continue;
                };
                match sanitize(hit, id.clone()) {
                    Ok(event) => {
                        *summary
                            .accepted
                            .entry(event.sensor.to_string())
                            .or_default() += 1;
                        let added = insert.execute(params![
                            event.id,
                            event.group,
                            event.millis,
                            event.sequence,
                            event.sensor,
                            event.proto,
                            event.kind,
                            event.detail,
                            event.status
                        ])?;
                        if added != 0 {
                            metadata.execute(params![
                                event.id,
                                event.precision,
                                event.session_ref,
                                event.artifact_sha256,
                                event.submillis,
                                serde_json::to_string(&event.field_state)?
                            ])?;
                        }
                        summary.inserted += added;
                    }
                    Err(error) => {
                        let reason = error.to_string();
                        reject.execute(params![id, reason, window_end])?;
                        *summary.rejected.entry(reason).or_default() += 1;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.private.path().join("socket").exists() {
            let _ = self
                .ssh()
                .args(["-O", "exit", "--", &self.remote.host])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize(hit: &Value) -> Result<Event<'_>> {
        sanitize(hit, document_id(hit)?.context("missing document identity")?)
    }

    #[test]
    fn native_sessions_and_payload_observations_keep_their_evidence_boundaries() -> Result<()> {
        let project = |id: &str, source: Value| json!({"_index":"test","_id":id,"_source":source});
        let mut adb = project(
            "adb1",
            json!({
                "type":"Adbhoney","@timestamp":"2026-12-06T14:00:00Z",
                "eventid":"adbhoney.session.connect","session":"adb-session"
            }),
        );
        let original = normalize(&adb)?.group;
        adb["_id"] = json!("adb2");
        adb["_source"]["eventid"] = json!("adbhoney.command.input");
        let later = normalize(&adb)?;
        assert_eq!(later.group, original);
        assert_eq!(later.kind, "command");
        assert_eq!(later.detail, None);
        let hash = "a".repeat(64);
        adb["_source"]["eventid"] = json!("adbhoney.session.file_upload");
        adb["_source"]["shasum"] = json!(hash);
        let upload = normalize(&adb)?;
        assert_eq!(upload.group, original);
        assert_eq!(upload.kind, "upload_observed");
        assert_eq!(upload.artifact_sha256, Some(hash.as_str()));
        let glutton = project(
            "capture",
            json!({
                "type":"Glutton","@timestamp":"2026-12-06T14:00:00Z",
                "handler":"http","payload_hash":hash,"request_id":"adb-session"
            }),
        );
        let event = normalize(&glutton)?;
        assert_eq!(event.kind, "payload_observed");
        assert_eq!(event.detail.as_deref(), Some(hash.as_str()));
        assert_eq!(event.group, event.id);
        Ok(())
    }

    #[test]
    fn projections_exclude_free_text_and_secrets() -> Result<()> {
        for key in [
            "input", "action", "username", "password", "src_ip", "payload", "outfile", "filename",
        ] {
            assert!(!FIELDS.contains(&key));
        }
        let mut hit = json!({"_index":"logstash-test","_id":"42","fields":{"ir_operation":["directory_listing"]},
            "_source":{"type":"Cowrie","eventid":"cowrie.command.input","session":"abc","@timestamp":"2026-12-06T14:00:00Z"}});
        let e = normalize(&hit)?;
        assert_eq!(
            e.id,
            "21eb4cb18feb007c6532a2b0c0d767132fe185847ea5cc9db9abe6dc6c85f348"
        );
        assert_eq!(e.detail.as_deref(), Some("directory_listing"));
        hit["fields"]["ir_operation"][0] = json!("untrusted-string");
        assert!(normalize(&hit).is_err());
        Ok(())
    }

    #[test]
    fn unknown_telemetry_survives_projection() -> Result<()> {
        let hash = "b".repeat(64);
        let mut hit = json!({"_index":"logstash-test","_id":"42","_source":{
            "type":"Cowrie","eventid":"cowrie.private_rule","session":"abc",
            "@timestamp":"2026-12-06T14:00:00.123456789Z","protocol":"telnet","status":[],"input":"secret fixture"
        }});
        let unknown = normalize(&hit)?;
        assert_eq!(unknown.kind, "unclassified");
        assert_eq!(unknown.field_state.kind, "unsupported");
        assert_eq!(unknown.field_state.status, "invalid");
        assert_eq!(unknown.field_state.artifact, "absent");
        assert_eq!(unknown.precision, 9);
        assert_eq!(unknown.submillis, 456789);
        assert_eq!(unknown.proto, "telnet");
        assert!(unknown.detail.as_deref().is_some_and(valid_sha256));
        assert_eq!(unknown.session_ref.as_deref(), Some(unknown.group.as_str()));

        hit["_source"]["type"] = json!("UnrecognizedSensor");
        let fallback = normalize(&hit)?;
        assert_eq!(fallback.kind, "unclassified");
        assert!(
            fallback.sensor.starts_with("tpot_") && !fallback.sensor.contains("UnrecognizedSensor")
        );
        assert_ne!(fallback.detail, None);
        assert_eq!(fallback.session_ref, None);

        hit["_source"]["type"] = json!("Cowrie");
        hit["_source"]["eventid"] = json!("cowrie.session.file_upload");
        hit["_source"]["shasum"] = json!(hash);
        let transfer = normalize(&hit)?;
        assert_eq!(transfer.artifact_sha256, Some(hash.as_str()));
        assert_eq!(transfer.field_state.artifact, "known");

        hit["_source"]["t-pot_hostname"] = json!("sensor-a.example");
        let first = normalize(&hit)?.session_ref;
        hit["_source"]["t-pot_hostname"] = json!("SENSOR-A.example.");
        assert_eq!(first, normalize(&hit)?.session_ref);
        hit["_source"]["t-pot_hostname"] = json!("sensor-b.example");
        assert_ne!(first, normalize(&hit)?.session_ref);
        hit["_source"]["t-pot_hostname"] = json!(["sensor-b.example"]);
        let event = normalize(&hit)?;
        assert_eq!(event.session_ref, None);
        assert_eq!(event.field_state.source_partition, "invalid");
        Ok(())
    }
}
