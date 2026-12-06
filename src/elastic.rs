//! Elasticsearch queries over a pinned SSH connection to the remote loopback endpoint.
use crate::fingerprint::sha256;
use crate::options::{Options, Remote};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{Read, Write};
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
const OTHERS: &[&str] = &[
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
        Value::String(s) if !s.is_empty() => Some(Cow::Borrowed(s)),
        Value::Number(n) if n.as_i64() != Some(0) => Some(Cow::Owned(n.to_string())),
        _ => None,
    }
}

struct Event<'a> {
    id: String,
    group: String,
    millis: i64,
    sequence: i64,
    sensor: &'a str,
    proto: &'a str,
    kind: &'a str,
    detail: Option<&'a str>,
    status: Option<i64>,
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
            "http"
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
                | "mqtt"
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

fn sanitize(hit: &Value) -> Result<Option<Event<'_>>> {
    let row = &hit["_source"];
    let Some(sensor) = row["type"].as_str() else {
        return Ok(None);
    };
    let Some(at) = row["@timestamp"].as_str() else {
        return Ok(None);
    };
    let mut detail = None;
    let mut sequence = 3;
    let mut session = None;
    let (proto, kind) = match sensor {
        "Cowrie" => {
            let Some((_, kind, seq)) = COWRIE
                .iter()
                .find(|(key, _, _)| Some(*key) == row["eventid"].as_str())
            else {
                return Ok(None);
            };
            session = native_session(&row["session"]);
            if session.is_none() {
                return Ok(None);
            }
            sequence = *seq;
            if matches!(*kind, "command" | "command_failed") {
                detail = Some(projection(hit, COMMANDS, "other_command")?);
            }
            (
                match row["protocol"].as_str() {
                    Some("telnet") => "telnet",
                    _ if row["dest_port"].as_i64() == Some(23) => "telnet",
                    _ => "ssh_or_telnet",
                },
                *kind,
            )
        }
        "Heralding" => {
            session = native_session(&row["session_id"]);
            let proto = row["proto"]
                .as_str()
                .filter(|v| {
                    matches!(
                        *v,
                        "ssh"
                            | "telnet"
                            | "postgresql"
                            | "imap"
                            | "imaps"
                            | "smtp"
                            | "smtps"
                            | "pop3"
                            | "pop3s"
                            | "ftp"
                            | "http"
                            | "https"
                            | "rdp"
                            | "vnc"
                            | "socks5"
                            | "mysql"
                    )
                })
                .unwrap_or("authentication");
            (proto, "auth_attempt")
        }
        "Redishoneypot" => ("redis", projection(hit, REDIS, "redis_other_command")?),
        "Adbhoney" => {
            let kind = match row["eventid"].as_str() {
                Some("adbhoney.session.connect") => "connect",
                Some("adbhoney.session.closed") => "session_closed",
                Some("adbhoney.command.input") => "command",
                _ => "activity_observed",
            };
            session = native_session(&row["session"]);
            ("adb", kind)
        }
        "ConPot" => {
            session = native_session(&row["id"]);
            let kind = match row["event_type"].as_str() {
                Some("NEW_CONNECTION") => "connect",
                Some("CONNECTION_LOST") => "session_closed",
                Some(
                    event @ ("GET_CHANNEL_AUTH_CAPABILITIES" | "SNMPv1 Get" | "SNMPv2 GetNext"),
                ) => {
                    detail = Some(match event {
                        "SNMPv1 Get" => "snmp_get",
                        "SNMPv2 GetNext" => "snmp_get_next",
                        _ => "management_capability_query",
                    });
                    "industrial_query_observed"
                }
                _ => "industrial_activity_observed",
            };
            ("industrial", kind)
        }
        "Dionaea" => {
            let protocol = known_protocol(&row["connection"]["protocol"]).unwrap_or("network");
            let kind = match row["connection"]["type"].as_str() {
                Some("accept") => "connect",
                Some("reject") => "connection_rejected",
                _ => "activity_observed",
            };
            (protocol, kind)
        }
        "Glutton" => {
            let protocol = known_protocol(&row["handler"]).unwrap_or("network");
            if let Some(hash) = row["payload_hash"].as_str().filter(|v| valid_sha256(v)) {
                detail = Some(hash);
                (protocol, "payload_observed")
            } else {
                detail = http_method(row);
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
            detail = http_method(row);
            let protocol = if sensor == "Mailoney" { "smtp" } else { "web" };
            let kind = match row["trapped"].as_bool() {
                Some(true) if sensor == "H0neytr4p" => "honeypot_trap_reported",
                _ if protocol == "web" || detail.is_some() => "request_observed",
                _ => "activity_observed",
            };
            (protocol, kind)
        }
        _ => return Ok(None),
    };
    let status = match &row["status"] {
        Value::Number(n) => n.as_i64(),
        Value::String(s) if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
    .filter(|n| (100..=599).contains(n));
    let id = digest(
        hit["_index"].as_str().context("missing ES index")?,
        hit["_id"].as_str().context("missing ES id")?,
    )?;
    let group = match session {
        Some(s) => digest(sensor, &s)?,
        None => id.clone(),
    };
    let millis = i64::try_from(
        OffsetDateTime::parse(at, &Rfc3339)?
            .unix_timestamp_nanos()
            .div_euclid(1_000_000),
    )?;
    Ok(Some(Event {
        id,
        group,
        millis,
        sequence,
        sensor,
        proto,
        kind,
        detail,
        status,
    }))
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

const MAX_REPLY: usize = 64 * 1024 * 1024;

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
        for attempt in 0..3 {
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
            let bytes = result?;
            if status.success() {
                let split = bytes
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .context("missing HTTP status over SSH")?;
                let code = std::str::from_utf8(&bytes[split + 1..])?.parse::<u16>()?;
                if (200..300).contains(&code) {
                    return serde_json::from_slice(&bytes[..split])
                        .context("invalid Elasticsearch JSON");
                }
                if attempt == 2 || !matches!(code, 429 | 502 | 503 | 504) {
                    bail!("Elasticsearch returned HTTP {code}");
                }
            } else if attempt == 2 {
                bail!("SSH/curl failed with {status}");
            }
            sleep(Duration::from_secs(1 << attempt));
        }
        bail!("Elasticsearch retries exhausted")
    }

    pub fn collect(&self, db: &mut Connection, start: &str, end: &str) -> Result<usize> {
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
        let opened = self.request(
            "POST",
            &format!("/{index}/_pit?keep_alive=2m&allow_partial_search_results=false"),
            None,
        )?;
        let mut pit = opened["id"].as_str().context("missing PIT id")?.to_owned();
        let result = self.pages(db, start, end, &mut pit);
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
        start: &str,
        end: &str,
        pit: &mut String,
    ) -> Result<usize> {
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
            "sort":["_shard_doc"],"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":start,"lt":end}}}],
            "should":[{"bool":{"filter":[{"term":{"type.keyword":"Cowrie"}},{"terms":{"eventid.keyword":COWRIE.iter().map(|(key,_,_)|key).collect::<Vec<_>>()}}]}},
            {"terms":{"type.keyword":OTHERS}}],"minimum_should_match":1}}});
        let mut count = 0;
        loop {
            body["pit"] = json!({"id":pit,"keep_alive":"2m"});
            let response = self.request(
                "POST",
                "/_search?allow_partial_search_results=false",
                Some(&body),
            )?;
            if let Some(id) = response["pit_id"].as_str() {
                *pit = id.to_owned();
            }
            ensure!(
                response["timed_out"] == false
                    && response["_shards"]["failed"] == 0
                    && response["terminated_early"] != true,
                "incomplete Elasticsearch response"
            );
            let hits = response["hits"]["hits"]
                .as_array()
                .context("invalid Elasticsearch hit page")?;
            let Some(last) = hits.last() else {
                return Ok(count);
            };
            ensure!(
                hits.len() <= self.options.page_size as usize,
                "oversized Elasticsearch page"
            );
            let next = last["sort"]
                .as_array()
                .filter(|v| !v.is_empty())
                .context("missing Elasticsearch cursor")?;
            ensure!(
                body.get("search_after") != Some(&last["sort"]),
                "unchanged Elasticsearch cursor"
            );
            body["search_after"] = json!(next);
            let tx = db.transaction()?;
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                )?;
                for hit in hits {
                    if let Some(event) = sanitize(hit)? {
                        count += insert.execute(params![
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
                    }
                }
            }
            tx.commit()?;
            if hits.len() < self.options.page_size as usize {
                return Ok(count);
            }
        }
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
        let original = sanitize(&adb)?.context("missing ADB connection")?.group;
        adb["_id"] = json!("adb2");
        adb["_source"]["eventid"] = json!("adbhoney.command.input");
        let later = sanitize(&adb)?.context("missing ADB command")?;
        assert_eq!(later.group, original);
        assert_eq!(later.kind, "command");
        assert_eq!(later.detail, None);
        let hash = "a".repeat(64);
        let glutton = project(
            "capture",
            json!({
                "type":"Glutton","@timestamp":"2026-12-06T14:00:00Z",
                "handler":"http","payload_hash":hash,"request_id":"adb-session"
            }),
        );
        let event = sanitize(&glutton)?.context("missing Glutton capture")?;
        assert_eq!(event.kind, "payload_observed");
        assert_eq!(event.detail, Some(hash.as_str()));
        assert_eq!(event.group, event.id);
        Ok(())
    }

    #[test]
    fn projections_exclude_free_text_and_secrets() -> Result<()> {
        for key in [
            "input", "action", "username", "password", "src_ip", "payload",
        ] {
            assert!(!FIELDS.contains(&key));
        }
        let mut hit = json!({"_index":"logstash-test","_id":"42","fields":{"ir_operation":["directory_listing"]},
            "_source":{"type":"Cowrie","eventid":"cowrie.command.input","session":"abc","@timestamp":"2026-12-06T14:00:00Z"}});
        let e = sanitize(&hit)?.context("missing normalized event")?;
        assert_eq!(
            e.id,
            "21eb4cb18feb007c6532a2b0c0d767132fe185847ea5cc9db9abe6dc6c85f348"
        );
        assert_eq!(e.detail, Some("directory_listing"));
        hit["fields"]["ir_operation"][0] = json!("untrusted-string");
        assert!(sanitize(&hit).is_err());
        Ok(())
    }
}
