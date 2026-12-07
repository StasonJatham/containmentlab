use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const BIN: &str = env!("CARGO_BIN_EXE_containmentlab");

fn run(root: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("TPOT_PROJECT_ROOT", root)
        .env("TPOT_HEADLESS", "true")
        .env("TPOT_ELASTIC_HOST", "127.0.0.1")
        .env("TPOT_ELASTIC_PORT", "12345");
    cmd
}

fn ok(output: Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn rows(path: &Path) -> Result<BTreeMap<String, Value>> {
    fs::read_to_string(path)?
        .lines()
        .map(|line| {
            let row: Value = serde_json::from_str(line)?;
            Ok((row["id"].as_str().context("missing id")?.to_owned(), row))
        })
        .collect()
}

#[test]
fn window_restarts_after_committed_pages() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    // Use a fake ssh executable so no network connection or production state is touched.
    fs::write(
        root.join(".env"),
        "TPOT_SSH_HOST=file-host\nTPOT_SSH_PORT=2222\nTPOT_INDEX_PATTERN=tpot-*\nTPOT_LOOKBACK=1\nTPOT_SESSION_GRACE=1\n",
    )?;
    let ssh = root.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
for last do :; done
printf '%s\n' "$@" >> "$TPOT_PROJECT_ROOT/ssh-args"
body=$(/bin/cat)
case "$last" in
  *--request*DELETE*) printf '{"succeeded":true}';;
  *keep_alive*) printf '{"id":"pit-1"}';;
  *_search*)
    if [ -f "$TPOT_PROJECT_ROOT/fail-once" ]; then
      /bin/rm "$TPOT_PROJECT_ROOT/fail-once"
      printf '{}\n503'
      exit 0
    fi
    case "$body" in
      *epoch_millis*) /bin/cat "$TPOT_PROJECT_ROOT/oldest";;
      *'"size":100,'*) /bin/cat "$TPOT_PROJECT_ROOT/auxiliary";;
      *'"size":0,'*) /bin/cat "$TPOT_PROJECT_ROOT/excluded";;
      *search_after*) /bin/cat "$TPOT_PROJECT_ROOT/partial-page";;
      *) /bin/cat "$TPOT_PROJECT_ROOT/page";;
    esac;;
  *) exit 2;;
esac
printf '\n200'
"#,
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))?;
    let observed = OffsetDateTime::now_utc() - time::Duration::minutes(20);
    let at = observed.format(&Rfc3339)?;
    let oldest_ms = i64::try_from(observed.unix_timestamp_nanos().div_euclid(1_000_000))?;
    let oldest =
        json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"sort":[oldest_ms]}]}});
    fs::write(root.join("oldest"), oldest.to_string())?;
    let auxiliary = json!({"timed_out":false,"_shards":{"failed":0},
        "hits":{"total":{"value":0,"relation":"eq"},"hits":[]}
    });
    fs::write(root.join("auxiliary"), auxiliary.to_string())?;
    let excluded = json!({"timed_out":false,"_shards":{"failed":0},
        "hits":{"total":{"value":12,"relation":"eq"},"hits":[]}
    });
    fs::write(root.join("excluded"), excluded.to_string())?;
    let first = json!({"_index":"tpot-test","_id":"evt-1","sort":[1],"_source":{
        "@timestamp":at,"type":"Cowrie","session":"one","eventid":"cowrie.session.connect"
    }});
    let response = json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[first]}});
    fs::write(root.join("page"), response.to_string())?;
    // A terminated second page must leave the time cursor unchanged and the first page intact.
    let partial = json!({"timed_out":false,"terminated_early":true,"_shards":{"failed":0},"hits":{"hits":[]}});
    fs::write(root.join("partial-page"), partial.to_string())?;
    let incomplete = run(root)
        .arg("sync")
        .env("TPOT_PAGE_SIZE", "1")
        .env("TPOT_SSH_HOST", "env-host")
        .env("PATH", root)
        .output()?;
    assert!(!incomplete.status.success());
    assert!(String::from_utf8_lossy(&incomplete.stderr).contains("incomplete Elasticsearch"));
    let incomplete_cache = Connection::open(root.join("data/events.sqlite3"))?;
    let cursors: i64 = incomplete_cache.query_row(
        "SELECT COUNT(*) FROM settings WHERE key='watermark'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(cursors, 0);
    let events: i64 =
        incomplete_cache.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
    assert_eq!(events, 1);
    let receipts: i64 =
        incomplete_cache.query_row("SELECT COUNT(*) FROM source_windows", [], |row| row.get(0))?;
    assert_eq!(receipts, 0);
    let committed_id: String =
        incomplete_cache.query_row("SELECT id FROM events", [], |row| row.get(0))?;
    drop(incomplete_cache);
    fs::remove_file(root.join("ssh-args"))?;
    let page = json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[
        first,
        {"_index":"tpot-test","_id":"evt-bad","sort":[2],"_source":{"@timestamp":"untrusted-fault-marker","type":"Cowrie","session":"bad","eventid":"cowrie.session.connect"}},
        {"_index":"tpot-test","sort":[3],"_source":{"@timestamp":at,"type":"Cowrie"}},
        {"_index":"tpot-test","_id":"evt-4","sort":[4],"_source":{"@timestamp":at,"type":"Cowrie","session":"one","eventid":"cowrie.new_event"}}
    ]}});
    fs::write(root.join("page"), page.to_string())?;
    fs::write(root.join("fail-once"), "")?;
    let recovered = run(root)
        .env("TPOT_SSH_HOST", "env-host")
        .env("PATH", root)
        .output()?;
    let diagnostics = String::from_utf8_lossy(&recovered.stderr);
    assert!(diagnostics.contains("attempt 1/3 failed (Elasticsearch returned HTTP 503)"));
    assert!(diagnostics.contains("skipped 1 malformed Elasticsearch records"));
    assert!(diagnostics.contains("invalid event timestamp"));
    assert!(diagnostics.contains("1 new events committed"));
    assert!(!diagnostics.contains("untrusted-fault-marker"));
    ok(recovered)?;
    let argv = fs::read_to_string(root.join("ssh-args"))?;
    assert!(argv.lines().any(|a| a == "env-host"));
    assert!(argv.contains("StrictHostKeyChecking=yes"));
    assert!(argv.contains("tpot-"));
    assert!(argv.contains("127.0.0.1"));
    assert!(
        argv.lines()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair == ["-p", "2222"])
    );
    assert!(argv.contains("curl"));
    let db = Connection::open(root.join("data/events.sqlite3"))?;
    let completed: i64 =
        db.query_row("SELECT COUNT(*) FROM source_windows", [], |row| row.get(0))?;
    // The restart can append a short window when the clock advances past the saved cutoff.
    assert!((1..=2).contains(&completed));
    assert_eq!(
        argv.lines().filter(|arg| arg.contains("/_search?")).count(),
        1 + 3 * usize::try_from(completed)?
    );
    let receipt: String = db.query_row(
        "SELECT receipt FROM source_windows ORDER BY start",
        [],
        |row| row.get(0),
    )?;
    let receipt: Value = serde_json::from_str(&receipt)?;
    assert_eq!(receipt["accepted_by_sensor"]["Cowrie"], 2);
    assert_eq!(receipt["rejected_by_reason"]["invalid event timestamp"], 1);
    assert_eq!(receipt["unidentified_hits"], 1);
    assert_eq!(receipt["excluded_suricata"], 12);
    assert_eq!(receipt["excluded_suricata_exact"], true);
    assert_eq!(receipt["auxiliary_limited"], false);
    assert_eq!(receipt["history_before_first_available_unverified"], true);
    assert!(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE id=?1)",
        [&committed_id],
        |row| row.get::<_, bool>(0)
    )?);
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM source_rejections", [], |row| row
            .get::<_, i64>(0))?,
        1
    );
    drop(db);
    let current = root.join("snapshots/current");
    let before = rows(&current.join("eval.jsonl"))?;
    assert_eq!(before.len(), 1);
    let (first_id, accepted) = before.first_key_value().context("missing first case")?;

    // A late event extends an already accepted session; a second session is new.
    let db = Connection::open(root.join("data/events.sqlite3"))?;
    for (id, group, kind) in [
        ("evt-2", first_id.as_str(), "auth_failed"),
        ("evt-3", "g-2", "auth_success"),
    ] {
        db.execute(
            "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)",
            params![
                id,
                group,
                i64::try_from(observed.unix_timestamp_nanos().div_euclid(1_000_000))? + 200,
                1,
                "Cowrie",
                "ssh_or_telnet",
                kind,
                None::<String>,
                None::<i64>
            ],
        )?;
    }
    drop(db);
    ok(run(root).arg("export").output()?)?;
    let after = rows(&current.join("eval.jsonl"))?;
    assert_eq!(after.get(first_id), Some(accepted));
    assert!(after.contains_key("g-2"));
    assert_eq!(after.len(), 2);
    let predictions = root.join("predictions.jsonl");
    let answers = after
        .iter()
        .map(|(id, row)| json!({"id":id, "prediction":row["reference"]}).to_string())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&predictions, answers)?;
    let score = run(root)
        .arg("grade")
        .arg("triage")
        .arg(&current)
        .arg(predictions)
        .output()?;
    let report: Value = serde_json::from_slice(&score.stdout)?;
    ok(score)?;
    assert_eq!(report["all_correct"], 2);
    assert_eq!(report["missing"], 0);
    Ok(())
}

#[test]
fn retention_rescues_old_cache_and_rotates_only_owned_generations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let data = root.join("data");
    fs::create_dir(&data)?;
    let db = Connection::open(data.join("events.sqlite3"))?;
    db.execute_batch(concat!(
        include_str!("../src/schema.sql"),
        include_str!("../src/selection_index.sql")
    ))?;
    let old = OffsetDateTime::now_utc().unix_timestamp() - 3 * 86400;
    db.execute(
        "INSERT INTO settings VALUES ('origin',?),('watermark',?)",
        params![(old - 3600).to_string(), old.to_string()],
    )?;
    db.execute(
        "INSERT INTO events VALUES ('a','g',?,0,'Cowrie','ssh_or_telnet','connect',NULL,NULL)",
        [(old - 100) * 1000],
    )?;
    let other = root.join("snapshots/user-release");
    fs::create_dir_all(&other)?;
    drop(db);
    ok(run(root)
        .arg("export")
        .env("TPOT_RETENTION_DAYS", "1")
        .output()?)?;
    assert!(other.is_dir());
    let current = root.join("snapshots/current");
    let first = fs::canonicalize(&current)?;
    let accepted = rows(&current.join("eval.jsonl"))?;
    assert!(accepted.contains_key("g"));
    let db = Connection::open(data.join("events.sqlite3"))?;
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM events", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    drop(db);
    ok(run(root).arg("export").output()?)?;
    assert!(!first.exists());
    assert_eq!(rows(&current.join("eval.jsonl"))?, accepted);
    Ok(())
}

#[test]
fn invalid_duration_fails_before_state_or_network_access() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = run(temp.path())
        .arg("run")
        .env("TPOT_RETENTION_DAYS", "9223372036854775807")
        .output()?;
    assert!(!output.status.success());
    assert!(!temp.path().join("data").exists());
    Ok(())
}

#[test]
fn local_dataset_from_elasticsearch_over_ssh() -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let ssh = root.join("ssh");
    fs::write(
        &ssh,
        "#!/bin/sh\nfor last do :; done\nexec /bin/sh -c \"$last\"\n",
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let at = (OffsetDateTime::now_utc() - time::Duration::minutes(20)).format(&Rfc3339)?;
    let server = thread::spawn(move || -> Result<()> {
        let hits = json!([{"_index":"logstash-test","_id":"42","sort":[1],"fields":{"ir_operation":["directory_listing"]},"_source":{
            "@timestamp":at,"type":"Cowrie","session":"abc","eventid":"cowrie.command.input","dest_port":22
        }}]);
        let responses = [
            json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"sort":[OffsetDateTime::now_utc().unix_timestamp() * 1000 - 20 * 60 * 1000]}]}}),
            json!({"id":"pit-1"}),
            json!({"pit_id":"pit-2","timed_out":false,"_shards":{"failed":0},"hits":{"hits":hits}}),
            json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}),
            json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_index":"logstash-test","_id":"generic","sort":[2],"_source":{
                "@timestamp":at,"type":"SyntheticSensor","eventid":"pii-marker-secret","protocol":"tcp"
            }}],"total":{"value":1,"relation":"eq"}}}),
            json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[],"total":{"value":0,"relation":"eq"}}}),
            json!({"succeeded":true}),
        ];
        for (i, response) in responses.iter().enumerate() {
            let (mut client, _) = listener.accept()?;
            client.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = BufReader::new(&client);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let method = if i == 6 { "DELETE" } else { "POST" };
            ensure!(line.starts_with(method), "unexpected request method");
            let mut size = 0;
            loop {
                line.clear();
                ensure!(reader.read_line(&mut line)? != 0, "incomplete HTTP headers");
                if line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    size = value.trim().parse::<usize>()?;
                }
            }
            let mut body = vec![0; size];
            reader.read_exact(&mut body)?;
            if i == 3 {
                let query: Value = serde_json::from_slice(&body)?;
                ensure!(
                    query["search_after"] == json!([1]) && query["pit"]["id"] == "pit-2",
                    "lost PIT cursor"
                );
            }
            let body = response.to_string();
            write!(
                client,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )?;
        }
        Ok(())
    });
    ok(run(root)
        .env("HOME", root)
        .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
        .env("TPOT_LOOKBACK", "1")
        .env("TPOT_SESSION_GRACE", "1")
        .env("TPOT_PAGE_SIZE", "1")
        .env("TPOT_SSH_HOST", "local-fixture")
        .env("TPOT_INDEX_PATTERN", "logstash-*")
        .env("TPOT_ELASTIC_PORT", port.to_string())
        .output()?)?;
    server
        .join()
        .map_err(|_| anyhow::anyhow!("local HTTP fixture panicked"))??;
    let evaluation = fs::read_to_string(root.join("snapshots/current/eval.jsonl"))?;
    assert!(evaluation.contains("directory_listing"));
    assert!(!evaluation.contains("secret-path"));
    assert!(!evaluation.contains("pii-marker-secret"));
    let db = Connection::open(root.join("data/events.sqlite3"))?;
    let sensor: String = db.query_row(
        "SELECT sensor FROM events WHERE kind='unclassified'",
        [],
        |row| row.get(0),
    )?;
    assert!(sensor.starts_with("tpot_") && !sensor.contains("SyntheticSensor"));
    Ok(())
}

#[test]
fn first_collection_discovers_history_and_resumes_without_duplicates() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let at = OffsetDateTime::now_utc().unix_timestamp() - 26 * 3600;
    let date = OffsetDateTime::from_unix_timestamp(at)?.format(&Rfc3339)?;
    let oldest = json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"sort":[(at * 1000).to_string()]}]}});
    let hits = json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[
        {"_index":"logstash-test","_id":"kept","sort":[1],"_source":{"@timestamp":date,"type":"Cowrie","session":"owned","eventid":"cowrie.session.connect"}}
    ]}});
    fs::write(root.join("oldest"), oldest.to_string())?;
    fs::write(root.join("hits"), hits.to_string())?;
    let ssh = root.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
for last do :; done
body=$(/bin/cat)
case "$last" in
  *--request*DELETE*) printf '{"succeeded":true}';;
  *keep_alive*) printf '{"id":"pit-1"}';;
  *_search*)
    case "$body" in
      *epoch_millis*) printf 'oldest\n' >> "$TPOT_PROJECT_ROOT/requests"; /bin/cat "$TPOT_PROJECT_ROOT/oldest";;
      *'"size":100,'*|*'"size":0,'*) printf '{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[],"total":{"value":0,"relation":"eq"}}}';;
      *search_after*) printf '{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}';;
      *) /bin/cat "$TPOT_PROJECT_ROOT/hits";;
    esac;;
esac
printf '\n200'
"#,
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))?;
    for _ in 0..2 {
        ok(run(root)
            .arg("sync")
            .env("TPOT_SSH_HOST", "test-target")
            .env("TPOT_INDEX_PATTERN", "logstash-*")
            .env("PATH", root)
            .output()?)?;
    }
    assert_eq!(fs::read_to_string(root.join("requests"))?, "oldest\n");
    let db = Connection::open(root.join("data/events.sqlite3"))?;
    let origin: String =
        db.query_row("SELECT value FROM settings WHERE key='origin'", [], |row| {
            row.get(0)
        })?;
    assert_eq!(origin, at.to_string());
    let count: i64 = db.query_row("SELECT count(*) FROM events", [], |row| row.get(0))?;
    assert_eq!(count, 1);
    Ok(())
}
