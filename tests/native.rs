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
fn no_arguments_pinned_ssh_configuration_replay_and_grading() -> Result<()> {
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
    case "$body" in
      *search_after*) printf '{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}';;
      *) /bin/cat "$TPOT_PROJECT_ROOT/page";;
    esac;;
  *) exit 2;;
esac
printf '\n200'
"#,
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))?;
    // A prematurely terminated short result must never advance the durable cursor.
    let partial = json!({"timed_out":false,"terminated_early":true,"_shards":{"failed":0},"hits":{"hits":[]}});
    fs::write(root.join("page"), partial.to_string())?;
    let partial_state = root.join("partial-state");
    let incomplete = run(root)
        .arg("sync")
        .arg("--state")
        .arg(&partial_state)
        .env("TPOT_SSH_HOST", "env-host")
        .env("PATH", root)
        .output()?;
    assert!(!incomplete.status.success());
    assert!(String::from_utf8_lossy(&incomplete.stderr).contains("incomplete Elasticsearch"));
    let incomplete_cache = Connection::open(partial_state.join("events.sqlite3"))?;
    let cursors: i64 = incomplete_cache.query_row(
        "SELECT COUNT(*) FROM settings WHERE key='watermark'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(cursors, 0);
    fs::remove_file(root.join("ssh-args"))?;
    let observed = OffsetDateTime::now_utc() - time::Duration::minutes(20);
    let at = observed.format(&Rfc3339)?;
    let page = json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_index":"tpot-test","_id":"evt-1","sort":[1],"_source":{"@timestamp":at,"type":"Cowrie","session":"one","eventid":"cowrie.session.connect"}}]}});
    fs::write(root.join("page"), page.to_string())?;
    ok(run(root)
        .env("TPOT_SSH_HOST", "env-host")
        .env("PATH", root)
        .output()?)?;
    let argv = fs::read_to_string(root.join("ssh-args"))?;
    assert_eq!(
        argv.lines().filter(|arg| arg.contains("/_search?")).count(),
        1
    );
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
            json!({"id":"pit-1"}),
            json!({"pit_id":"pit-2","timed_out":false,"_shards":{"failed":0},"hits":{"hits":hits}}),
            json!({"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}),
            json!({"succeeded":true}),
        ];
        for (i, response) in responses.iter().enumerate() {
            let (mut client, _) = listener.accept()?;
            client.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = BufReader::new(&client);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let method = if i == 3 { "DELETE" } else { "POST" };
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
            if i == 2 {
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
    Ok(())
}
