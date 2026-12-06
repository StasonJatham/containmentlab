//! Durable split assignment, cumulative curation, auditing and atomic publication.
use crate::contract::{CaseCount, Label, Manifest, Metadata, Split, SplitValues, check_record};
use crate::storage::{setting, sync_output};
use crate::{
    behavior::{Shingle, encode},
    options::{Options, project_root},
    selection::select,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::symlink;
use std::path::Path;
use time::{OffsetDateTime, macros::format_description};

type Counts = BTreeMap<(String, String, String), i64>;
type Coverage = BTreeMap<String, BTreeMap<String, usize>>;
type GramSet = BTreeSet<Shingle>;
const FILES: [&str; 7] = [
    "train.jsonl",
    "eval.jsonl",
    "manifest.json",
    "README.md",
    "schema.json",
    crate::evidence::FILE,
    crate::evidence::COVERAGE_FILE,
];

#[derive(Default)]
struct SimilarPaths {
    lengths: Vec<usize>,
    postings: HashMap<Shingle, Vec<usize>>,
}

impl SimilarPaths {
    fn insert(&mut self, grams: &GramSet) {
        let id = self.lengths.len();
        self.lengths.push(grams.len());
        for g in grams {
            self.postings.entry(g.clone()).or_default().push(id);
        }
    }

    fn contains_neighbor(&self, grams: &GramSet) -> bool {
        let mut overlaps = HashMap::<usize, usize>::new();
        for gram in grams {
            if let Some(paths) = self.postings.get(gram) {
                for &id in paths {
                    let shared = overlaps.entry(id).or_default();
                    *shared += 1;
                    if 5 * *shared >= 4 * (grams.len() + self.lengths[id] - *shared) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn timestamp(epoch: i64) -> Result<String> {
    Ok(
        OffsetDateTime::from_unix_timestamp(epoch)?.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]+00:00"
        ))?,
    )
}

fn nonce(db: &Connection) -> Result<String> {
    Ok(db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?)
}
fn bump(
    counts: &mut Counts,
    coverage: &mut Coverage,
    split: &str,
    sensor: &str,
    label: &str,
    tags: &[String],
) {
    *counts
        .entry((split.into(), sensor.into(), label.into()))
        .or_default() += 1;
    let slice = coverage.entry(split.into()).or_default();
    for tag in tags {
        *slice.entry(tag.clone()).or_default() += 1;
    }
}
fn audit(dir: &Path) -> Result<[i64; 2]> {
    let mut ids = HashSet::new();
    let mut families: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut totals = [0, 0];
    let mut line = String::new();
    for (i, name) in FILES[..2].iter().enumerate() {
        let mut reader = BufReader::new(File::open(dir.join(name))?);
        let split = if i == 0 { Split::Train } else { Split::Eval };
        while reader.read_line(&mut line)? != 0 {
            let row = check_record(&line, split)?;
            let group = families
                .entry(row.metadata.behavior_group)
                .or_insert_with(|| (i, HashSet::new()));
            ensure!(
                ids.insert(row.id)
                    && group.0 == i
                    && group.1.insert(row.metadata.sequence_group)
                    && group.1.len() <= 3,
                "duplicate case or split leakage"
            );
            totals[i] += 1;
            line.clear();
        }
    }
    Ok(totals)
}

fn curate(db: &mut Connection, dir: &Path, o: &Options, water: i64) -> Result<Manifest> {
    let end = water - o.session_grace * 60;
    let start = (end - o.export_days * 86400)
        .max(setting(db, "origin")?.context("missing origin")?.parse()?);
    let selected = select(
        db,
        start * 1000,
        end * 1000,
        o.eval_percent,
        o.glutton_catalog.as_deref(),
    )?;
    let tx = db.transaction()?;
    let mut assignment = HashMap::<String, String>::new();
    let mut balance = HashMap::<String, [i64; 2]>::new();
    {
        let mut stmt =
            tx.prepare("SELECT family,label,split FROM split_ledger WHERE eval_percent=?")?;
        let mut rows = stmt.query([o.eval_percent])?;
        while let Some(r) = rows.next()? {
            let split: String = r.get(2)?;
            balance.entry(r.get(1)?).or_default()[usize::from(split == "eval")] += 1;
            assignment.insert(r.get(0)?, split);
        }
    }
    let mut counts = Counts::new();
    let mut coverage = Coverage::from([
        ("train".into(), BTreeMap::new()),
        ("eval".into(), BTreeMap::new()),
    ]);
    let mut ids = HashSet::new();
    let mut variants = HashMap::<String, HashSet<String>>::new();
    let mut grams = HashMap::<String, SimilarPaths>::new();
    let mut files = [
        BufWriter::new(File::create(dir.join(FILES[0]))?),
        BufWriter::new(File::create(dir.join(FILES[1]))?),
    ];
    let mut totals = [0, 0];
    {
        let mut stmt=tx.prepare("SELECT family,variant,id,split,label,scope,shingles,row_json FROM clean_cases WHERE percent=? ORDER BY family,variant")?;
        let mut rows = stmt.query([o.eval_percent])?;
        while let Some(r) = rows.next()? {
            let split: String = r.get(3)?;
            let i = usize::from(split == "eval");
            let line = r.get_ref(7)?.as_str()?;
            let id = r.get_ref(2)?.as_str()?;
            crate::evidence::backfill_archived_case(&tx, o.eval_percent, id)?;
            // These rows are fully audited once the candidate snapshot has been written.
            #[derive(serde::Deserialize)]
            struct RetainedRow {
                metadata: Metadata,
            }
            let record: RetainedRow = serde_json::from_str(line)?;
            let sh: GramSet = serde_json::from_str(r.get_ref(6)?.as_str()?)?;
            if sh.len() >= 3 {
                grams.entry(r.get(5)?).or_default().insert(&sh);
            }
            ids.insert(id.to_owned());
            variants.entry(r.get(0)?).or_default().insert(r.get(1)?);
            bump(
                &mut counts,
                &mut coverage,
                &split,
                &record.metadata.sensor,
                r.get_ref(4)?.as_str()?,
                &record.metadata.tags,
            );
            writeln!(files[i], "{line}")?;
            totals[i] += 1;
        }
    }
    let mut near = 0;
    for (family, cases) in &selected.families {
        let label = cases
            .first()
            .context("empty family")?
            .expected
            .label
            .as_str();
        let split = if let Some(s) = assignment.get(family) {
            s.as_str()
        } else {
            let n = balance.entry(label.to_string()).or_default();
            let target = (((n[0] + n[1] + 1) * o.eval_percent + 50) / 100).max(1);
            let i = usize::from(n[1] < target);
            n[i] += 1;
            let s = ["train", "eval"][i];
            tx.execute(
                "INSERT INTO split_ledger VALUES(?,?,?,?)",
                params![family, o.eval_percent, label, s],
            )?;
            s
        };
        let i = usize::from(split == "eval");
        let kept = variants.entry(family.clone()).or_default();
        for case in cases {
            if ids.contains(&case.id) || kept.contains(&case.variant) || kept.len() >= 3 {
                continue;
            }
            let simple = matches!(label, "connection_only" | "authentication_only")
                || case.expected.facts == ["activity_observed"];
            let cap = if simple {
                o.baseline_limit
            } else {
                o.case_limit
            };
            let pct = if i == 1 {
                o.eval_percent
            } else {
                100 - o.eval_percent
            };
            let limit = ((cap * pct + 99) / 100).max(1);
            if counts
                .get(&(split.into(), case.context.sensor.clone(), label.to_owned()))
                .copied()
                .unwrap_or_default()
                >= limit
            {
                continue;
            }
            if case.shingles.len() >= 3 {
                let prior = grams.entry(case.scope.clone()).or_default();
                if prior.contains_neighbor(&case.shingles) {
                    near += 1;
                    continue;
                }
                prior.insert(&case.shingles);
            }
            let line = encode(case, selected.frequency[family], split)?;
            tx.execute(
                "INSERT INTO clean_cases VALUES(?,?,?,?,?,?,?,?,?)",
                params![
                    o.eval_percent,
                    family,
                    case.variant,
                    case.id,
                    split,
                    label,
                    case.scope,
                    serde_json::to_string(&case.shingles)?,
                    line
                ],
            )?;
            crate::evidence::archive(&tx, o.eval_percent, &case.id)?;
            writeln!(files[i], "{line}")?;
            ids.insert(case.id.clone());
            kept.insert(case.variant.clone());
            bump(
                &mut counts,
                &mut coverage,
                split,
                &case.context.sensor,
                label,
                &case.tags,
            );
            totals[i] += 1;
        }
    }
    for mut f in files {
        f.flush()?;
    }
    ensure!(audit(dir)? == totals, "serialized case totals differ");
    crate::evidence::write_snapshot(&tx, o.eval_percent, dir)?;
    let missing = |split: &str| {
        [
            Label::AuthenticationOnly,
            Label::ConnectionOnly,
            Label::ProtocolActivity,
            Label::SessionActivity,
        ]
        .into_iter()
        .filter(|label| !coverage[split].contains_key(label.as_str()))
        .collect()
    };
    let to_labels =
        |((split, sensor, label), n): ((String, String, String), i64)| -> Result<CaseCount> {
            Ok(CaseCount {
                split: serde::Deserialize::deserialize(serde::de::value::StringDeserializer::<
                    serde::de::value::Error,
                >::new(split))?,
                label: serde::Deserialize::deserialize(serde::de::value::StringDeserializer::<
                    serde::de::value::Error,
                >::new(label))?,
                sensor,
                cases: usize::try_from(n)?,
            })
        };
    let manifest = Manifest {
        cumulative: true,
        schema_version: 2,
        eligible_from: timestamp(start)?,
        eligible_until: timestamp(end)?,
        source_watermark: timestamp(water)?,
        near_duplicate_sequences_removed: near,
        eval_percent: o.eval_percent,
        eligible_cases: u64::try_from(selected.frequency.values().sum::<i64>())?,
        behavior_families: selected.frequency.len(),
        missing_eval_labels: missing("eval"),
        missing_train_labels: missing("train"),
        coverage: SplitValues {
            train: coverage.remove("train").unwrap_or_default(),
            eval: coverage.remove("eval").unwrap_or_default(),
        },
        counts: counts.into_iter().map(to_labels).collect::<Result<_>>()?,
        totals: SplitValues {
            train: usize::try_from(totals[0])?,
            eval: usize::try_from(totals[1])?,
        },
    };
    fs::write(
        dir.join(FILES[2]),
        serde_json::to_string_pretty(&manifest)? + "\n",
    )?;
    fs::write(dir.join(FILES[3]), include_str!("../dataset-card.md"))?;
    fs::write(
        dir.join(FILES[4]),
        include_str!("../schemas/incident-dataset.schema.json"),
    )?;
    tx.commit()?;
    Ok(manifest)
}

fn owned_generation(path: &Path, prefix: &str) -> bool {
    path.components().count() == 1
        && path
            .to_str()
            .and_then(|s| s.strip_prefix(prefix))
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn clear_abandoned_stages(base: &Path, prefix: &str) -> Result<()> {
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if !owned_generation(Path::new(&entry.file_name()), prefix) || !entry.file_type()?.is_dir()
        {
            continue;
        }
        let mut managed = true;
        for item in fs::read_dir(entry.path())? {
            let item = item?;
            if !item.file_type()?.is_file()
                || !item
                    .file_name()
                    .to_str()
                    .is_some_and(|s| FILES.contains(&s))
            {
                managed = false;
                break;
            }
        }
        if managed {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

fn new_stage(db: &Connection, base: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix(&format!("{prefix}{}", nonce(db)?))
        .rand_bytes(0)
        .tempdir_in(base)?)
}

pub(crate) fn snapshot_base(root: &Path, state: &Path) -> Result<std::path::PathBuf> {
    let state = fs::canonicalize(state).context("resolve local cache directory")?;
    if root.join("data").canonicalize().ok().as_ref() == Some(&state) {
        Ok(root.join("snapshots"))
    } else {
        Ok(state.join("snapshots"))
    }
}

pub fn build(db: &mut Connection, o: &Options, watch: bool) -> Result<()> {
    let water: i64 = setting(db, "watermark")?
        .context("Cache is empty. Run ./containmentlab sync first.")?
        .parse()?;
    let root = project_root()?;
    let default_base = snapshot_base(&root, &o.state)?;
    let base = if watch {
        o.out.as_ref().unwrap_or(&default_base)
    } else {
        &default_base
    };
    fs::create_dir_all(base)?;
    let publication_lock = File::open(base)?;
    publication_lock
        .try_lock()
        .context("another publisher is using this directory")?;
    let named = o.out.as_ref().filter(|_| !watch);
    if let Some(path) = named {
        ensure!(
            fs::symlink_metadata(path).is_err(),
            "Output already exists: {}",
            path.display()
        );
    }
    let owner = if let Some(s) = setting(db, "storage_owner")? {
        s
    } else {
        let s = nonce(db)?;
        db.execute("INSERT INTO settings VALUES ('storage_owner',?)", [&s])?;
        s
    };
    ensure!(
        owner.len() == 32 && owner.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid storage owner"
    );
    let prefix = format!(".clean-{owner}-");
    let staging = format!(".export-{owner}-");
    if let Err(error) = clear_abandoned_stages(base, &staging) {
        o.log(
            "WARN",
            &format!("staged snapshot cleanup deferred: {error:#}"),
        );
    }
    let base_id =
        crate::fingerprint::sha256(fs::canonicalize(base)?.as_os_str().as_encoded_bytes());
    let profile_key = format!("publish_profile_{base_id}");
    let bootstrap = setting(db, "bootstrap_complete")?;
    let profile = |name: &Path| {
        serde_json::to_string(&(
            name,
            o.eval_percent,
            o.export_days,
            o.session_grace,
            o.baseline_limit,
            o.case_limit,
            &bootstrap,
        ))
    };
    let current = base.join("current");
    if fs::symlink_metadata(&current).is_ok() {
        let generation = fs::read_link(&current).context("expected managed dataset link")?;
        ensure!(
            owned_generation(&generation, &prefix),
            "current belongs to a different cache"
        );
        if watch && FILES.iter().all(|name| current.join(name).is_file()) {
            let prior: Result<Manifest> = File::open(current.join(FILES[2]))
                .map_err(anyhow::Error::from)
                .and_then(|file| serde_json::from_reader(file).map_err(Into::into));
            match prior {
                Ok(prior)
                    if prior.source_watermark == timestamp(water)?
                        && prior.eval_percent == o.eval_percent
                        && setting(db, &profile_key)?.as_deref()
                            == Some(&profile(&generation)?) =>
                {
                    o.log("CACHED", &current.display().to_string());
                    return Ok(());
                }
                Err(error) => o.log(
                    "WARN",
                    &format!("rebuilding unreadable snapshot manifest: {error}"),
                ),
                Ok(_) => {}
            }
        }
    }
    let stage = new_stage(db, base, &staging)?;
    o.log("BUILD", "Selecting sessions and auditing evidence");
    let result = curate(db, stage.path(), o, water)?;
    let name = format!("{prefix}{}", nonce(db)?);
    let target = base.join(&name);
    sync_output(stage.path()).context("flush staged snapshot")?;
    fs::rename(stage.path(), &target).context("install verified snapshot")?;
    let link = base.join(format!("{prefix}next"));
    if link.is_symlink() {
        fs::remove_file(&link)?;
    }
    symlink(&name, &link)?;
    fs::rename(link, &current).context("switch current snapshot")?;
    publication_lock
        .sync_all()
        .context("flush snapshot directory")?;
    if let Some(dest) = named {
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let dest_id = crate::fingerprint::sha256(
            dest.file_name()
                .context("missing output name")?
                .as_encoded_bytes(),
        );
        let copy_staging = format!(".export-{owner}-{dest_id}-");
        if let Err(error) = clear_abandoned_stages(parent, &copy_staging) {
            o.log(
                "WARN",
                &format!("staged output cleanup deferred: {error:#}"),
            );
        }
        let tmp = new_stage(db, parent, &copy_staging)?;
        for f in FILES {
            fs::copy(target.join(f), tmp.path().join(f))?;
        }
        sync_output(tmp.path()).context("flush staged named output")?;
        fs::rename(tmp.path(), dest).context("install named output")?;
        File::open(parent)?
            .sync_all()
            .context("flush named output directory")?;
    }
    db.execute(
        "INSERT OR REPLACE INTO settings VALUES(?,?),(?,?)",
        params![
            format!("clean_until_{}", o.eval_percent),
            (water - o.session_grace * 60).to_string(),
            profile_key,
            profile(Path::new(&name))?
        ],
    )?;
    if let Err(error) = prune_generations(base, &target, &prefix) {
        o.log("WARN", &format!("old snapshot cleanup deferred: {error:#}"));
    }
    o.log(
        "READY",
        &format!(
            "{} observations · {} train · {} eval",
            result.eligible_cases, result.totals.train, result.totals.eval
        ),
    );
    o.log("DATASET", &named.unwrap_or(&current).display().to_string());
    Ok(())
}

fn prune_generations(base: &Path, target: &Path, prefix: &str) -> Result<()> {
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if entry.path() == target
            || !entry.file_type()?.is_dir()
            || !owned_generation(Path::new(&entry.file_name()), prefix)
        {
            continue;
        }
        let mut files = fs::read_dir(entry.path())?
            .map(|e| e.map(|v| v.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        files.sort();
        let mut expected = FILES.map(std::ffi::OsString::from);
        expected.sort();
        if files == expected
            || ((4..FILES.len()).contains(&files.len())
                && FILES[..4]
                    .iter()
                    .all(|f| files.contains(&std::ffi::OsString::from(f)))
                && files.iter().all(|f| expected.contains(f)))
        {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    fn watch_rebuilds_on_configuration_changes_and_cleans_only_its_stages() -> Result<()> {
        let sandbox = tempfile::tempdir()?;
        let mut o = crate::options::Config::empty(sandbox.path()).job(
            crate::options::Job::Export,
            crate::options::Collect::default(),
            true,
        )?;
        o.state = sandbox.path().to_owned();
        let mut store = crate::storage::Store::open(&o.state)?;
        let db = &mut store.db;
        db.execute(
            "INSERT INTO settings VALUES ('origin','100000'),('watermark','200000')",
            [],
        )?;
        build(db, &o, true)?;
        let base = o.state.join("snapshots");
        let current = base.join("current");
        let generation = fs::read_link(&current)?;
        let owner = setting(db, "storage_owner")?.context("missing owner")?;
        let stage_prefix = format!(".export-{owner}-");
        let abandoned = new_stage(db, &base, &stage_prefix)?.keep();
        fs::write(abandoned.join(FILES[0]), "partial")?;
        let foreign = new_stage(db, &base, ".export-unrelated-")?.keep();
        let unknown = new_stage(db, &base, &stage_prefix)?.keep();
        fs::write(unknown.join("custom"), "operator-owned")?;
        let link = base.join(format!("{stage_prefix}{}", nonce(db)?));
        symlink(&foreign, &link)?;
        build(db, &o, true)?;
        assert_eq!(fs::read_link(&current)?, generation);
        assert!(!abandoned.exists());
        assert!(foreign.is_dir() && unknown.join("custom").is_file() && link.is_symlink());

        let mut active = generation;
        for change in 0..5 {
            match change {
                0 => o.session_grace += 1,
                1 => o.export_days += 1,
                2 => o.baseline_limit += 1,
                3 => o.case_limit += 1,
                _ => o.eval_percent += 1,
            }
            build(db, &o, true)?;
            let refreshed = fs::read_link(&current)?;
            assert_ne!(active, refreshed);
            active = refreshed;
        }
        db.execute(
            "UPDATE settings SET value='200001' WHERE key='watermark'",
            [],
        )?;
        build(db, &o, true)?;
        let next = fs::read_link(&current)?;
        assert_ne!(active, next);
        fs::write(current.join(FILES[2]), "interrupted manifest")?;
        build(db, &o, true)?;
        assert_ne!(next, fs::read_link(&current)?);
        let result: Manifest = serde_json::from_reader(File::open(current.join(FILES[2]))?)?;
        assert_eq!(result.source_watermark, timestamp(200001)?);
        Ok(())
    }
}
