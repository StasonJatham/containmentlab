//! Build the public package and its private evaluation material in one transaction on disk.
use crate::options::{Config, Release};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{BufReader, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct SeriesMetadata {
    holdout_from_utc: String,
    exercise_holdout_sha256: Option<String>,
}

pub fn exercise_holdout(release: &Path) -> Result<PathBuf> {
    if release.symlink_metadata()?.file_type().is_file() {
        return Ok(release.to_owned());
    }
    let replay = release.join("replay");
    let path = replay.join("private/exercise-holdout.jsonl");
    let metadata: SeriesMetadata = serde_json::from_reader(BufReader::new(File::open(
        replay.join("share/manifest.json"),
    )?))?;
    if let Some(expected) = metadata.exercise_holdout_sha256 {
        ensure!(
            crate::fingerprint::sha256_file(&path)? == expected,
            "exercise holdout checksum disagrees with the frozen release"
        );
    }
    Ok(path)
}

fn pinned_holdout(series: &Path) -> Result<(Option<String>, Option<String>)> {
    let mut pinned = (None, None);
    for entry in fs::read_dir(series)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() || entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let manifest = entry.path().join("replay/share/manifest.json");
        let file = match File::open(&manifest) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", manifest.display())),
        };
        let row: SeriesMetadata = serde_json::from_reader(BufReader::new(file))
            .with_context(|| format!("invalid release manifest {}", manifest.display()))?;
        ensure!(
            pinned
                .0
                .as_ref()
                .is_none_or(|date| date == &row.holdout_from_utc),
            "this release directory contains conflicting holdouts"
        );
        pinned.0 = Some(row.holdout_from_utc);
        if let Some(digest) = row.exercise_holdout_sha256 {
            ensure!(
                pinned.1.as_ref().is_none_or(|value| value == &digest),
                "this release directory contains conflicting exercise holdouts"
            );
            pinned.1 = Some(digest);
        }
    }
    Ok(pinned)
}

pub fn build(config: &Config, args: Release) -> Result<()> {
    crate::hub::validate_release(&args.version)?;
    let series = config.release_series(args.directory);
    fs::create_dir_all(&series)?;
    let lock = File::open(&series)?;
    lock.try_lock()
        .context("another release is being built in this directory")?;
    let out = series.join(&args.version);
    match fs::symlink_metadata(&out) {
        Ok(_) => anyhow::bail!("release already exists: {}", out.display()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("check release path {}", out.display())),
    }
    let (pinned, pinned_exercises) = pinned_holdout(&series)?;
    ensure!(
        pinned
            .as_ref()
            .zip(args.holdout_from.as_ref())
            .is_none_or(|(a, b)| a == b),
        "holdout is fixed for this release series; use a different --directory for a new benchmark"
    );
    let holdout = pinned.or(args.holdout_from);
    let source = match args.snapshot {
        Some(snapshot) => snapshot,
        None => crate::publish::snapshot_base(&config.root, &config.state())?.join("current"),
    };
    let stage = tempfile::tempdir_in(&series)?;
    let replay = stage.path().join("replay");
    crate::replay::export(
        &source,
        &replay,
        holdout.as_deref(),
        crate::replay::ReplayEvidence {
            artifacts: config.path("TPOT_ARTIFACTS").as_deref(),
            glutton_catalog: config.path("TPOT_GLUTTON_CATALOG").as_deref(),
            verified_cases: config.path("TPOT_VERIFIED_CASES").as_deref(),
            artifact_denylist: config.path("TPOT_ARTIFACT_DENYLIST").as_deref(),
            evaluation_snapshot: config.path("TPOT_EVAL_SNAPSHOT").as_deref(),
        },
    )?;
    if let Some(digest) = pinned_exercises {
        let current =
            crate::fingerprint::sha256_file(&replay.join("private/exercise-holdout.jsonl"))?;
        ensure!(
            current == digest,
            "exercise holdout changed; use the frozen evaluation snapshot or a new release directory"
        );
    }
    crate::hub::package(
        &replay,
        &stage.path().join("hub"),
        &args.version,
        args.license_id,
        args.license_file.as_deref(),
        args.train_only,
    )?;
    crate::storage::sync_output(stage.path()).context("flush staged release")?;
    fs::rename(stage.path(), &out).context("install verified release")?;
    lock.sync_all().context("flush release directory")?;
    let status = if args.license_id.is_some() {
        "HUB"
    } else {
        "DRAFT"
    };
    eprintln!("{status}  {}", out.join("hub").display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_modified_holdout_before_playback() -> Result<()> {
        let release = tempfile::tempdir()?;
        let fixtures = release.path().join("replay/private");
        let share = release.path().join("replay/share");
        fs::create_dir_all(&fixtures)?;
        fs::create_dir_all(&share)?;
        let path = fixtures.join("exercise-holdout.jsonl");
        fs::write(&path, "original")?;
        fs::write(
            share.join("manifest.json"),
            serde_json::json!({
                "holdout_from_utc": "20261206",
                "exercise_holdout_sha256": crate::fingerprint::sha256_file(&path)?
            })
            .to_string(),
        )?;
        assert_eq!(exercise_holdout(release.path())?, path);
        fs::write(&path, "changed")?;
        assert!(exercise_holdout(release.path()).is_err());
        Ok(())
    }

    #[test]
    fn release_series_pins_one_cutoff_and_ignores_staging() -> Result<()> {
        let series = tempfile::tempdir()?;
        let write = |name: &str, date: &str| -> Result<()> {
            let path = series.path().join(name).join("replay/share");
            fs::create_dir_all(&path)?;
            fs::write(
                path.join("manifest.json"),
                serde_json::json!({"holdout_from_utc":date}).to_string(),
            )?;
            Ok(())
        };
        write("v1", "20261206")?;
        write(".uncommitted", "20261205")?;
        assert_eq!(
            pinned_holdout(series.path())?.0.as_deref(),
            Some("20261206")
        );
        write("v2", "20261207")?;
        assert!(pinned_holdout(series.path()).is_err());
        Ok(())
    }
}
