//! Build the public package and its private evaluation material in one transaction on disk.
use crate::options::{Config, Release};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{BufReader, ErrorKind};
use std::path::Path;

#[derive(Deserialize)]
struct SeriesMetadata {
    holdout_from_utc: String,
}

fn pinned_holdout(series: &Path) -> Result<Option<String>> {
    let mut pinned = None;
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
                .as_ref()
                .is_none_or(|date| date == &row.holdout_from_utc),
            "this release directory contains conflicting holdouts"
        );
        pinned = Some(row.holdout_from_utc);
    }
    Ok(pinned)
}

pub fn build(config: &Config, args: Release) -> Result<()> {
    crate::hub::validate_release(&args.version)?;
    let series = args
        .directory
        .unwrap_or_else(|| config.root.join("releases"));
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
    let pinned = pinned_holdout(&series)?;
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
        },
    )?;
    crate::hub::package(
        &replay,
        &stage.path().join("hub"),
        &args.version,
        args.license_id,
        args.license_file.as_deref(),
        args.train_only,
    )?;
    fs::rename(stage.path(), &out)?;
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
        assert_eq!(pinned_holdout(series.path())?.as_deref(), Some("20261206"));
        write("v2", "20261207")?;
        assert!(pinned_holdout(series.path()).is_err());
        Ok(())
    }
}
