//! Validate a train-only Hub package and delegate transport to the official HF CLI.
use crate::fingerprint::sha256_file;
use crate::options::{Config, Publish};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

const MANIFEST: &str = "manifest.json";
const FILES: [&str; 7] = [
    "README.md",
    "LICENSE",
    "schema.json",
    "evidence.schema.json",
    "data/train.jsonl.gz",
    "data/exercise-train.jsonl.gz",
    "data/evidence-train.jsonl.gz",
];

#[derive(Deserialize)]
struct Manifest {
    format_version: u32,
    release: String,
    license: Option<String>,
    train_rows: usize,
    test_rows: usize,
    test_cases: usize,
    sha256: BTreeMap<String, String>,
}

fn named_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 96
        && part.as_bytes()[0].is_ascii_alphanumeric()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn repo_id(id: &str) -> Result<&str> {
    ensure!(
        id.split_once('/')
            .is_some_and(|(owner, dataset)| named_part(owner) && named_part(dataset)),
        "HF_DATASET_REPO must be a Hugging Face owner/dataset name"
    );
    Ok(id)
}

fn copy_regular(source: &Path, target: &Path) -> Result<()> {
    ensure!(
        source.symlink_metadata()?.file_type().is_file(),
        "expected regular file at {}",
        source.display()
    );
    fs::copy(source, target)?;
    Ok(())
}

fn stage(source: &Path, version: &str) -> Result<TempDir> {
    ensure!(
        source.symlink_metadata()?.is_dir(),
        "expected a local hub package"
    );
    let staged = tempfile::tempdir()?;
    let root = staged.path();
    copy_regular(&source.join(MANIFEST), &root.join(MANIFEST))?;
    let manifest: Manifest = serde_json::from_reader(File::open(root.join(MANIFEST))?)?;
    ensure!(
        manifest
            .license
            .as_deref()
            .is_some_and(crate::hub::License::is_attribution_license),
        "this is a draft; approve an attribution-bearing dataset license and build a new release"
    );
    ensure!(
        manifest.format_version == crate::hub::FORMAT_VERSION && manifest.release == version,
        "package version mismatch; rebuild the Hub package with the current CLI"
    );
    ensure!(
        manifest.train_rows > 0 && manifest.test_rows == 0 && manifest.test_cases == 0,
        "publish requires training rows and a private holdout"
    );
    ensure!(
        manifest.sha256.len() == FILES.len(),
        "unexpected files in the release manifest"
    );
    ensure!(
        source.join("data").symlink_metadata()?.is_dir(),
        "expected local Hub data directory"
    );
    fs::create_dir(root.join("data"))?;
    for name in FILES {
        let expected = manifest
            .sha256
            .get(name)
            .with_context(|| format!("missing hash for {name}"))?;
        let path = root.join(name);
        copy_regular(&source.join(name), &path).with_context(|| format!("stage {name}"))?;
        ensure!(
            sha256_file(&path)? == *expected,
            "checksum mismatch for {name}"
        );
    }
    Ok(staged)
}

pub fn publish(config: &Config, args: Publish) -> Result<()> {
    crate::hub::validate_release(&args.version)?;
    let series = config.release_series(args.directory);
    let lease = File::open(&series).context("open the local release series")?;
    lease
        .try_lock()
        .context("another release or upload is using this directory")?;
    let release = series.join(&args.version);
    crate::exercise::verify_release(&crate::release::exercise_holdout(&release)?)
        .context("verify publication benchmark")?;
    let source = release.join("hub");
    let staged =
        stage(&source, &args.version).with_context(|| format!("validate {}", source.display()))?;
    if args.dry_run {
        eprintln!(
            "READY  {} verified files prepared for upload",
            FILES.len() + 1
        );
        return Ok(());
    }

    let target = config
        .value("HF_DATASET_REPO")
        .context("set HF_DATASET_REPO in .env")?;
    let target = repo_id(&target)?;
    let token = config
        .value("HF_TOKEN")
        .filter(|value| !value.is_empty())
        .context("set the dataset-scoped HF_TOKEN in .env or the process environment")?;
    let status = upload_command(target, staged.path(), &args.version)
        .env("HF_TOKEN", token)
        .status()
        .context("start the official Hugging Face CLI (hf); install it to publish")?;
    ensure!(
        status.success(),
        "Hugging Face upload failed with {status}; retry the same release"
    );
    Ok(())
}

fn upload_command(target: &str, path: &Path, version: &str) -> Command {
    let mut command = Command::new("hf");
    command
        .args(["upload", target])
        .arg(path)
        .args([
            ".",
            "--repo-type",
            "dataset",
            "--revision",
            "main",
            "--private",
            "--commit-message",
        ])
        .arg(format!("ContainmentLab {version}"))
        .env("HF_ENDPOINT", "https://huggingface.co")
        .env_remove("HF_HUB_DISABLE_IMPLICIT_TOKEN");
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn upload_stages_only_licensed_checked_training_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("data"))?;
        let mut hashes = BTreeMap::new();
        for name in FILES {
            let path = root.join(name);
            fs::write(&path, "test fixture")?;
            hashes.insert(name, sha256_file(&path)?);
        }
        fs::write(root.join(".env"), "never copied")?;
        let mut manifest = json!({
            "format_version": crate::hub::FORMAT_VERSION,
            "release": "v1",
            "license": null,
            "train_rows": 1,
            "test_rows": 0,
            "test_cases": 0,
            "sha256": hashes
        });
        let path = root.join(MANIFEST);
        fs::write(&path, manifest.to_string())?;
        assert!(stage(root, "v1").is_err());
        manifest["license"] = json!("cc-by-4.0");
        fs::write(&path, manifest.to_string())?;
        let staged = stage(root, "v1")?;
        assert!(!staged.path().join(".env").exists());
        assert!(staged.path().join("data/train.jsonl.gz").is_file());
        assert!(stage(root, "v2").is_err());
        manifest["test_rows"] = json!(1);
        fs::write(&path, manifest.to_string())?;
        assert!(stage(root, "v1").is_err());
        manifest["test_rows"] = json!(0);
        fs::write(&path, manifest.to_string())?;
        fs::write(root.join("README.md"), "changed after packaging")?;
        assert!(stage(root, "v1").is_err());
        Ok(())
    }

    #[test]
    fn upload_uses_dataset_main_and_keeps_tokens_out_of_arguments() -> Result<()> {
        assert!(repo_id("owner/ir-data").is_ok());
        assert!(repo_id("../another").is_err());
        assert!(repo_id("owner/sub/another").is_err());
        let command = upload_command("owner/ir-data", Path::new("staged"), "v1");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "upload",
                "owner/ir-data",
                "staged",
                ".",
                "--repo-type",
                "dataset",
                "--revision",
                "main",
                "--private",
                "--commit-message",
                "ContainmentLab v1"
            ]
        );
        assert!(!command.get_envs().any(|(key, _)| key == "HF_TOKEN"));
        Ok(())
    }
}
