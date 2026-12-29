// SPDX-License-Identifier: MIT

//! A private package binds its release directory at build time. The runtime
//! selector may name a child, but cannot choose its own trust boundary.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) struct Release {
    pub root: String,
    pub manifest: Value,
    pub bytes: Vec<u8>,
}

pub(super) fn admitted(session: &Value) -> Result<Release> {
    let (profile, policy) = super::profile_policy().context("unsupported main profile")?;
    verify(
        std::env::var("CUA_MAIN_RELEASE")?,
        option_env!("CUA_KWIN_RELEASE_DIRECTORY_SHA256"),
        session,
        profile,
        policy,
    )
}

/// Re-check the immutable connector's selection before each admitted call,
/// including each step inside a native batch. A driver being health-checked
/// for a future selection has no generation and cannot inherit an old grant.
pub(super) fn check_selection(root: &str, session: &[u8]) -> Result<()> {
    let Some(generation) = std::env::var_os("CUA_MAIN_DRIVER_GENERATION").filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let generation = generation.to_str().context("Invalid driver generation")?;
    let manifest = std::env::var("CUA_MAIN_DRIVER_MANIFEST")?;
    let directory = Path::new(root);
    let id = directory
        .file_name()
        .and_then(|s| s.to_str())
        .context("Missing release id")?;
    let prefix = directory
        .parent()
        .and_then(Path::parent)
        .context("Missing installation")?;
    let path = prefix.join(format!("driver-selection-{id}.json"));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == 0o600
            && meta.len() <= 16384,
        "Unsafe driver selection"
    );
    let selected: Value = serde_json::from_reader(file.take(16385))?;
    ensure!(
        selected["schema"] == "cua-main-driver-selection/1"
            && selected["manifest"] == manifest
            && selected["generation"] == generation
            && selected["session_sha256"] == format!("{:x}", Sha256::digest(session)),
        "Driver selection changed; reconnect and observe before continuing"
    );
    Ok(())
}

fn verify(
    root: String,
    pinned: Option<&str>,
    session: &Value,
    profile: &str,
    policy: &str,
) -> Result<Release> {
    let directory = Path::new(&root);
    let parent = directory.parent().context("missing release directory")?;
    let expected = pinned.context("this build has no private release directory")?;
    ensure!(
        directory.is_absolute()
            && expected
                == format!(
                    "{:x}",
                    Sha256::digest(parent.as_os_str().as_encoded_bytes())
                )
            && fs::canonicalize(directory)?.as_os_str() == directory.as_os_str(),
        "unsafe main release"
    );
    let uid = unsafe { libc::geteuid() };
    let dir = fs::symlink_metadata(directory)?;
    ensure!(
        uid != 0 && dir.is_dir() && dir.uid() == uid && dir.mode() & 0o222 == 0,
        "unsealed release directory"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join("manifest.json"))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o222 == 0,
        "unsafe release manifest"
    );
    let mut bytes = Vec::new();
    const LIMIT: u64 = 8 * 1024 * 1024;
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        meta.len() <= LIMIT
            && bytes.len() as u64 == meta.len()
            && session["profile"] == profile
            && session["input_policy"] == policy
            && session["release_sha256"] == format!("{:x}", Sha256::digest(&bytes)),
        "main release changed"
    );
    let manifest: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        manifest["root"] == root
            && manifest["profile"] == profile
            && manifest["input_policy"] == policy,
        "main release policy mismatch"
    );
    Ok(Release {
        root,
        manifest,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn only_a_sealed_direct_child_of_the_reviewed_directory_is_eligible() {
        let store = tempfile::tempdir().unwrap();
        let parent = store.path().canonicalize().unwrap();
        let pin = format!(
            "{:x}",
            Sha256::digest(parent.as_os_str().as_encoded_bytes())
        );
        let dir = parent.join("private");
        let alias = parent.join("alias");
        let root = dir.to_str().unwrap();
        let path = dir.join("manifest.json");
        let profile = "main-input-v1";
        let policy = "task-controlled";
        let data = json!({"root":root,"profile":profile,"input_policy":policy}).to_string();
        let session = json!({
            "profile": profile,
            "input_policy": policy,
            "release_sha256":format!("{:x}",Sha256::digest(data.as_bytes()))
        });
        let verify_path =
            |s: &str, pin: Option<&str>| verify(s.to_owned(), pin, &session, profile, policy);
        fs::create_dir(&dir).unwrap();
        symlink(&dir, &alias).unwrap();
        fs::write(&path, &data).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(verify_path(root, Some(&pin)).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(
            verify_path(root, Some(&pin)).unwrap().bytes,
            data.as_bytes()
        );
        assert!(verify_path(root, None).is_err());
        assert!(verify_path(root, Some(&"0".repeat(64))).is_err());
        assert!(verify_path(alias.to_str().unwrap(), Some(&pin)).is_err());
        assert!(verify_path(&format!("{root}/"), Some(&pin)).is_err());
        assert!(verify_path(&format!("{root}/../private"), Some(&pin)).is_err());
        assert!(verify(root.into(), Some(&pin), &session, "main-v1", policy).is_err());
        assert!(verify(root.into(), Some(&pin), &session, profile, "other").is_err());
        assert!(verify(root.into(), Some(&pin), &json!({}), profile, policy).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_path(root, Some(&pin)).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
