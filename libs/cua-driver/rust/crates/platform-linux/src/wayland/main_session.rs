// SPDX-License-Identifier: MIT

//! Explicit main-session policies. The connector additionally
//! attests logind, bus ownership, mapped images and the daemon listener.
use serde_json::Value;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

mod release;
mod systemd_session;

pub(super) fn attestation_timeout() -> std::time::Duration {
    // The first systemd check also fingerprints the pinned launcher image.
    std::time::Duration::from_secs(if systemd_session::requested() { 24 } else { 3 })
}

pub(crate) async fn effect_connection() -> anyhow::Result<zbus::Connection> {
    if systemd_session::requested() {
        anyhow::ensure!(selected(), "normal Plasma Cua session unavailable");
        let runtime = format!("/run/user/{}", unsafe { libc::geteuid() });
        systemd_session::effect_connection(Path::new(&runtime)).await
    } else {
        Ok(zbus::Connection::session().await?)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ImageIdentity {
    device: u64,
    inode: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl ImageIdentity {
    fn read(meta: &std::fs::Metadata) -> anyhow::Result<Self> {
        anyhow::ensure!(meta.is_file(), "expected a regular image file");
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            links: meta.nlink(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }

    // A second write with a restored mtime may share the first write's
    // ctime tick. Only reuse an older, sealed image in this process.
    fn cacheable(self, uid: u32, now: u64) -> bool {
        uid != 0
            && self.mode & 0o022 == 0
            && (self.uid == 0 || (self.uid == uid && self.mode & 0o200 == 0))
            && self.changed.0 > 0
            && self.changed.0 as u64 + 2 < now
    }
}

/// A process-local digest cache, keyed by the current Linux file identity.
/// The caller still compares every digest against the admitted manifest.
fn image_digest(path: &str, metadata: &std::fs::Metadata) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::{Mutex, OnceLock};

    type Digests = HashMap<String, (ImageIdentity, String)>;
    static CACHE: OnceLock<Mutex<Digests>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let observed = ImageIdentity::read(metadata)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let reuse = observed.cacheable(unsafe { libc::geteuid() }, now);
    {
        let mut entries = cache
            .lock()
            .map_err(|_| anyhow::anyhow!("image digest cache unavailable"))?;
        if let Some((identity, digest)) = entries.get(path) {
            if reuse && *identity == observed {
                return Ok(digest.clone());
            }
        }
        entries.remove(path);
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    anyhow::ensure!(
        ImageIdentity::read(&file.metadata()?)? == observed,
        "image changed before hashing"
    );
    let mut hash = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    anyhow::ensure!(
        ImageIdentity::read(&file.metadata()?)? == observed,
        "image changed while hashing"
    );
    anyhow::ensure!(
        ImageIdentity::read(&std::fs::symlink_metadata(path)?)? == observed,
        "image path changed while hashing"
    );
    let digest = format!("{:x}", hash.finalize());
    if reuse {
        cache
            .lock()
            .map_err(|_| anyhow::anyhow!("image digest cache unavailable"))?
            .insert(path.to_owned(), (observed, digest.clone()));
    }
    Ok(digest)
}

#[test]
fn cache_skips_mutable_recent_and_future_images() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut identity = ImageIdentity::read(&file.as_file().metadata().unwrap()).unwrap();
    identity.changed = (100, 0);
    identity.mode = 0o555;
    identity.uid = 1001;
    for time in [0, 99, 100, 102] {
        assert!(!identity.cacheable(1001, time));
    }
    assert!(identity.cacheable(1001, 103));
    assert!(!identity.cacheable(1002, 103));
    assert!(!identity.cacheable(0, 103));
    for mode in [0o755, 0o575, 0o557] {
        identity.mode = mode;
        assert!(!identity.cacheable(1001, 103));
    }
    identity.uid = 0;
    assert!(!identity.cacheable(1001, 103));
    identity.mode = 0o755;
    assert!(identity.cacheable(1001, 103));
}

pub(super) fn profile_policy() -> Option<(&'static str, &'static str)> {
    match std::env::var("CUA_KWIN_SESSION_PROFILE").as_deref() {
        Ok("main-v1") => Some(("main-v1", "observation-only")),
        Ok("main-input-v1") => Some(("main-input-v1", "task-controlled")),
        _ => None,
    }
}
fn lease_name() -> Option<&'static str> {
    Some(if profile_policy()?.0 == "main-input-v1" {
        "cua-main-input"
    } else {
        "cua-main"
    })
}
pub fn selected() -> bool {
    verify().unwrap_or(false)
}
fn verify() -> Option<bool> {
    let (profile, policy) = profile_policy()?;
    let lease = lease_name()?;
    if std::env::var_os("CUA_KWIN_MVP_NESTED").is_some() {
        return None;
    }
    let uid = unsafe { libc::geteuid() };
    let runtime = format!("/run/user/{uid}");
    let desktop_bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok()?;
    let systemd = systemd_session::requested();
    let transport_ok = if systemd {
        uid > 0
            && profile == "main-input-v1"
            && desktop_bus == format!("unix:path={runtime}/bus")
            && std::env::var("CUA_SYSTEMD_CONTROL_BUS").ok()?
                == systemd_session::control_address(Path::new(&runtime))
    } else {
        desktop_bus == format!("unix:path={runtime}/{lease}/bus")
    };
    if std::env::var("XDG_RUNTIME_DIR").ok()? != runtime
        || std::env::var("XDG_SESSION_TYPE").ok()? != "wayland"
        || std::env::var("XDG_SEAT").ok()? != "seat0"
        || !transport_ok
    {
        return None;
    }
    let file = format!("{runtime}/{lease}/session.json");
    let meta = std::fs::symlink_metadata(&file).ok()?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.nlink() != 1
        || meta.mode() & 0o777 != 0o600
        || meta.len() > 16384
    {
        return None;
    }
    if std::fs::canonicalize(&file).ok()?.as_path() != Path::new(&file) {
        return None;
    }
    let s: Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let session = std::env::var("XDG_SESSION_ID").ok()?;
    let display = std::env::var("WAYLAND_DISPLAY").ok()?;
    if !display.starts_with("wayland-")
        || !display[8..].chars().all(|c| c.is_ascii_digit())
        || display.len() == 8
    {
        return None;
    }
    Some(
        s["schema"] == "cua-main-session/1"
            && s["profile"] == profile
            && s["phase"] == "ready"
            && s["uid"].as_u64()? == u64::from(uid)
            && s["boot"] == boot.trim()
            && s["login_session"] == session
            && s["seat"] == "seat0"
            && s["runtime"] == runtime
            && s["wayland_display"] == display
            && s["input_policy"] == policy
            && if systemd {
                s["topology"] == "plasma-systemd-v1"
                    && s["bus_address"] == systemd_session::control_address(Path::new(&runtime))
            } else {
                s.get("topology").is_none()
            },
    )
}

/// Main is a distinct admission path. In particular, the Plasma wrapper passes
/// its listening Wayland fd to KWin; accepting that exact parent is different
/// from relaxing the disposable compositor's strict SO_PEERCRED PID check.
pub(super) async fn selected_runtime(
) -> anyhow::Result<(zbus::Connection, std::path::PathBuf, String)> {
    use anyhow::{ensure, Context};
    use std::os::unix::fs::FileTypeExt;
    use zbus::zvariant::OwnedObjectPath;
    ensure!(selected(), "explicit ready main session required");
    let uid = unsafe { libc::geteuid() };
    let runtime = std::path::PathBuf::from(format!("/run/user/{uid}"));
    let receipt_file = runtime.join(format!(
        "{}/session.json",
        lease_name().context("unknown main lease")?
    ));
    let receipt_bytes = std::fs::read(&receipt_file)?;
    let session: Value = serde_json::from_slice(&receipt_bytes)?;
    let release::Release {
        root,
        manifest,
        bytes: manifest_bytes,
    } = release::admitted(&session)?;
    let field = |value: &Value, key: &str| -> anyhow::Result<String> {
        Ok(value[key]
            .as_str()
            .context(format!("missing {key}"))?
            .to_owned())
    };
    let compositor = session["compositor"]
        .as_u64()
        .context("missing compositor")? as u32;
    let driver = session["driver"]
        .as_u64()
        .context("missing original driver")? as u32;
    let compositor_birth = field(&session, "compositor_birth")?;
    let driver_birth = field(&session, "driver_birth")?;
    let process = |pid: u32,
                   expected_image: &str,
                   expected_birth: Option<&str>|
     -> anyhow::Result<(String, u32)> {
        ensure!(
            pid > 1 && std::fs::metadata(format!("/proc/{pid}"))?.uid() == uid,
            "foreign main process"
        );
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (_, tail) = stat.rsplit_once(") ").context("invalid process stat")?;
        let fields: Vec<_> = tail.split_whitespace().collect();
        ensure!(
            fields.len() > 19 && !matches!(fields[0], "Z" | "X"),
            "dead main process"
        );
        if let Some(expected) = expected_birth {
            ensure!(fields[19] == expected, "main process birth changed");
        }
        ensure!(
            std::fs::read_link(format!("/proc/{pid}/exe"))?.as_path() == Path::new(expected_image),
            "main process image changed"
        );
        let metadata = std::fs::symlink_metadata(expected_image)?;
        ensure!(
            expected_image.starts_with(&format!("{root}/"))
                && std::fs::canonicalize(expected_image)?.as_path() == Path::new(expected_image)
                && metadata.is_file()
                && metadata.uid() == uid
                && metadata.nlink() == 1
                && metadata.mode() & 0o222 == 0,
            "unsafe main image"
        );
        let hash = image_digest(expected_image, &metadata)?;
        ensure!(
            manifest["images"].as_array().is_some_and(|images| images
                .iter()
                .any(|image| image["path"] == expected_image && image["sha256"] == hash)),
            "unmanifested main image"
        );
        Ok((fields[19].to_owned(), fields[1].parse()?))
    };
    let compositor_image = field(&manifest, "compositor")?;
    let driver_image = field(&manifest, "driver")?;
    let (_, parent) = process(compositor, &compositor_image, Some(&compositor_birth))?;
    process(driver, &driver_image, Some(&driver_birth))?;
    let systemd = systemd_session::requested();
    let desktop_address = std::env::var("DBUS_SESSION_BUS_ADDRESS")?;
    ensure!(
        systemd || session["bus_address"] == desktop_address,
        "main bus mismatch"
    );
    let desktop = zbus::Connection::session().await?;
    let conn = if systemd {
        effect_connection().await?
    } else {
        desktop.clone()
    };
    let bus = zbus::Proxy::new(
        &desktop,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let bus_pid: u32 = bus
        .call("GetConnectionUnixProcessID", &("org.kde.KWin",))
        .await?;
    ensure!(
        bus_pid == compositor,
        "main bus belongs to another compositor"
    );
    let wrapper: u32 = bus
        .call("GetConnectionUnixProcessID", &("org.kde.KWinWrapper",))
        .await?;
    ensure!(parent == wrapper, "main wrapper is not compositor parent");
    let wrapper_image = format!("{root}/bin/kwin_wayland_wrapper");
    let (wrapper_birth, _) = process(wrapper, &wrapper_image, None)?;
    let system = if systemd {
        systemd_session::system_bus().await?
    } else {
        zbus::Connection::system().await?
    };
    let sid = field(&session, "login_session")?;
    let owner = if systemd {
        systemd_session::verify(
            &runtime,
            &root,
            &manifest_bytes,
            &session,
            &desktop,
            &system,
            &conn,
            wrapper,
            &wrapper_birth,
            compositor,
            &compositor_birth,
        )
        .await?
    } else {
        compositor
    };
    let p = super::kwin_mvp::proxy(&conn).await?;
    super::kwin_mvp::state(&p).await?;
    let manager = zbus::Proxy::new(
        &system,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let login: OwnedObjectPath = manager.call("GetSession", &(sid.as_str(),)).await?;
    let actual: OwnedObjectPath = manager.call("GetSessionByPID", &(owner,)).await?;
    ensure!(
        login == actual,
        "main login publisher belongs to another login"
    );
    let logind = zbus::Proxy::new(
        &system,
        "org.freedesktop.login1",
        login,
        "org.freedesktop.login1.Session",
    )
    .await?;
    let seat: (String, OwnedObjectPath) = logind.get_property("Seat").await?;
    let user: (u32, OwnedObjectPath) = logind.get_property("User").await?;
    ensure!(
        seat.0 == "seat0"
            && user.0 == uid
            && logind.get_property::<String>("Id").await? == sid
            && logind.get_property::<String>("Type").await? == "wayland"
            && logind.get_property::<String>("Class").await? == "user"
            && logind.get_property::<bool>("Active").await?
            && !logind.get_property::<bool>("Remote").await?
            && !logind.get_property::<bool>("LockedHint").await?,
        "main login inactive, locked or foreign"
    );
    let display = field(&session, "wayland_display")?;
    let socket = runtime.join(&display);
    let metadata = std::fs::symlink_metadata(&socket)?;
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == uid,
        "unsafe main display socket"
    );
    let net = std::fs::read_to_string("/proc/net/unix")?;
    let rows: Vec<Vec<&str>> = net
        .lines()
        .map(|line| line.split_whitespace().collect())
        .filter(|row: &Vec<&str>| {
            row.len() == 8
                && row[7] == socket.to_string_lossy()
                && row[3] == "00010000"
                && row[4] == "0001"
                && row[5] == "01"
        })
        .collect();
    ensure!(rows.len() == 1, "main display listener not unique");
    let inode = format!("socket:[{}]", rows[0][6]);
    ensure!(
        std::fs::read_dir(format!("/proc/{compositor}/fd"))?
            .filter_map(Result::ok)
            .any(|fd| std::fs::read_link(fd.path())
                .is_ok_and(|link| link.as_os_str() == std::ffi::OsStr::new(&inode))),
        "main compositor does not own display listener"
    );
    use std::os::fd::AsRawFd;
    let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    stream.connect_timeout(
        &socket2::SockAddr::unix(&socket)?,
        std::time::Duration::from_secs(1),
    )?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut peer as *mut _ as *mut _,
            &mut size,
        )
    };
    ensure!(
        status == 0
            && peer.uid == uid
            && (peer.pid == compositor as i32 || peer.pid == wrapper as i32),
        "main display peer not compositor or exact wrapper"
    );
    process(compositor, &compositor_image, Some(&compositor_birth))?;
    process(wrapper, &wrapper_image, Some(&wrapper_birth))?;
    process(driver, &driver_image, Some(&driver_birth))?;
    ensure!(
        selected() && std::fs::read(receipt_file)? == receipt_bytes,
        "main session changed during observation"
    );
    release::check_selection(&root, &receipt_bytes)?;
    Ok((conn, runtime, desktop_address))
}

pub(super) fn kwrite_launch_path(runtime: &Path) -> anyhow::Result<&'static str> {
    const APP: &str = "/usr/bin/kwrite";
    anyhow::ensure!(
        profile_policy() == Some(("main-input-v1", "task-controlled")) && selected(),
        "active main input session required"
    );
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(runtime.join("cua-main-input/session.json"))?)?;
    let manifest = release::admitted(&receipt)?.manifest;
    anyhow::ensure!(
        manifest["app_launch_policy"] == serde_json::json!({"version":1,"kwrite":APP}),
        "KWrite is not enabled by this release"
    );
    let metadata = std::fs::symlink_metadata(APP)?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && std::fs::canonicalize(APP)? == Path::new(APP),
        "unsafe KWrite executable"
    );
    anyhow::ensure!(
        manifest["host_runtime_files"][APP] == image_digest(APP, &metadata)?,
        "KWrite executable differs from the reviewed release"
    );
    Ok(APP)
}

pub fn capture_helper() -> anyhow::Result<std::path::PathBuf> {
    anyhow::ensure!(selected(), "main session selector unavailable");
    let lease = lease_name().ok_or_else(|| anyhow::anyhow!("unknown main lease"))?;
    let uid = unsafe { libc::geteuid() };
    let receipt = std::fs::read(format!("/run/user/{uid}/{lease}/session.json"))?;
    let release::Release { root, manifest, .. } =
        release::admitted(&serde_json::from_slice(&receipt)?)?;
    let path = manifest["capture"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("unmanifested capture helper"))?;
    anyhow::ensure!(
        path.starts_with(&format!("{root}/"))
            && std::fs::canonicalize(path)?.as_path() == Path::new(path),
        "capture helper escaped release"
    );
    let meta = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.nlink() == 1
            && meta.mode() & 0o222 == 0,
        "unsafe capture image"
    );
    let digest = image_digest(path, &meta)?;
    anyhow::ensure!(
        manifest["images"].as_array().is_some_and(|images| images
            .iter()
            .any(|image| image["path"] == path && image["sha256"] == digest)),
        "capture image mismatch"
    );
    Ok(path.into())
}
