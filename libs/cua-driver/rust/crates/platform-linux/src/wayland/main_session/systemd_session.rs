// SPDX-License-Identifier: MIT

//! Binding of the opted-in Plasma login to the user manager and private bus.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use zbus::{zvariant::OwnedObjectPath, Connection, Proxy};

mod membership;

const LEASE: &str = "cua-systemd-login";
const SYSTEM_SOCKET: &str = "/run/dbus/system_bus_socket";
const SERVICES: &str = "org.freedesktop.systemd1";
const UNIT: &str = "plasma-kwin_wayland.service";
const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/plasma_2dkwin_5fwayland_2eservice";

pub(super) fn requested() -> bool {
    std::env::var_os("CUA_SYSTEMD_CONTROL_BUS").is_some()
}

pub(super) fn control_address(runtime: &Path) -> String {
    format!(
        "unix:path={}",
        runtime.join(LEASE).join("control.bus").display()
    )
}

fn owned_bytes(path: &Path, uid: u32, mode: u32, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == uid
            && meta.mode() & 0o777 == mode
            && meta.len() <= limit
            && fs::canonicalize(path)? == path,
        "unsafe file {}",
        path.display()
    );
    Ok(fs::read(path)?)
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn lease(runtime: &Path) -> Result<PathBuf> {
    let lease = runtime.join(LEASE);
    for path in [runtime, lease.as_path()] {
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            meta.is_dir()
                && meta.uid() == uid()
                && meta.mode() & 0o777 == 0o700
                && fs::canonicalize(path)? == path,
            "unsafe Plasma runtime directory"
        );
    }
    Ok(lease)
}

fn pid(value: &Value) -> Result<u32> {
    value
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p > 1)
        .context("invalid Plasma process ID")
}

fn process(id: u32, birth: Option<&str>) -> Result<u32> {
    let root = format!("/proc/{id}");
    ensure!(
        id > 1 && fs::metadata(&root)?.uid() == uid(),
        "foreign Plasma process"
    );
    let stat = fs::read_to_string(format!("{root}/stat"))?;
    let (_, tail) = stat
        .rsplit_once(") ")
        .context("invalid Plasma process stat")?;
    let fields: Vec<_> = tail.split_whitespace().collect();
    ensure!(
        fields.len() > 19
            && !matches!(fields[0], "Z" | "X")
            && birth.is_none_or(|start| start == fields[19]),
        "Plasma process lifetime changed"
    );
    Ok(fields[1].parse()?)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn checked_control(lease: &Path, activation: &Value) -> Result<()> {
    let control = &activation["control"];
    let daemon = pid(&control["pid"])?;
    ensure!(
        process(
            daemon,
            Some(control["birth"].as_str().context("missing bus birth")?)
        )? == pid(&activation["publisher"])?,
        "private bus publisher changed"
    );
    ensure!(
        fs::read_link(format!("/proc/{daemon}/exe"))? == Path::new("/usr/bin/dbus-daemon"),
        "private bus executable changed"
    );
    let socket = lease.join("control.bus");
    let meta = fs::symlink_metadata(&socket)?;
    ensure!(
        meta.file_type().is_socket() && meta.uid() == uid() && meta.nlink() == 1,
        "unsafe private bus socket"
    );
    let inode = control["listener"]
        .as_str()
        .context("missing private bus inode")?;
    let net = fs::read_to_string("/proc/net/unix")?;
    let mut listeners = net
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|row| {
            row.len() == 8
                && row[7] == socket.to_string_lossy()
                && row[3] == "00010000"
                && row[4] == "0001"
                && row[5] == "01"
        });
    ensure!(
        listeners.next().is_some_and(|row| row[6] == inode) && listeners.next().is_none(),
        "private bus listener changed"
    );
    let descriptor = PathBuf::from(format!("socket:[{inode}]"));
    ensure!(
        fs::read_dir(format!("/proc/{daemon}/fd"))?
            .filter_map(|fd| fd.ok())
            .any(|fd| fs::read_link(fd.path()).is_ok_and(|target| target == descriptor)),
        "private bus listener is not owned by the daemon"
    );
    Ok(())
}

pub(super) async fn effect_connection(runtime: &Path) -> Result<Connection> {
    let lease = lease(runtime)?;
    let activation_bytes = owned_bytes(&lease.join("activation.json"), uid(), 0o600, 16384)?;
    let activation = serde_json::from_slice(&activation_bytes)?;
    checked_control(&lease, &activation)?;
    let observation: Value = serde_json::from_slice(&owned_bytes(
        &lease.join("service.json"),
        uid(),
        0o600,
        16384,
    )?)?;
    ensure!(
        observation["schema"] == "cua-systemd-service-observation/1"
            && observation["activationSha256"] == digest(&activation_bytes),
        "private effect proof changed"
    );
    let compositor = &observation["service"]["compositor"];
    let compositor_pid = pid(&compositor["pid"])?;
    process(
        compositor_pid,
        Some(
            compositor["birth"]
                .as_str()
                .context("missing compositor birth")?,
        ),
    )?;
    let address = control_address(runtime);
    let connection = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    let effect_pid: u32 = broker(&connection)
        .await?
        .call("GetConnectionUnixProcessID", &("org.cua.KWinMvp",))
        .await?;
    ensure!(effect_pid == compositor_pid, "private effect owner changed");
    Ok(connection)
}

pub(super) async fn system_bus() -> Result<Connection> {
    let meta = fs::symlink_metadata(SYSTEM_SOCKET)?;
    ensure!(
        meta.file_type().is_socket() && meta.uid() == 0,
        "unsafe system bus socket"
    );
    Ok(
        zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")?
            .build()
            .await?,
    )
}

async fn broker(connection: &Connection) -> Result<Proxy<'_>> {
    Ok(Proxy::new(
        connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify(
    runtime: &Path,
    release: &str,
    manifest: &[u8],
    receipt: &Value,
    desktop: &Connection,
    system: &Connection,
    control: &Connection,
    wrapper: u32,
    wrapper_birth: &str,
    compositor: u32,
    compositor_birth: &str,
) -> Result<u32> {
    let uid = uid();
    let lease = lease(runtime)?;
    let permit_path = PathBuf::from(std::env::var("CUA_SYSTEMD_PERMIT")?);
    ensure!(
        permit_path.starts_with("/etc/"),
        "invalid Plasma permit location"
    );
    let permit_bytes = owned_bytes(&permit_path, 0, 0o644, 16384)?;
    let permit: Value = serde_json::from_slice(&permit_bytes)?;
    ensure!(
        permit["schema"] == "cua-systemd-compositor/1"
            && permit["release"] == release
            && permit["manifest_sha256"] == digest(manifest),
        "root Plasma permit does not match this release"
    );

    let activation_path = lease.join("activation.json");
    let observation_path = lease.join("service.json");
    let activation_bytes = owned_bytes(&activation_path, uid, 0o600, 16384)?;
    let observation_bytes = owned_bytes(&observation_path, uid, 0o600, 16384)?;
    let activation: Value = serde_json::from_slice(&activation_bytes)?;
    let observation: Value = serde_json::from_slice(&observation_bytes)?;
    ensure!(
        activation["schema"] == "cua-systemd-activation/1"
            && activation["boot"] == receipt["boot"]
            && activation["session"] == receipt["login_session"]
            && activation["permitSha256"] == digest(&permit_bytes)
            && observation["schema"] == "cua-systemd-service-observation/1"
            && observation["activationSha256"] == digest(&activation_bytes),
        "Plasma activation changed"
    );
    let publisher = pid(&activation["publisher"])?;
    let publisher_birth = activation["publisherBirth"]
        .as_str()
        .context("missing login publisher birth")?;
    process(publisher, Some(publisher_birth))?;
    let command = fs::read(format!("/proc/{publisher}/cmdline"))?;
    let args: Vec<_> = command.split(|v| *v == 0).collect();
    ensure!(
        args.len() == 5
            && args[2] == b"launch"
            && args[3] == permit_path.as_os_str().as_encoded_bytes()
            && args[4].is_empty(),
        "wrong Plasma publisher command"
    );
    let interpreter = std::str::from_utf8(args[0])?;
    let script = Path::new(std::str::from_utf8(args[1])?);
    ensure!(
        script.starts_with("/etc/")
            && Path::new(interpreter).starts_with("/etc/")
            && fs::read_link(format!("/proc/{publisher}/exe"))? == Path::new(interpreter)
            && permit["launcher_sha256"] == digest(&owned_bytes(script, 0, 0o644, 1024 * 1024)?)
            && permit["interpreter_sha256"]
                == super::image_digest(interpreter, &fs::symlink_metadata(interpreter)?)?,
        "Plasma publisher image changed"
    );
    checked_control(&lease, &activation)?;
    let effect_owner: u32 = broker(control)
        .await?
        .call("GetConnectionUnixProcessID", &("org.cua.KWinMvp",))
        .await?;
    let public_effect: bool = broker(desktop)
        .await?
        .call("NameHasOwner", &("org.cua.KWinMvp",))
        .await?;
    ensure!(
        effect_owner == compositor && !public_effect,
        "effect must belong to the private bus"
    );
    let main_system = broker(system).await?;
    let manager_pid: u32 = main_system
        .call("GetConnectionUnixProcessID", &(SERVICES,))
        .await?;
    let manager_uid: u32 = main_system
        .call("GetConnectionUnixUser", &(SERVICES,))
        .await?;
    ensure!(
        manager_pid == 1 && manager_uid == 0,
        "unexpected system manager"
    );
    let registration = format!("/org/freedesktop/systemd1/unit/user_40{uid}_2eservice");
    let user = Proxy::new(
        system,
        SERVICES,
        registration,
        "org.freedesktop.systemd1.Service",
    )
    .await?;
    let user_pid: u32 = user.get_property("MainPID").await?;
    ensure!(
        user_pid > 1
            && process(wrapper, Some(wrapper_birth))? == user_pid
            && process(compositor, Some(compositor_birth))? == wrapper,
        "wrong wrapper ancestry"
    );
    let scoped_manager: u32 = broker(desktop)
        .await?
        .call("GetConnectionUnixProcessID", &(SERVICES,))
        .await?;
    ensure!(scoped_manager == user_pid, "wrong user manager");
    let unit = Proxy::new(
        desktop,
        SERVICES,
        UNIT_PATH,
        "org.freedesktop.systemd1.Unit",
    )
    .await?;
    let service = Proxy::new(
        desktop,
        SERVICES,
        UNIT_PATH,
        "org.freedesktop.systemd1.Service",
    )
    .await?;
    let invocation: Vec<u8> = unit.get_property("InvocationID").await?;
    let live_wrapper: u32 = service.get_property("MainPID").await?;
    let group: String = service.get_property("ControlGroup").await?;
    let active: String = unit.get_property("ActiveState").await?;
    let observed = &observation["service"];
    let invocation_hex: String = invocation.iter().map(|v| format!("{v:02x}")).collect();
    ensure!(
        invocation.len() == 16
            && observed["invocation"] == invocation_hex
            && observed["unit"] == UNIT
            && observed["unitPath"] == UNIT_PATH
            && observed["wrapper"]["pid"] == wrapper
            && observed["wrapper"]["birth"] == wrapper_birth
            && observed["compositor"]["pid"] == compositor
            && observed["compositor"]["birth"] == compositor_birth
            && live_wrapper == wrapper
            && active == "active"
            && group.ends_with(&format!("/{UNIT}")),
        "Plasma compositor invocation changed"
    );
    let manager = Proxy::new(
        desktop,
        SERVICES,
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?;
    for target in [wrapper, compositor] {
        let unit_path: OwnedObjectPath = manager.call("GetUnitByPID", &(target,)).await?;
        ensure!(
            unit_path.as_str() == UNIT_PATH
                && membership::matches(
                    &fs::read_to_string(format!("/proc/{target}/cgroup"))?,
                    &group,
                ),
            "Plasma process is outside the selected unit"
        );
    }
    ensure!(
        owned_bytes(&activation_path, uid, 0o600, 16384)? == activation_bytes
            && owned_bytes(&observation_path, uid, 0o600, 16384)? == observation_bytes,
        "Plasma proof changed during verification"
    );
    process(publisher, Some(publisher_birth))?;
    Ok(publisher)
}
