// SPDX-License-Identifier: MIT

//! Hold a fresh Linux child before exec while its native launch lease is armed.
//! No application can connect to the compositor until registration succeeds.
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    // CLOEXEC closes the barrier descriptors in the browser itself.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The native lease remains alive until the process is reaped, including Drop.
/// This does not arm a compositor guard by itself; the adapter must supply a
/// registration operation that attests this exact blocked child and its owner.
pub(crate) struct GuardedChild<G: Send> {
    child: Child,
    guard: Option<G>,
}
impl<G: Send> GuardedChild<G> {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        let result = self.child.wait()?;
        self.guard.take();
        Ok(result)
    }
}
impl<G: Send> Drop for GuardedChild<G> {
    fn drop(&mut self) {
        // Never release native inhibition while the launched child is live.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(crate) fn spawn_with_guard<G: Send>(
    mut command: Command,
    register: impl FnOnce(u32) -> io::Result<G>,
) -> io::Result<GuardedChild<G>> {
    use std::os::fd::AsRawFd;
    let (ready_read, ready_write) = pipe()?;
    let (release_read, release_write) = pipe()?;
    let ready_fd = ready_write.as_raw_fd();
    let release_fd = release_read.as_raw_fd();
    let coordinator_ready_fd = ready_read.as_raw_fd();
    let coordinator_release_fd = release_write.as_raw_fd();
    // No allocation, locks, Rust callbacks or compositor calls after fork.
    unsafe {
        command.pre_exec(move || {
            // The child must not retain a writer for its own release pipe:
            // coordinator loss must produce EOF rather than an orphaned wait.
            libc::close(coordinator_ready_fd);
            libc::close(coordinator_release_fd);
            let pid = libc::getpid().to_ne_bytes();
            let mut offset = 0;
            while offset < pid.len() {
                let n = libc::write(ready_fd, pid[offset..].as_ptr().cast(), pid.len() - offset);
                if n < 0 {
                    if *libc::__errno_location() == libc::EINTR {
                        continue;
                    }
                    return Err(io::Error::last_os_error());
                }
                if n == 0 {
                    return Err(io::Error::from_raw_os_error(libc::EPIPE));
                }
                offset += n as usize;
            }
            let mut released = 0u8;
            loop {
                let n = libc::read(release_fd, (&mut released as *mut u8).cast(), 1);
                if n < 0 && *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                if n != 1 || released != 1 {
                    return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                }
                return Ok(());
            }
        });
    }
    // std::spawn waits for exec. Run it concurrently with the coordinator that
    // receives the real child PID and arms its lease before releasing exec.
    let worker = std::thread::spawn(move || {
        let mut ready = std::fs::File::from(ready_write);
        let result = command.spawn();
        if result.is_err() {
            let _ = ready.write_all(&0i32.to_ne_bytes());
        }
        drop(release_read);
        result
    });
    let mut reader = std::fs::File::from(ready_read);
    let mut writer = std::fs::File::from(release_write);
    let mut bytes = [0u8; 4];
    let registration = reader.read_exact(&mut bytes).and_then(|()| {
        let pid = i32::from_ne_bytes(bytes);
        if pid <= 0 {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        register(pid as u32)
    });
    let released = writer.write_all(&[u8::from(registration.is_ok())]);
    drop(writer);
    let spawned = worker
        .join()
        .map_err(|_| io::Error::other("launch worker panicked"))?;
    let guard = registration?;
    let child = spawned?;
    let mut held = GuardedChild {
        child,
        guard: Some(guard),
    };
    if let Err(error) = released {
        let _ = held.kill();
        let _ = held.wait();
        return Err(error);
    }
    Ok(held)
}

/// Keep the actual authenticated native bus owner alive until the child exits.
pub(crate) struct NativeLaunchLease {
    stop: Option<std::sync::mpsc::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for NativeLaunchLease {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Keeps the application's windows from taking focus for as long as it runs.
pub(crate) fn register_application_guard(
    pid: u32,
    executable: String,
) -> io::Result<NativeLaunchLease> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let birth = crate::proc_fs::process_start_time_from_stat(&stat)
        .ok_or_else(|| io::Error::other("launch child birth unavailable"))?;
    let descriptor = serde_json::json!({
        "pid":pid,"birth":birth.to_string(),"executable":executable,"lifetime":"application"
    })
    .to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = (|| -> anyhow::Result<(tokio::runtime::Runtime, zbus::Connection)> {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()?;
            let connection = runtime.block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    let connection = crate::wayland::main_session::effect_connection().await?;
                    let bus = zbus::Proxy::new(
                        &connection,
                        "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                    )
                    .await?;
                    let owner: String = bus.call("GetNameOwner", &("org.cua.KWinMvp",)).await?;
                    if std::env::var_os("CUA_SYSTEMD_CONTROL_BUS").is_some() {
                        let desktop = zbus::Connection::session().await?;
                        let desktop_bus = zbus::Proxy::new(
                            &desktop,
                            "org.freedesktop.DBus",
                            "/org/freedesktop/DBus",
                            "org.freedesktop.DBus",
                        )
                        .await?;
                        let compositor: u32 = desktop_bus
                            .call("GetConnectionUnixProcessID", &("org.kde.KWin",))
                            .await?;
                        let effect: u32 = bus
                            .call("GetConnectionUnixProcessID", &(owner.as_str(),))
                            .await?;
                        anyhow::ensure!(
                            compositor > 1 && effect == compositor,
                            "launch guard service is not the desktop compositor"
                        );
                    } else {
                        let compositor: String =
                            bus.call("GetNameOwner", &("org.kde.KWin",)).await?;
                        anyhow::ensure!(
                            owner == compositor,
                            "launch guard service is not the native compositor"
                        );
                    }
                    let proxy = zbus::Proxy::new(
                        &connection,
                        owner.as_str(),
                        "/org/cua/KWinMvp",
                        "org.cua.KWinMvp",
                    )
                    .await?;
                    let raw: String = proxy.call("ArmLaunchFocusGuard", &(descriptor,)).await?;
                    let reply: serde_json::Value = serde_json::from_str(&raw)?;
                    anyhow::ensure!(
                        reply["version"] == 1
                            && reply["code"] == "armed_application"
                            && reply["armed"] == true,
                        "native launch guard refused: {raw}"
                    );
                    drop(proxy);
                    drop(bus);
                    Ok::<_, anyhow::Error>(connection)
                })
                .await?
            })?;
            Ok((runtime, connection))
        })();
        match result {
            Ok((runtime, connection)) => {
                if ready_tx.send(Ok(())).is_ok() {
                    let _ = stop_rx.recv();
                }
                drop(connection);
                drop(runtime);
            }
            Err(error) => {
                let _ = ready_tx.send(Err(io::Error::other(error.to_string())));
            }
        }
    });
    let lease = NativeLaunchLease {
        stop: Some(stop_tx),
        worker: Some(worker),
    };
    ready_rx
        .recv()
        .map_err(|_| io::Error::other("native launch registration worker ended"))??;
    Ok(lease)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Lease {
        pid: u32,
        dropped: Arc<Mutex<Vec<bool>>>,
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            self.dropped
                .lock()
                .unwrap()
                .push(!std::path::Path::new(&format!("/proc/{}", self.pid)).exists());
        }
    }
    #[test]
    fn exact_child_waits_for_guard_and_lease_outlives_child() {
        let dir = tempfile::tempdir().unwrap();
        let witness = dir.path().join("executed");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf ran > \"$1\"; exec sleep 30")
            .arg("owned")
            .arg(&witness);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&dropped);
        let child = spawn_with_guard(command, |pid| {
            assert!(
                !witness.exists(),
                "exec happened before native registration"
            );
            assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            assert_eq!(
                stat.rsplit(") ")
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u32>()
                    .unwrap(),
                std::process::id()
            );
            Ok(Lease {
                pid,
                dropped: observed,
            })
        })
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::read(&witness).ok().as_deref() != Some(b"ran".as_slice()) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(std::fs::read(&witness).unwrap(), b"ran");
        assert!(dropped.lock().unwrap().is_empty());
        drop(child);
        assert_eq!(*dropped.lock().unwrap(), vec![true]);
    }
    #[test]
    fn refused_registration_prevents_exec_and_reaps_exact_child() {
        let dir = tempfile::tempdir().unwrap();
        let witness = dir.path().join("forbidden");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf ran > \"$1\"")
            .arg("owned")
            .arg(&witness);
        let mut held_pid = 0;
        let error = spawn_with_guard::<()>(command, |pid| {
            held_pid = pid;
            Err(io::Error::from_raw_os_error(libc::EACCES))
        })
        .err()
        .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert!(!witness.exists());
        assert!(!std::path::Path::new(&format!("/proc/{held_pid}")).exists());
    }
    #[test]
    fn registration_panic_cannot_leave_an_orphaned_pre_exec_child() {
        let dir = tempfile::tempdir().unwrap();
        let witness = dir.path().join("forbidden");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf ran > \"$1\"")
            .arg("owned")
            .arg(&witness);
        let mut pid = 0;
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = spawn_with_guard::<()>(command, |child| {
                pid = child;
                panic!("registration lost");
            });
        }))
        .is_err());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "pre-exec child survived coordinator loss"
            );
            std::thread::yield_now();
        }
        assert!(!witness.exists());
    }
    #[test]
    fn executable_failure_releases_native_lease_after_reaping() {
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&dropped);
        let command = Command::new("/owned/nonexistent/executable");
        assert!(spawn_with_guard(command, |pid| Ok(Lease {
            pid,
            dropped: observed
        }))
        .is_err());
        assert_eq!(*dropped.lock().unwrap(), vec![true]);
    }
}
