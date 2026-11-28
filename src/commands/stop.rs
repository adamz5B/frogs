use std::io;
use std::path::Path;

use chrono::Utc;

use crate::project::require_project_root;
use crate::server::pidfile::{self, Ownership, RunInfo};
use crate::server::service;

#[allow(dead_code)] // the NotOurs reason is part of the outcome for callers that want it
pub(crate) enum StopOutcome {
    NotRunning,
    Stopped,
    NotOurs(String),
    Refused(String),
}

pub fn run(cwd: &Path, force: bool) -> io::Result<()> {
    let root = require_project_root(cwd);

    if let Some(record) = service::read_record(&root)? {
        if force {
            println!("note: --force has no effect — this project is registered as service {}", record.name);
        }
        if let Err(e) = service::revalidate(&record, &root) {
            eprintln!("error: refusing to stop {} — {e}", record.name);
            std::process::exit(1);
        }
        println!("stopping {} (registered service, via {})...", record.name, service::backend_label(record.backend));
        service::stop_registered(&record, &root)?;
        pidfile::remove(&root)?;
        println!("stopped.");
        return Ok(());
    }

    let Some(info) = pidfile::read(&root)? else {
        println!("no running server found for this project ({} doesn't exist)", pidfile::path(&root).display());
        return Ok(());
    };

    match stop_unregistered(&root, &info, force, &pidfile::is_frogs_name)? {
        StopOutcome::Refused(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
        StopOutcome::NotRunning | StopOutcome::Stopped | StopOutcome::NotOurs(_) => Ok(()),
    }
}

pub(crate) fn stop_unregistered(root: &Path, info: &RunInfo, force: bool, name_ok: &dyn Fn(&str) -> bool) -> io::Result<StopOutcome> {
    if !pidfile::is_alive(info.pid) {
        println!("pid {} is no longer running — removing the stale run file", info.pid);
        pidfile::remove(root)?;
        return Ok(StopOutcome::NotRunning);
    }

    if force {
        let details = pidfile::describe_process(info.pid).unwrap_or_else(|| "process details unavailable".to_string());
        println!("warning: --force — skipping the ownership check for pid {} ({details})", info.pid);
    } else {
        match pidfile::ownership_with(info, Utc::now(), name_ok) {
            Ownership::Ours => {}
            Ownership::NotOurs { reason } => {
                println!(
                    "pid {} no longer belongs to the frogs server that wrote {} ({reason}) — removing the stale run file",
                    info.pid,
                    pidfile::path(root).display()
                );
                pidfile::remove(root)?;
                return Ok(StopOutcome::NotOurs(reason));
            }
            Ownership::Unknown { reason } => {
                return Ok(StopOutcome::Refused(format!(
                    "error: can't confirm pid {} is this project's frogs server: {reason}. If you have checked that it is, run `frogs stop --force`.",
                    info.pid
                )));
            }
        }
    }

    println!("stopping frogs server (pid {}, port {})...", info.pid, info.port);
    pidfile::terminate(info.pid)?;
    pidfile::remove(root)?;
    println!("stopped.");
    Ok(StopOutcome::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::pidfile::RunInfo;
    use std::fs;

    /// A project root `require_project_root` will accept without exiting
    /// the process — real `frogs stop` calls that helper first, but exiting
    /// mid-test would kill the whole test binary, so every test here gives
    /// it a directory with an `openapi.yaml` already in place.
    fn temp_project() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "frogs-stop-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("openapi.yaml"), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        root
    }

    #[test]
    fn no_running_server_is_reported_not_an_error() {
        let root = temp_project();
        assert!(run(&root, false).is_ok());
        assert!(pidfile::read(&root).unwrap().is_none());
    }

    #[test]
    fn a_stale_pidfile_for_a_dead_process_is_cleaned_up_without_erroring() {
        let root = temp_project();
        pidfile::write(
            &root,
            &RunInfo {
                // Not a real PID on any platform this project targets —
                // `is_alive` must report this as dead, not error out.
                pid: u32::MAX,
                port: 8080,
                started_at: chrono::Utc::now(),
            },
        )
        .unwrap();

        assert!(run(&root, false).is_ok());
        assert!(
            pidfile::read(&root).unwrap().is_none(),
            "the stale run file must be removed once its process is found to be dead"
        );
    }

    /// A real, genuinely long-running child process to stop — killed in
    /// `Drop` too, so a failed assertion mid-test can't leak a lingering
    /// process. Same pattern `server::pidfile`'s own tests use to exercise
    /// `terminate` against something real rather than a fake PID.
    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(unix)]
    fn spawn_long_running_child() -> ChildGuard {
        ChildGuard(
            std::process::Command::new("sh")
                .args(["-c", "sleep 30"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("sh should be available to spawn a throwaway sleep"),
        )
    }

    #[cfg(windows)]
    fn spawn_long_running_child() -> ChildGuard {
        ChildGuard(
            std::process::Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("ping should be available to spawn a throwaway long-running process"),
        )
    }

    /// The one branch neither test above exercises: a pidfile pointing at
    /// a genuinely *live* process — the actual "stop a running server"
    /// path `frogs stop` exists for, previously only ever checked by hand
    /// against the real binary.
    #[test]
    fn a_live_process_is_actually_terminated_and_the_run_file_removed() {
        let root = temp_project();
        let mut child = spawn_long_running_child();
        let pid = child.0.id();
        assert!(pidfile::is_alive(pid), "the freshly spawned child should be alive before run() stops it");

        pidfile::write(
            &root,
            &RunInfo {
                pid,
                port: 8080,
                started_at: chrono::Utc::now(),
            },
        )
        .unwrap();

        // The throwaway child isn't named like frogs, so without --force the ownership check would refuse it.
        assert!(run(&root, true).is_ok());

        assert!(
            pidfile::read(&root).unwrap().is_none(),
            "the run file must be removed once the process has actually been stopped"
        );

        assert!(wait_until_dead(&mut child.0, pid), "run() should result in the process no longer being alive");
    }

    fn wait_until_dead(child: &mut std::process::Child, pid: u32) -> bool {
        for _ in 0..30 {
            // Reap eagerly: `is_alive` reports a zombie as alive until its parent reaps it, and this test is that parent.
            let _ = child.try_wait();
            if !pidfile::is_alive(pid) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    }

    fn write_info(root: &Path, pid: u32, started_at: chrono::DateTime<Utc>) -> RunInfo {
        let info = RunInfo { pid, port: 8080, started_at };
        pidfile::write(root, &info).unwrap();
        info
    }

    fn real_stop(root: &Path, info: &RunInfo, force: bool) -> StopOutcome {
        stop_unregistered(root, info, force, &pidfile::is_frogs_name).unwrap()
    }

    fn hour_ago() -> chrono::DateTime<Utc> {
        Utc::now() - chrono::TimeDelta::hours(1)
    }

    fn soon() -> chrono::DateTime<Utc> {
        Utc::now() + chrono::TimeDelta::seconds(1)
    }

    #[test]
    fn a_frogs_named_live_process_is_stopped_via_the_genuine_non_forced_path() {
        let root = temp_project();
        let mut child = pidfile::sleeper_support::spawn_frogs_named_child();
        let pid = child.0.id();
        let info = write_info(&root, pid, soon());

        assert!(matches!(real_stop(&root, &info, false), StopOutcome::Stopped));
        assert!(pidfile::read(&root).unwrap().is_none(), "run file must be removed");
        assert!(wait_until_dead(&mut child.0, pid), "the frogs-named child must be terminated");
    }

    #[test]
    fn run_without_force_stops_a_frogs_named_live_process() {
        let root = temp_project();
        let mut child = pidfile::sleeper_support::spawn_frogs_named_child();
        let pid = child.0.id();
        write_info(&root, pid, soon());

        assert!(run(&root, false).is_ok());
        assert!(pidfile::read(&root).unwrap().is_none());
        assert!(wait_until_dead(&mut child.0, pid));
    }

    #[test]
    fn a_reused_pid_owned_by_a_foreign_process_is_left_alone_and_the_stale_file_removed() {
        let root = temp_project();
        let child = spawn_long_running_child();
        let pid = child.0.id();
        let info = write_info(&root, pid, hour_ago());

        assert!(matches!(real_stop(&root, &info, false), StopOutcome::NotOurs(_)));
        assert!(pidfile::is_alive(pid), "an unrelated process must never be killed");
        assert!(pidfile::read(&root).unwrap().is_none(), "the stale run file must be removed");
    }

    #[test]
    fn a_frogs_named_process_that_started_long_after_the_run_file_is_refused_and_the_file_kept() {
        let root = temp_project();
        let child = pidfile::sleeper_support::spawn_frogs_named_child();
        let pid = child.0.id();
        let info = write_info(&root, pid, hour_ago());

        assert!(matches!(real_stop(&root, &info, false), StopOutcome::Refused(_)));
        assert!(pidfile::is_alive(pid));
        assert!(pidfile::read(&root).unwrap().is_some(), "the run file must be kept");
    }

    #[test]
    fn a_foreign_named_process_with_a_matching_start_time_is_refused_and_the_file_kept() {
        let root = temp_project();
        let child = spawn_long_running_child();
        let pid = child.0.id();
        let info = write_info(&root, pid, soon());

        match real_stop(&root, &info, false) {
            StopOutcome::Refused(msg) => assert!(msg.contains("--force"), "{msg}"),
            _ => panic!("expected Refused"),
        }
        assert!(pidfile::is_alive(pid));
        assert!(pidfile::read(&root).unwrap().is_some());
    }

    #[test]
    fn a_run_file_dated_in_the_future_is_refused_for_either_kind_of_process() {
        let frogs = pidfile::sleeper_support::spawn_frogs_named_child();
        let foreign = spawn_long_running_child();
        for pid in [frogs.0.id(), foreign.0.id()] {
            let root = temp_project();
            let info = write_info(&root, pid, Utc::now() + chrono::TimeDelta::hours(1));
            assert!(matches!(real_stop(&root, &info, false), StopOutcome::Refused(_)), "pid {pid}");
            assert!(pidfile::is_alive(pid));
            assert!(pidfile::read(&root).unwrap().is_some());
        }
    }

    #[test]
    fn force_terminates_a_foreign_process_despite_an_ownership_mismatch_and_removes_the_file() {
        let root = temp_project();
        let mut child = spawn_long_running_child();
        let pid = child.0.id();
        let info = write_info(&root, pid, hour_ago());

        assert!(matches!(real_stop(&root, &info, true), StopOutcome::Stopped));
        assert!(pidfile::read(&root).unwrap().is_none());
        assert!(wait_until_dead(&mut child.0, pid));
    }

    #[test]
    fn a_dead_pid_is_not_running_and_its_file_is_removed_even_without_force() {
        let root = temp_project();
        let info = write_info(&root, u32::MAX, Utc::now());
        assert!(matches!(real_stop(&root, &info, false), StopOutcome::NotRunning));
        assert!(pidfile::read(&root).unwrap().is_none());
    }
}
