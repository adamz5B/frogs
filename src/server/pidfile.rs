use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

/// Basic info about a running `frogs run` process, written once the server
/// has actually bound its listener. This is what `frogs stop` reads to find
/// and terminate the right process, instead of the user having to hunt down
/// a PID by hand and run `taskkill`/`kill` themselves.
#[derive(Debug, Serialize, Deserialize)]
pub struct RunInfo {
    pub pid: u32,
    pub port: u16,
    pub started_at: DateTime<Utc>,
}

/// `.frogs/` is deliberately separate from `config/`/`datasources/` — it's
/// ephemeral runtime state (regenerated every run, meaningless once the
/// process exits), not project config a user authors or commits.
fn runtime_dir(project_root: &Path) -> PathBuf {
    project_root.join(".frogs")
}

pub fn path(project_root: &Path) -> PathBuf {
    runtime_dir(project_root).join("run.json")
}

pub fn write(project_root: &Path, info: &RunInfo) -> io::Result<()> {
    fs::create_dir_all(runtime_dir(project_root))?;
    let json = serde_json::to_string_pretty(info).expect("RunInfo always serializes");
    fs::write(path(project_root), json)
}

/// `None` covers both "never ran here" and "the file is corrupt" — either
/// way, there's nothing a caller can act on, so both collapse to the same
/// result rather than being separate error cases.
pub fn read(project_root: &Path) -> io::Result<Option<RunInfo>> {
    match fs::read_to_string(path(project_root)) {
        Ok(contents) => Ok(serde_json::from_str(&contents).ok()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn remove(project_root: &Path) -> io::Result<()> {
    match fs::remove_file(path(project_root)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// A `pid` read back from `.frogs/run.json` is untrusted input — the file
/// can be stale, hand-edited, or corrupted. `0` and anything above
/// `i32::MAX` can never be a real process id (Unix `pid_t` is a signed
/// 32-bit int; Windows PIDs come from the same practical range), so both
/// are rejected here before either ever reaches a `kill`/`taskkill`
/// subprocess. This matters beyond just correctness on Unix: passing a
/// value like `u32::MAX` (4294967295) to the *external* `kill` binary
/// overflows into `-1` as a signed 32-bit `pid_t` — and POSIX gives PID
/// `-1` special meaning to `kill`: signal *every* process the caller has
/// permission to signal, not "no such process." `kill -0 -1` trivially
/// succeeds (there's always at least the caller itself), so without this
/// guard `is_alive` reports a bogus giant PID as alive, and `terminate`
/// then broadcasts a real `SIGTERM` to the caller's entire process group —
/// observed for real via this project's own test suite on Linux, where it
/// took the whole `cargo test` process down with it (bash's builtin `kill`
/// happens to reject the same value cleanly, which is why this didn't show
/// up in a plain shell).
fn is_plausible_pid(pid: u32) -> bool {
    pid != 0 && pid <= i32::MAX as u32
}

/// Whether `pid` still refers to a live process. Shelled out to the
/// platform's own process-listing tool rather than a signals/WinAPI crate —
/// one dependency-free implementation per OS, matching how little this
/// project needs from either.
#[cfg(unix)]
pub fn is_alive(pid: u32) -> bool {
    if !is_plausible_pid(pid) {
        return false;
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
pub fn is_alive(pid: u32) -> bool {
    if !is_plausible_pid(pid) {
        return false;
    }
    let output = Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH"]).output();
    match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).contains(&pid.to_string()),
        Err(_) => false,
    }
}

/// Terminates `pid` immediately — no graceful in-flight-request draining.
/// That's a deliberate scope decision, not an oversight: frogs holds no
/// state of its own across a request (the real data lives in Postgres/
/// downstream APIs), so the only risk a hard kill carries is a caller not
/// finding out whether their in-flight write's response made it back —
/// which a clean shutdown signal wouldn't fully eliminate either, since the
/// write can already have committed upstream before the signal arrives.
#[cfg(unix)]
pub fn terminate(pid: u32) -> io::Result<()> {
    if !is_plausible_pid(pid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("refusing to signal implausible pid {pid}")));
    }
    let status = Command::new("kill").args(["-TERM", &pid.to_string()]).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("kill exited with {status}")))
    }
}

#[cfg(windows)]
pub fn terminate(pid: u32) -> io::Result<()> {
    if !is_plausible_pid(pid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("refusing to signal implausible pid {pid}")));
    }
    let status = Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("taskkill exited with {status}")))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ownership {
    Ours,
    NotOurs { reason: String },
    Unknown { reason: String },
}

const OWNERSHIP_SLACK: TimeDelta = TimeDelta::seconds(2);

enum Probe {
    Started { at: DateTime<Utc>, name: Option<String> },
    Gone,
    Failed(String),
}

fn exe_basename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim().to_ascii_lowercase();
    base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
}

/// Accepts `frogs`, `frogs.exe` and `frogs-<suffix>` (the shape of cargo's test binaries); a renamed binary is
/// only reachable through `frogs stop --force`.
pub(crate) fn is_frogs_name(raw: &str) -> bool {
    let base = exe_basename(raw);
    base == "frogs" || base.starts_with("frogs-")
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn probe_detail(pid: u32, name: &str, at: DateTime<Utc>, started_at: DateTime<Utc>) -> String {
    format!(
        "pid {pid} is \"{name}\", started {}; the run file says started_at {}",
        rfc3339(at),
        rfc3339(started_at)
    )
}

fn judge(started_at: DateTime<Utc>, now: DateTime<Utc>, pid: u32, probe: Probe, name_ok: &dyn Fn(&str) -> bool) -> Ownership {
    let (at, name) = match probe {
        Probe::Gone => {
            return Ownership::NotOurs {
                reason: format!("pid {pid} exited"),
            };
        }
        Probe::Failed(why) => {
            return Ownership::Unknown {
                reason: format!("pid {pid}: {why}"),
            };
        }
        Probe::Started { at, name } => (at, name),
    };
    if started_at > now + OWNERSHIP_SLACK {
        return Ownership::Unknown {
            reason: format!(
                "pid {pid}: the run file's started_at {} is in the future (now {}), so the system clock was probably stepped backwards",
                rfc3339(started_at),
                rfc3339(now)
            ),
        };
    }
    let Some(name) = name.filter(|n| !n.trim().is_empty()) else {
        return Ownership::Unknown {
            reason: format!(
                "pid {pid}: the process name is unavailable (probed start {}, run file started_at {})",
                rfc3339(at),
                rfc3339(started_at)
            ),
        };
    };
    let detail = probe_detail(pid, &name, at, started_at);
    let ok = name_ok(&name);
    if at <= started_at + OWNERSHIP_SLACK {
        if ok {
            Ownership::Ours
        } else {
            Ownership::Unknown {
                reason: format!("{detail}; the name doesn't look like frogs (renamed binary, or PID reuse after a backward clock step)"),
            }
        }
    } else if !ok {
        Ownership::NotOurs {
            reason: format!("{detail}; the PID was reused by an unrelated process"),
        }
    } else {
        Ownership::Unknown {
            reason: format!(
                "{detail}; the process started well after the run file was written — it may be the genuine server after a clock change or \
                 VM pause, or another frogs server that reused the PID — this may be a different project's frogs server — check before using --force"
            ),
        }
    }
}

/// Decides whether the process `info.pid` is still the frogs server that wrote the run file, by comparing the
/// process's real start time and executable name against the run file.
///
/// Rules, in order (`at` is the probed start, `slack` is 2s):
/// - process gone: `NotOurs`; probe failed: `Unknown`
/// - run file started_at more than `slack` in the future: `Unknown`
/// - no process name: `Unknown`
/// - `at <= started_at + slack`: frogs-like name is `Ours`, otherwise `Unknown`
/// - `at > started_at + slack`: non-frogs name is `NotOurs` (the only outcome that deletes the run file of a live
///   PID), frogs-like name is `Unknown`
///
/// Both signals are needed: the start time alone can't tell a renamed binary from a reused PID after a clock
/// step, and the name alone can't tell this project's server from another frogs process that reused the PID.
///
/// This is a best-effort guard against signalling an unrelated process, not an authenticator. Residual risks: a
/// frogs-named process reusing the PID after a backward clock step looks `Ours`; a renamed binary combined with a
/// forward clock step is judged `NotOurs` and its run file deleted. See `docs/frogs-linux-ci-repro.md` for the
/// related PID-handling history.
#[allow(dead_code)] // the callers pass their own name rule through ownership_with; this is the production-default entry point
pub fn ownership(info: &RunInfo) -> Ownership {
    ownership_with(info, Utc::now(), &is_frogs_name)
}

pub(crate) fn ownership_with(info: &RunInfo, now: DateTime<Utc>, name_ok: &dyn Fn(&str) -> bool) -> Ownership {
    if !is_plausible_pid(info.pid) {
        return Ownership::NotOurs {
            reason: format!("implausible pid {}", info.pid),
        };
    }
    judge(info.started_at, now, info.pid, probe(info.pid), name_ok)
}

/// For messages only; never used to make a decision.
pub(crate) fn describe_process(pid: u32) -> Option<String> {
    if !is_plausible_pid(pid) {
        return None;
    }
    match probe(pid) {
        Probe::Started { at, name: Some(name) } => Some(format!("{name}, started {}", rfc3339(at))),
        _ => None,
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_elapsed(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().ok();
    }
    let (days, rest) = match s.split_once('-') {
        Some((d, rest)) => {
            if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (Some(d.parse::<u64>().ok()?), rest)
        }
        None => (None, s),
    };
    let fields: Vec<&str> = rest.split(':').collect();
    if fields.len() < 2 || fields.len() > 3 || fields.iter().any(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let nums: Vec<u64> = fields.iter().map(|f| f.parse().ok()).collect::<Option<_>>()?;
    let (hours, minutes, seconds) = match nums.as_slice() {
        [m, s] => (0, *m, *s),
        [h, m, s] => (*h, *m, *s),
        _ => return None,
    };
    if minutes >= 60 || seconds >= 60 || (days.is_some() && hours >= 24) {
        return None;
    }
    days.unwrap_or(0)
        .checked_mul(86_400)?
        .checked_add(hours.checked_mul(3_600)?)?
        .checked_add(minutes * 60)?
        .checked_add(seconds)
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_ps_line(stdout: &str, pid: u32) -> Result<(u64, String), String> {
    let mut lines = stdout.lines().filter(|l| !l.trim().is_empty());
    let line = lines.next().ok_or_else(|| "ps printed nothing".to_string())?;
    if lines.next().is_some() {
        return Err("ps printed more than one line".to_string());
    }
    let line = line.trim_start();
    let (pid_tok, rest) = line.split_once(char::is_whitespace).ok_or_else(|| format!("unexpected ps output {line:?}"))?;
    if pid_tok.parse::<u32>().ok() != Some(pid) {
        return Err(format!("ps reported a different pid ({pid_tok:?})"));
    }
    let rest = rest.trim_start();
    let (elapsed_tok, name) = rest.split_once(char::is_whitespace).ok_or_else(|| format!("unexpected ps output {line:?}"))?;
    let elapsed = parse_elapsed(elapsed_tok).ok_or_else(|| format!("unparseable elapsed time {elapsed_tok:?}"))?;
    let name = name.trim();
    if name.is_empty() {
        return Err("ps printed an empty process name".to_string());
    }
    Ok((elapsed, name.to_string()))
}

#[cfg(unix)]
fn probe(pid: u32) -> Probe {
    let elapsed_col = if cfg!(target_os = "linux") { "etimes=" } else { "etime=" };
    let output = match Command::new("ps")
        .env("LC_ALL", "C")
        .args(["-o", "pid=", "-o", elapsed_col, "-o", "comm=", "-p", &pid.to_string()])
        .output()
    {
        Ok(o) => o,
        Err(e) => return Probe::Failed(format!("couldn't run ps: {e}")),
    };
    let now = Utc::now();
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.code() == Some(1) && stdout.trim().is_empty() {
        // hidepid mounts and some containers hide live processes from ps, so ps alone can't prove the process is gone
        return if is_alive(pid) {
            Probe::Failed("ps can't see the process although it is alive".to_string())
        } else {
            Probe::Gone
        };
    }
    if !output.status.success() {
        return Probe::Failed(format!("ps exited with {}", output.status));
    }
    match parse_ps_line(&stdout, pid) {
        Ok((elapsed, name)) => match i64::try_from(elapsed).ok().and_then(TimeDelta::try_seconds).and_then(|d| now.checked_sub_signed(d)) {
            Some(at) => Probe::Started { at, name: Some(name) },
            None => Probe::Failed("elapsed time out of range".to_string()),
        },
        Err(e) => Probe::Failed(e),
    }
}

#[cfg_attr(unix, allow(dead_code))]
pub(crate) fn filetime_to_utc(ticks: u64) -> Option<DateTime<Utc>> {
    const UNIX_EPOCH_SECS_SINCE_1601: i64 = 11_644_473_600;
    let secs = i64::try_from(ticks / 10_000_000).ok()?.checked_sub(UNIX_EPOCH_SECS_SINCE_1601)?;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

#[cfg(windows)]
struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful OpenProcess and is closed exactly once, here.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn probe(pid: u32) -> Probe {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
    };

    // SAFETY: plain FFI call with scalar arguments; a zero return is checked below.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
    if raw == 0 {
        // SAFETY: reads the calling thread's last-error value.
        let code = unsafe { GetLastError() };
        return if code == ERROR_INVALID_PARAMETER {
            Probe::Gone
        } else {
            Probe::Failed(format!("OpenProcess failed with error {code}"))
        };
    }
    let handle = OwnedHandle(raw);

    // SAFETY: `handle` is a valid process handle with SYNCHRONIZE access.
    match unsafe { WaitForSingleObject(handle.0, 0) } {
        WAIT_OBJECT_0 => return Probe::Gone,
        WAIT_TIMEOUT => {}
        other => return Probe::Failed(format!("WaitForSingleObject returned {other}")),
    }

    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: `handle` is valid with query access and all four out-pointers refer to live FILETIMEs.
    let ok = unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        // SAFETY: reads the calling thread's last-error value.
        let code = unsafe { GetLastError() };
        return Probe::Failed(format!("GetProcessTimes failed with error {code}"));
    }
    let ticks = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
    let Some(at) = filetime_to_utc(ticks) else {
        return Probe::Failed("process creation time out of range".to_string());
    };

    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is a writable buffer of `len` wide chars; `len` is updated in place with the written length.
    let ok = unsafe { QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    let name = (ok != 0).then(|| String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]));
    Probe::Started { at, name }
}

/// Test-only support: a real child whose executable is this test binary (`frogs-<hash>[.exe]`), so it passes the
/// production `is_frogs_name`. The child re-runs the ignored `sleeper_helper` test, which sleeps only when
/// `FROGS_TEST_SLEEPER` is set, so a plain `cargo test -- --ignored` never hangs.
#[cfg(test)]
pub(crate) mod sleeper_support {
    use std::process::{Command, Stdio};

    pub(crate) struct FrogsChild(pub std::process::Child);

    impl Drop for FrogsChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub(crate) fn spawn_frogs_named_child() -> FrogsChild {
        let exe = std::env::current_exe().expect("current_exe");
        FrogsChild(
            Command::new(exe)
                .args(["--exact", "--ignored", "--test-threads=1", "server::pidfile::sleeper_support::sleeper_helper"])
                .env("FROGS_TEST_SLEEPER", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("the test executable should be spawnable"),
        )
    }

    #[test]
    #[ignore = "helper run as a child process by the ownership tests"]
    fn sleeper_helper() {
        if std::env::var_os("FROGS_TEST_SLEEPER").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::time::Duration;

    fn tempdir() -> TempDir {
        let path = std::env::temp_dir().join(format!(
            "frogs-pidfile-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_info() -> RunInfo {
        RunInfo {
            pid: 4242,
            port: 8080,
            started_at: Utc::now(),
        }
    }

    #[test]
    fn path_is_dot_frogs_run_json_under_the_project_root() {
        let root = Path::new("/proj");
        assert_eq!(path(root), root.join(".frogs").join("run.json"));
    }

    #[test]
    fn write_creates_the_runtime_dir_and_the_file() {
        let dir = tempdir();
        assert!(!path(dir.path()).exists());
        write(dir.path(), &sample_info()).unwrap();
        assert!(path(dir.path()).is_file());
    }

    #[test]
    fn write_then_read_round_trips() {
        let dir = tempdir();
        let info = sample_info();
        write(dir.path(), &info).unwrap();

        let read_back = read(dir.path()).unwrap().expect("just-written info should read back");
        assert_eq!(read_back.pid, info.pid);
        assert_eq!(read_back.port, info.port);
    }

    #[test]
    fn read_missing_file_returns_none_not_an_error() {
        let dir = tempdir();
        assert!(read(dir.path()).unwrap().is_none());
    }

    #[test]
    fn read_corrupt_json_returns_none_not_an_error() {
        // Per this module's own doc comment: a hand-corrupted or truncated
        // run.json collapses to the same "nothing to act on" result as a
        // missing file, rather than surfacing as a distinct error case.
        let dir = tempdir();
        fs::create_dir_all(runtime_dir(dir.path())).unwrap();
        fs::write(path(dir.path()), "{ not valid json").unwrap();

        assert!(read(dir.path()).unwrap().is_none());
    }

    #[test]
    fn remove_is_idempotent_when_the_file_is_already_missing() {
        let dir = tempdir();
        assert!(remove(dir.path()).is_ok());
    }

    #[test]
    fn remove_deletes_an_existing_file() {
        let dir = tempdir();
        write(dir.path(), &sample_info()).unwrap();
        remove(dir.path()).unwrap();
        assert!(read(dir.path()).unwrap().is_none());
    }

    #[test]
    fn is_alive_is_true_for_the_current_process() {
        assert!(is_alive(std::process::id()));
    }

    #[test]
    fn is_alive_is_false_for_a_pid_that_cannot_exist() {
        assert!(!is_alive(u32::MAX));
    }

    /// A real, genuinely long-running child process to exercise `terminate`
    /// against — killed in `Drop` too, so a failed assertion mid-test can't
    /// leak a lingering process.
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
            Command::new("sh")
                .args(["-c", "sleep 30"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("sh should be available to spawn a throwaway sleep"),
        )
    }

    #[cfg(windows)]
    fn spawn_long_running_child() -> ChildGuard {
        ChildGuard(
            Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("ping should be available to spawn a throwaway long-running process"),
        )
    }

    // ---- pure helpers ----

    #[test]
    fn parse_elapsed_accepts_every_ps_etime_shape() {
        assert_eq!(parse_elapsed("  12345"), Some(12345));
        assert_eq!(parse_elapsed("01:02"), Some(62));
        assert_eq!(parse_elapsed("1:02:03"), Some(3723));
        assert_eq!(parse_elapsed("2-03:04:05"), Some(183_845));
    }

    #[test]
    fn parse_elapsed_rejects_malformed_and_out_of_range_input() {
        for bad in ["", "1:2:3:4", "a:01", "-01:02", "01:60", "2-24:00:00", "99999999999999999999"] {
            assert_eq!(parse_elapsed(bad), None, "{bad:?} must be rejected");
        }
    }

    #[test]
    fn parse_ps_line_extracts_elapsed_and_name() {
        assert_eq!(parse_ps_line(" 4242   125 frogs\n", 4242), Ok((125, "frogs".to_string())));
    }

    #[test]
    fn parse_ps_line_keeps_spaces_inside_the_process_name() {
        assert_eq!(
            parse_ps_line("4242 01:02 /Applications/My App/frogs\n", 4242),
            Ok((62, "/Applications/My App/frogs".to_string()))
        );
    }

    #[test]
    fn parse_ps_line_rejects_anything_that_is_not_exactly_one_matching_row() {
        for (out, why) in [
            ("4242 5 frogs\n4243 9 sh\n", "multi-line"),
            ("4243 5 frogs", "different pid"),
            ("abc 5 frogs", "non-numeric pid"),
            ("4242 1:2x frogs", "bad elapsed"),
            ("4242 5", "missing name"),
            ("", "empty"),
        ] {
            assert!(parse_ps_line(out, 4242).is_err(), "{why}: {out:?} must be an Err");
        }
    }

    #[test]
    fn is_frogs_name_accepts_frogs_shaped_executables() {
        for ok in ["frogs", "frogs.exe", "C:\\tools\\FROGS.EXE", "/usr/local/bin/frogs", "frogs-1a2b3c4d5"] {
            assert!(is_frogs_name(ok), "{ok:?} should be accepted");
        }
    }

    #[test]
    fn is_frogs_name_rejects_other_executables() {
        for bad in [
            "sleep",
            "/bin/sleep",
            "C:\\Windows\\System32\\PING.EXE",
            "notfrogs",
            "frogsx",
            "",
            "[frogs] <defunct>",
        ] {
            assert!(!is_frogs_name(bad), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn filetime_to_utc_converts_the_windows_epoch() {
        assert_eq!(rfc3339(filetime_to_utc(116_444_736_000_000_000).unwrap()), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(filetime_to_utc(116_444_736_000_000_000 + 10_000_000 * 1_700_000_000).unwrap()),
            "2023-11-14T22:13:20Z"
        );
    }

    // ---- judge table ----

    fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    fn judged(started_at: DateTime<Utc>, probe: Probe, ok: bool) -> Ownership {
        judge(started_at, t0(), 7, probe, &|_| ok)
    }

    fn started(at: DateTime<Utc>, name: Option<&str>) -> Probe {
        Probe::Started {
            at,
            name: name.map(str::to_string),
        }
    }

    #[test]
    fn judge_a_gone_process_is_not_ours() {
        assert!(matches!(judged(t0(), Probe::Gone, true), Ownership::NotOurs { .. }));
    }

    #[test]
    fn judge_a_failed_probe_is_unknown() {
        assert!(matches!(judged(t0(), Probe::Failed("boom".into()), true), Ownership::Unknown { .. }));
    }

    #[test]
    fn judge_a_run_file_start_in_the_future_is_unknown_for_any_name() {
        let future = t0() + TimeDelta::hours(1);
        for ok in [true, false] {
            let o = judged(future, started(t0() - TimeDelta::days(30), Some("frogs")), ok);
            assert!(matches!(o, Ownership::Unknown { ref reason } if reason.contains("future")), "{o:?}");
        }
    }

    #[test]
    fn judge_a_missing_or_empty_name_is_unknown() {
        assert!(matches!(judged(t0(), started(t0(), None), true), Ownership::Unknown { .. }));
        assert!(matches!(judged(t0(), started(t0(), Some("  ")), true), Ownership::Unknown { .. }));
    }

    #[test]
    fn judge_matching_start_and_frogs_name_is_ours() {
        assert_eq!(judged(t0(), started(t0(), Some("frogs")), true), Ownership::Ours);
    }

    #[test]
    fn judge_a_process_started_long_before_the_run_file_with_a_frogs_name_is_ours() {
        assert_eq!(judged(t0(), started(t0() - TimeDelta::days(30), Some("frogs")), true), Ownership::Ours);
    }

    #[test]
    fn judge_matching_start_but_foreign_name_is_unknown() {
        assert!(matches!(judged(t0(), started(t0(), Some("sleep")), false), Ownership::Unknown { .. }));
    }

    #[test]
    fn judge_late_start_with_foreign_name_is_not_ours() {
        assert!(matches!(
            judged(t0(), started(t0() + TimeDelta::hours(1), Some("sleep")), false),
            Ownership::NotOurs { .. }
        ));
    }

    #[test]
    fn judge_late_start_with_frogs_name_is_unknown_and_mentions_a_different_frogs_server() {
        let o = judged(t0(), started(t0() + TimeDelta::hours(1), Some("frogs")), true);
        assert!(
            matches!(o, Ownership::Unknown { ref reason } if reason.contains("different project's frogs server")),
            "{o:?}"
        );
    }

    #[test]
    fn judge_boundary_is_exactly_two_seconds_after_the_run_file_start() {
        let at_edge = started(t0() + TimeDelta::seconds(2), Some("frogs"));
        assert_eq!(judged(t0(), at_edge, true), Ownership::Ours);
        let past_edge = started(t0() + TimeDelta::seconds(3), Some("frogs"));
        assert!(matches!(judged(t0(), past_edge, true), Ownership::Unknown { .. }));
        let past_edge_foreign = started(t0() + TimeDelta::seconds(3), Some("sleep"));
        assert!(matches!(judged(t0(), past_edge_foreign, false), Ownership::NotOurs { .. }));
    }

    #[test]
    fn ownership_rejects_implausible_pids_without_probing() {
        for pid in [0, u32::MAX] {
            let info = RunInfo {
                pid,
                port: 1,
                started_at: Utc::now(),
            };
            assert!(
                matches!(ownership(&info), Ownership::NotOurs { ref reason } if reason.contains("implausible pid")),
                "pid {pid}"
            );
        }
    }

    // ---- real processes ----

    #[test]
    fn test_executable_is_named_like_frogs_so_the_production_predicate_accepts_it() {
        let exe = std::env::current_exe().unwrap();
        assert!(
            is_frogs_name(&exe.to_string_lossy()),
            "test exe {exe:?} must pass is_frogs_name for the real-process tests to be meaningful"
        );
    }

    fn info_for(pid: u32, started_at: DateTime<Utc>) -> RunInfo {
        RunInfo { pid, port: 1, started_at }
    }

    #[test]
    fn real_frogs_named_child_started_just_now_is_ours() {
        let child = sleeper_support::spawn_frogs_named_child();
        let info = info_for(child.0.id(), Utc::now() + TimeDelta::seconds(1));
        assert_eq!(ownership(&info), Ownership::Ours);
    }

    #[test]
    fn real_frogs_named_child_with_an_hour_old_run_file_is_unknown_not_ours() {
        let child = sleeper_support::spawn_frogs_named_child();
        let o = ownership(&info_for(child.0.id(), Utc::now() - TimeDelta::hours(1)));
        assert!(matches!(o, Ownership::Unknown { .. }), "{o:?}");
    }

    #[test]
    fn real_foreign_child_started_just_now_is_unknown() {
        let child = spawn_long_running_child();
        let o = ownership(&info_for(child.0.id(), Utc::now() + TimeDelta::seconds(1)));
        assert!(matches!(o, Ownership::Unknown { .. }), "{o:?}");
    }

    #[test]
    fn real_foreign_child_with_an_hour_old_run_file_is_not_ours() {
        let child = spawn_long_running_child();
        let o = ownership(&info_for(child.0.id(), Utc::now() - TimeDelta::hours(1)));
        assert!(matches!(o, Ownership::NotOurs { .. }), "{o:?}");
    }

    #[test]
    fn real_children_with_a_run_file_start_in_the_future_are_unknown() {
        let frogs = sleeper_support::spawn_frogs_named_child();
        let foreign = spawn_long_running_child();
        for pid in [frogs.0.id(), foreign.0.id()] {
            let o = ownership(&info_for(pid, Utc::now() + TimeDelta::hours(1)));
            assert!(matches!(o, Ownership::Unknown { .. }), "pid {pid}: {o:?}");
        }
    }

    #[test]
    fn ownership_with_a_custom_predicate_lets_a_foreign_child_be_ours() {
        let child = spawn_long_running_child();
        let info = info_for(child.0.id(), Utc::now() + TimeDelta::seconds(1));
        let o = ownership_with(&info, Utc::now(), &|n: &str| {
            let n = n.to_ascii_lowercase();
            n.contains("sleep") || n.contains("ping") || n.ends_with("sh") || n.contains("sh.exe")
        });
        assert_eq!(o, Ownership::Ours);
    }

    #[test]
    fn terminate_kills_a_real_process() {
        let mut child = spawn_long_running_child();
        let pid = child.0.id();
        assert!(is_alive(pid), "the freshly spawned child should be alive before terminate() runs");

        terminate(pid).unwrap();

        // `terminate` waits for the kill/taskkill command itself to
        // complete, but the OS updating the process table for `is_alive`'s
        // own query can lag by a beat — poll briefly instead of asserting
        // immediately.
        let mut confirmed_dead = false;
        for _ in 0..20 {
            // Reap eagerly so the child doesn't sit as a zombie under this
            // process specifically — `kill(pid, 0)` (what `is_alive` uses)
            // reports a zombie as "alive" right up until its parent reaps
            // it, since the PID stays allocated until then. A real
            // supervisor (shell, systemd, ...) reaps almost immediately in
            // production; here *this test* is the parent, so without this
            // `is_alive` would never observe the termination at all.
            let _ = child.0.try_wait();
            if !is_alive(pid) {
                confirmed_dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(confirmed_dead, "terminate() should result in the process no longer being alive");
        let _ = child.0.wait();
    }
}
