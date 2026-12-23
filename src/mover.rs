//! `unraid.mover.run` / `unraid.mover.status` — Unraid's mover.
//!
//! The mover is started the way the Main page's "Move" button does it: a
//! `cmdStartMover` request to emhttp's `/update.htm`, sent as
//! [`PrivilegedOp::StartMover`] because emhttpd's socket is root-only. The
//! mover counts as running while emhttp's `var.ini` flag says so or the pid in
//! its pid file is alive. Files a client holds open, such as Time Machine
//! sparsebundles, are skipped by the mover.

use std::path::Path;

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
use crate::docker_adopt::privileged::{self, PrivilegedOp};
use crate::share_cache::{self, EMHTTPD_SOCKET, VAR_INI};

// Unraid's mover interface, unverified on a live host; correct here.
/// The `/update.htm` query the Main page's "Move" button sends.
const START_MOVER_QUERY: &str = "cmdStartMover=Move";
/// The `var.ini` key emhttp sets to `"yes"` while the mover runs.
const MOVER_ACTIVE_KEY: &str = "shareMoverActive";
/// The pid file the mover script writes while it runs.
const MOVER_PID: &str = "/var/run/mover.pid";
const PROC: &str = "/proc";

fn start_in(var_ini: &Path, socket: &Path) -> Result<String> {
    let _guard = share_cache::emhttp_write_lock();
    let csrf = share_cache::read_csrf(var_ini)?;
    share_cache::emhttp_get(
        socket,
        &format!(
            "{START_MOVER_QUERY}&csrf_token={}",
            share_cache::urlencode(&csrf)
        ),
    )?;
    Ok("mover started".into())
}

pub(crate) fn start() -> Result<String> {
    start_in(Path::new(VAR_INI), Path::new(EMHTTPD_SOCKET))
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MoverStatus {
    pub active: bool,
}

/// A pid file left by a mover that died reads inactive.
fn pid_alive(pid_file: &Path, proc: &Path) -> bool {
    std::fs::read_to_string(pid_file)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .is_some_and(|pid| proc.join(pid.to_string()).exists())
}

pub(crate) fn status_in(var_ini: &Path, pid_file: &Path, proc: &Path) -> Result<MoverStatus> {
    let text =
        std::fs::read_to_string(var_ini).map_err(|e| anyhow!("read {}: {e}", var_ini.display()))?;
    let flagged = share_cache::parse_ini(&text)
        .into_iter()
        .any(|(_, kv)| kv.get(MOVER_ACTIVE_KEY).is_some_and(|v| v == "yes"));
    Ok(MoverStatus {
        active: flagged || pid_alive(pid_file, proc),
    })
}

pub(crate) fn status() -> Result<MoverStatus> {
    status_in(Path::new(VAR_INI), Path::new(MOVER_PID), Path::new(PROC))
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidMoverStatusArgs {}

#[orca_tool(
    id = "01a2924d-bf16-7b53-9dbc-efdb4580565d",
    domain = "unraid",
    verb = "mover.status",
    description = "Whether the mover is running."
)]
async fn unraid_mover_status(_args: UnraidMoverStatusArgs, _ctx: &ToolCtx) -> Result<MoverStatus> {
    status()
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidMoverRunArgs {
    #[orca(description = "Only report whether the mover would be started.")]
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct MoverRunOutput {
    #[orca(description = "Running before this call; a running mover is not started again.")]
    pub already_active: bool,
    #[orca(description = "What starting the mover reported; empty when it was not started.")]
    pub applied: String,
    #[orca(description = "The mover was started by this call.")]
    pub executed: bool,
}

#[orca_tool(
    id = "01a2924d-bf16-7a74-b370-51b61431c998",
    domain = "unraid",
    verb = "mover.run",
    role = "admin",
    execute_gated = false,
    reaches = ["privileged.apply"],
    description = "Start the mover. Poll `unraid.mover.status` until `active` is false."
)]
async fn unraid_mover_run(args: UnraidMoverRunArgs, ctx: &ToolCtx) -> Result<MoverRunOutput> {
    require_admin("unraid.mover.run", ctx.caller().as_ref())?;
    let already_active = status()?.active;
    let execute = !args.dry_run && !already_active;
    let applied = if execute {
        let runner =
            privileged::runner().ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
        runner.run(&PrivilegedOp::StartMover).await?
    } else {
        String::new()
    };
    Ok(MoverRunOutput {
        already_active,
        applied,
        executed: execute,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    #[test]
    fn status_reads_the_emhttp_flag_and_a_live_pid() {
        let f = FakeRoot::new("mover");
        let p = f.path();
        let (ini, pid, proc) = (p.join("var.ini"), p.join("mover.pid"), p.join("proc"));
        let active = || status_in(&ini, &pid, &proc).unwrap().active;
        f.write("var.ini", "shareMoverActive=\"no\"\n")
            .mkdir("proc");
        assert!(!active());
        f.write("mover.pid", "123\n");
        assert!(!active(), "a stale pid file reads inactive");
        f.mkdir("proc/123");
        assert!(active());
        std::fs::remove_file(&pid).unwrap();
        f.write("var.ini", "shareMoverActive=\"yes\"\n");
        assert!(active());
    }

    #[test]
    fn start_sends_the_move_button_request() {
        use std::io::{BufRead, BufReader, Write};
        let f = FakeRoot::new("mover-start");
        f.write("var.ini", "csrf_token=\"T K\"\n");
        let sock = f.path().join("emhttpd.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            line
        });
        start_in(&f.path().join("var.ini"), &sock).unwrap();
        assert_eq!(
            srv.join().unwrap(),
            "GET /update.htm?cmdStartMover=Move&csrf_token=T%20K HTTP/1.0\r\n"
        );
    }

    #[test]
    fn op_is_root_only() {
        let op = PrivilegedOp::StartMover;
        let passwd = "orca:x:1000:100::/h:/bin/sh\n";
        let group = "docker:x:281:orca\n";
        assert!(privileged::authorize(&op, 0, passwd, group).is_ok());
        assert!(privileged::authorize(&op, 1000, passwd, group).is_err());
    }

    #[test]
    fn run_requires_admin_even_for_a_dry_run() {
        let ctx = crate::authz::test_ctx(Some("user"));
        let e = plugin_toolkit::reactor::block_on(unraid_mover_run(
            UnraidMoverRunArgs { dry_run: true },
            &ctx,
        ))
        .unwrap_err();
        assert!(e.to_string().contains("unraid.mover.run: "), "{e}");
    }
}
