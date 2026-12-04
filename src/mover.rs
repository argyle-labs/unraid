//! `unraid.mover.run` / `unraid.mover.status` — Unraid's mover.
//!
//! The mover is started the way the Main page's "Move" button does it: a
//! `cmdStartMover` request to emhttp's `/update.htm`, sent as
//! [`PrivilegedOp::StartMover`] because emhttpd's socket is root-only. emhttp
//! records a running mover as `shareMoverActive="yes"` in `var.ini`, and the
//! mover script holds a pid file while it runs; either means it is still busy.

use std::path::Path;

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
use crate::docker_adopt::privileged::{self, PrivilegedOp};
use crate::share_cache::{self, EMHTTPD_SOCKET, VAR_INI};

const MOVER_PID: &str = "/var/run/mover.pid";

fn start_in(var_ini: &Path, socket: &Path) -> Result<String> {
    let _guard = share_cache::emhttp_write_lock();
    let csrf = share_cache::read_csrf(var_ini)?;
    share_cache::emhttp_get(
        socket,
        &format!(
            "cmdStartMover=Move&csrf_token={}",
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

pub(crate) fn status_in(var_ini: &Path, pid_file: &Path) -> Result<MoverStatus> {
    let text =
        std::fs::read_to_string(var_ini).map_err(|e| anyhow!("read {}: {e}", var_ini.display()))?;
    let flagged = share_cache::parse_ini(&text)
        .into_iter()
        .any(|(_, kv)| kv.get("shareMoverActive").is_some_and(|v| v == "yes"));
    Ok(MoverStatus {
        active: flagged || pid_file.exists(),
    })
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidMoverStatusArgs {}

/// Whether the mover is running.
#[orca_tool(domain = "unraid", verb = "mover.status")]
async fn unraid_mover_status(_args: UnraidMoverStatusArgs, _ctx: &ToolCtx) -> Result<MoverStatus> {
    status_in(Path::new(VAR_INI), Path::new(MOVER_PID))
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidMoverRunArgs {
    /// Only report whether the mover would be started.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct MoverRunOutput {
    /// Running before this call; a running mover is not started again.
    pub already_active: bool,
    pub applied: String,
    pub executed: bool,
}

/// Start the mover. Poll `unraid.mover.status` until `active` is false.
#[orca_tool(
    domain = "unraid",
    verb = "mover.run",
    role = "admin",
    execute_gated = false,
    reaches = ["privileged.apply"]
)]
async fn unraid_mover_run(args: UnraidMoverRunArgs, ctx: &ToolCtx) -> Result<MoverRunOutput> {
    require_admin("unraid.mover.run", ctx.caller().as_ref())?;
    let already_active = status_in(Path::new(VAR_INI), Path::new(MOVER_PID))?.active;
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
    fn status_reads_the_emhttp_flag_and_the_pid_file() {
        let f = FakeRoot::new("mover");
        let (ini, pid) = (f.path().join("var.ini"), f.path().join("mover.pid"));
        f.write("var.ini", "shareMoverActive=\"no\"\n");
        assert!(!status_in(&ini, &pid).unwrap().active);
        f.write("mover.pid", "123\n");
        assert!(status_in(&ini, &pid).unwrap().active);
        std::fs::remove_file(&pid).unwrap();
        f.write("var.ini", "shareMoverActive=\"yes\"\n");
        assert!(status_in(&ini, &pid).unwrap().active);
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
