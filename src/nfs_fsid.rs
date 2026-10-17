//! `unraid.nfs.fsids` / `unraid.nfs.fsids.set` — NFS fsid uniqueness.
//!
//! Unraid derives a user share's fsid from its name, so two servers with the
//! same share names serve the same fsids and a client mounting both gets
//! `Stale file handle`. The read reports this host's fsids, its duplicates and
//! its server identity (`flashGUID`) so orca can compare across servers. The
//! write assigns each user-share export an fsid hashed from (flashGUID, share):
//! unique across servers with overwhelming probability, and stable, so re-runs
//! change nothing.
//!
//! Writes go through emhttp's NFS Security form (`changeShareSecurityNFS`)
//! over its local socket, as [`crate::exports`] does, carrying
//! `shareExportNFSFsid`; the result is verified in `/etc/exports` and
//! `sec_nfs.ini`. An export with a client mounted is refused without `force`,
//! since every client of a changed fsid must remount.
//!
//! Executes by default; `dryRun: true` only reports. Admin is required for both.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
use crate::exports;
use crate::share_cache::{self, EMHTTPD_SOCKET, VAR_INI};

const RMTAB: &str = "/var/lib/nfs/rmtab";
const NFSD_CLIENTS: &str = "/proc/fs/nfsd/clients";
const USER_SHARE_PREFIX: &str = "/mnt/user/";
const FSID_BASE: u32 = 1000;
const FSID_SPAN: u32 = 1 << 30;

pub(crate) struct Paths {
    pub exports: PathBuf,
    pub sec_nfs: PathBuf,
    pub var_ini: PathBuf,
    pub rmtab: PathBuf,
    pub nfsd_clients: PathBuf,
}

impl Paths {
    fn live() -> Self {
        Self {
            exports: exports::EXPORTS_FILE.into(),
            sec_nfs: exports::SEC_NFS_INI.into(),
            var_ini: VAR_INI.into(),
            rmtab: RMTAB.into(),
            nfsd_clients: NFSD_CLIENTS.into(),
        }
    }
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FsidExport {
    pub path: String,
    /// User share name; empty for disk and pool exports.
    pub share: String,
    pub fsid: String,
    /// The fsid `unraid.nfs.fsids.set` assigns; empty for non-share exports.
    pub planned_fsid: String,
    /// Clients holding a mount (NFSv3 `rmtab`; every NFSv4 client, which
    /// cannot be attributed to one export).
    pub mounted_by: Vec<String>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FsidDuplicate {
    pub fsid: String,
    pub paths: Vec<String>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FsidReport {
    /// This server's `flashGUID`, the identity planned fsids derive from.
    pub server_id: String,
    pub exports: Vec<FsidExport>,
    pub duplicates: Vec<FsidDuplicate>,
    /// Why client mounts could not be read; empty when they were.
    pub mounts_unknown: String,
}

fn fnv1a(s: &str) -> u32 {
    s.bytes().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// Deterministic fsids for `shares`, avoiding `reserved` and each other.
/// Shares are placed in name order, so the result depends only on the inputs.
pub(crate) fn plan_fsids(
    server_id: &str,
    shares: &BTreeSet<String>,
    reserved: &BTreeSet<u32>,
) -> BTreeMap<String, u32> {
    let mut used = reserved.clone();
    let mut out = BTreeMap::new();
    for share in shares {
        let mut off = fnv1a(&format!("{server_id}/{share}")) % FSID_SPAN;
        while used.contains(&(FSID_BASE + off)) {
            off = (off + 1) % FSID_SPAN;
        }
        used.insert(FSID_BASE + off);
        out.insert(share.clone(), FSID_BASE + off);
    }
    out
}

fn server_id(var_ini: &Path) -> Result<String> {
    let text =
        fs::read_to_string(var_ini).map_err(|e| anyhow!("read {}: {e}", var_ini.display()))?;
    share_cache::parse_ini(&text)
        .into_iter()
        .find_map(|(_, kv)| kv.get("flashGUID").cloned())
        .filter(|g| !g.is_empty())
        .ok_or_else(|| anyhow!("no flashGUID in {}", var_ini.display()))
}

/// Clients per export path from `rmtab` (`client:path:0xcount`, count 0 =
/// unmounted), plus every NFSv4 client address.
fn mounts(
    rmtab: &Path,
    nfsd_clients: &Path,
) -> (BTreeMap<String, Vec<String>>, Vec<String>, String) {
    let mut by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unknown = Vec::new();
    match fs::read_to_string(rmtab) {
        Ok(text) => {
            for line in text.lines() {
                let mut it = line.splitn(3, ':');
                let (Some(c), Some(p), count) = (it.next(), it.next(), it.next()) else {
                    continue;
                };
                if count.is_some_and(|n| n.trim() == "0x00000000") {
                    continue;
                }
                let v = by_path.entry(p.to_string()).or_default();
                if !v.iter().any(|x| x == c) {
                    v.push(c.to_string());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => unknown.push(format!("read {}: {e}", rmtab.display())),
    }
    let mut v4 = Vec::new();
    match fs::read_dir(nfsd_clients) {
        Ok(dir) => {
            for d in dir.flatten() {
                let info = d.path().join("info");
                match fs::read_to_string(&info) {
                    Ok(t) => {
                        if let Some(a) = t.lines().find_map(|l| l.strip_prefix("address:")) {
                            let a = a.trim().trim_matches('"');
                            let host = a.rsplit_once(':').map_or(a, |(h, _)| h);
                            v4.push(format!("nfsv4:{host}"));
                        }
                    }
                    Err(e) => unknown.push(format!("read {}: {e}", info.display())),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => unknown.push(format!("read {}: {e}", nfsd_clients.display())),
    }
    v4.sort();
    v4.dedup();
    (by_path, v4, unknown.join("; "))
}

pub(crate) fn report_in(p: &Paths) -> Result<FsidReport> {
    let server_id = server_id(&p.var_ini)?;
    let text =
        fs::read_to_string(&p.exports).map_err(|e| anyhow!("read {}: {e}", p.exports.display()))?;
    let parsed: Vec<_> = text
        .lines()
        .filter_map(crate::nfs_hygiene::parse_line)
        .collect();
    let share_of = |path: &str| {
        path.strip_prefix(USER_SHARE_PREFIX)
            .filter(|s| !s.is_empty() && !s.contains('/'))
            .map(str::to_string)
    };
    let shares: BTreeSet<String> = parsed.iter().filter_map(|e| share_of(&e.path)).collect();
    let reserved: BTreeSet<u32> = parsed
        .iter()
        .filter(|e| share_of(&e.path).is_none())
        .filter_map(|e| e.fsid.as_deref()?.parse().ok())
        .collect();
    let plan = plan_fsids(&server_id, &shares, &reserved);
    let (by_path, v4, mounts_unknown) = mounts(&p.rmtab, &p.nfsd_clients);
    let mut by_fsid: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let exports = parsed
        .iter()
        .map(|e| {
            let fsid = e.fsid.clone().unwrap_or_default();
            if !fsid.is_empty() {
                by_fsid
                    .entry(fsid.clone())
                    .or_default()
                    .push(e.path.clone());
            }
            let share = share_of(&e.path).unwrap_or_default();
            let mut mounted_by = by_path.get(&e.path).cloned().unwrap_or_default();
            mounted_by.extend(v4.iter().cloned());
            FsidExport {
                planned_fsid: plan.get(&share).map(u32::to_string).unwrap_or_default(),
                path: e.path.clone(),
                share,
                fsid,
                mounted_by,
            }
        })
        .collect();
    let duplicates = by_fsid
        .into_iter()
        .filter(|(_, p)| p.len() > 1)
        .map(|(fsid, paths)| FsidDuplicate { fsid, paths })
        .collect();
    Ok(FsidReport {
        server_id,
        exports,
        duplicates,
        mounts_unknown,
    })
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidNfsFsidsArgs {}

/// Report this host's NFS fsids, duplicates among them, the fsid each user
/// share would be assigned, and which clients hold mounts.
#[orca_tool(domain = "unraid", verb = "nfs.fsids")]
async fn unraid_nfs_fsids(_args: UnraidNfsFsidsArgs, _ctx: &ToolCtx) -> Result<FsidReport> {
    tokio::task::spawn_blocking(|| report_in(&Paths::live())).await?
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FsidChange {
    pub share: String,
    pub path: String,
    pub from: String,
    pub to: String,
    /// Clients that must remount once this applies.
    pub mounted_by: Vec<String>,
    /// Why this change is not applied; empty when it is (or would be).
    pub refused: String,
}

pub(crate) fn plan_changes(
    report: &FsidReport,
    share: Option<&str>,
    force: bool,
) -> Vec<FsidChange> {
    report
        .exports
        .iter()
        .filter(|e| !e.share.is_empty() && e.fsid != e.planned_fsid)
        .filter(|e| share.is_none_or(|s| s == e.share))
        .map(|e| {
            let refused = if force {
                String::new()
            } else if !e.mounted_by.is_empty() {
                format!(
                    "mounted by {}; their handles go stale (pass force and remount them)",
                    e.mounted_by.join(", ")
                )
            } else if !report.mounts_unknown.is_empty() {
                format!(
                    "client mounts unknown ({}); pass force to change anyway",
                    report.mounts_unknown
                )
            } else {
                String::new()
            };
            FsidChange {
                share: e.share.clone(),
                path: e.path.clone(),
                from: e.fsid.clone(),
                to: e.planned_fsid.clone(),
                mounted_by: e.mounted_by.clone(),
                refused,
            }
        })
        .collect()
}

/// Set `share`'s fsid through emhttp's NFS Security form, keeping its export
/// and security as they are, then verify both took effect and nothing else.
pub(crate) fn apply_in(
    p: &Paths,
    change: &FsidChange,
    post: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<String> {
    let _guard = share_cache::emhttp_write_lock();
    let share = &change.share;
    let before = exports::sec_nfs(&p.sec_nfs, share)?;
    let get = |kv: &BTreeMap<String, String>, k: &str| kv.get(k).cloned().unwrap_or_default();
    let form = [
        ("shareName", share.clone()),
        ("shareExportNFS", get(&before, "export")),
        ("shareSecurityNFS", get(&before, "security")),
        ("shareExportNFSFsid", change.to.clone()),
        ("changeShareSecurityNFS", "Apply".into()),
    ];
    post(&exports::nfs_body(
        &form,
        &share_cache::read_csrf(&p.var_ini)?,
    ))?;
    let live =
        fs::read_to_string(&p.exports).map_err(|e| anyhow!("read {}: {e}", p.exports.display()))?;
    let got = exports::live_groups(&live, &change.path).and_then(|(d, _)| {
        d.iter()
            .find_map(|o| o.strip_prefix("fsid=").map(str::to_string))
    });
    let mut problems = Vec::new();
    if got.as_deref() != Some(change.to.as_str()) {
        problems.push(format!("live fsid is {got:?}, wanted {}", change.to));
    }
    let after = exports::sec_nfs(&p.sec_nfs, share)?;
    for k in ["export", "security", "hostList"] {
        if before.get(k) != after.get(k) {
            problems.push(format!(
                "{k} changed: {:?} -> {:?}",
                before.get(k),
                after.get(k)
            ));
        }
    }
    if !problems.is_empty() {
        bail!(
            "fsid write for {share} not applied cleanly: {}",
            problems.join("; ")
        );
    }
    Ok(format!("{share}: fsid {} -> {}", change.from, change.to))
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidNfsFsidsSetArgs {
    /// Only this user share; every user-share export when omitted.
    #[arg(long)]
    #[serde(default)]
    pub share: Option<String>,
    /// Change fsids even on exports with mounted (or unknown) clients.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub force: bool,
    /// Only report what would change.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FsidSetOutput {
    pub server_id: String,
    pub changes: Vec<FsidChange>,
    /// One line per change applied and verified; empty for a dry run.
    pub applied: Vec<String>,
    pub executed: bool,
}

pub(crate) fn set_in(
    p: &Paths,
    args: &UnraidNfsFsidsSetArgs,
    post: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<FsidSetOutput> {
    let report = report_in(p)?;
    if let Some(s) = args.share.as_deref()
        && !report.exports.iter().any(|e| e.share == s)
    {
        bail!("no NFS export for share '{s}'");
    }
    let changes = plan_changes(&report, args.share.as_deref(), args.force);
    let mut applied = Vec::new();
    if !args.dry_run {
        for c in changes.iter().filter(|c| c.refused.is_empty()) {
            applied.push(apply_in(p, c, post)?);
        }
    }
    Ok(FsidSetOutput {
        server_id: report.server_id,
        changes,
        applied,
        executed: !args.dry_run,
    })
}

/// Assign every user-share NFS export its deterministic fsid, live through
/// emhttp. Exports with mounted clients are refused without `force`.
/// `dryRun: true` only reports; admin is required for both.
#[orca_tool(
    domain = "unraid",
    verb = "nfs.fsids.set",
    role = "admin",
    data_mutation = true,
    execute_gated = false
)]
async fn unraid_nfs_fsids_set(args: UnraidNfsFsidsSetArgs, ctx: &ToolCtx) -> Result<FsidSetOutput> {
    require_admin("unraid.nfs.fsids.set", ctx.caller().as_ref())?;
    tokio::task::spawn_blocking(move || {
        set_in(&Paths::live(), &args, &mut |body| {
            exports::emhttp_post(Path::new(EMHTTPD_SOCKET), body, exports::EMHTTP_TIMEOUT)
        })
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    const EXPORTS: &str = "\
\"/mnt/user/backups\" -fsid=106,async,no_subtree_check 10.0.0.0/24(rw)
\"/mnt/user/pbs\" -fsid=106,async,no_subtree_check 10.0.0.17(rw,no_root_squash)
/mnt/disk1 10.0.0.0/24(rw,fsid=1)
";

    const SEC_NFS: &str = "[\"backups\"]\nexport=\"e\"\nsecurity=\"public\"\nhostList=\"\"\n\
        [\"pbs\"]\nexport=\"e\"\nsecurity=\"private\"\nhostList=\"10.0.0.17(rw,no_root_squash)\"\n";

    fn fake(rmtab: &str) -> FakeRoot {
        let f = FakeRoot::new("nfsfsid");
        f.write("exports", EXPORTS)
            .write("sec_nfs.ini", SEC_NFS)
            .write(
                "var.ini",
                "flashGUID=\"0781-5571-AAAA\"\ncsrf_token=\"TOK\"\n",
            )
            .write("rmtab", rmtab);
        f
    }

    fn paths(f: &FakeRoot) -> Paths {
        Paths {
            exports: f.path().join("exports"),
            sec_nfs: f.path().join("sec_nfs.ini"),
            var_ini: f.path().join("var.ini"),
            rmtab: f.path().join("rmtab"),
            nfsd_clients: f.path().join("clients"),
        }
    }

    fn args(share: Option<&str>, force: bool, dry_run: bool) -> UnraidNfsFsidsSetArgs {
        UnraidNfsFsidsSetArgs {
            share: share.map(Into::into),
            force,
            dry_run,
        }
    }

    fn planned(f: &FakeRoot, share: &str) -> String {
        report_in(&paths(f))
            .unwrap()
            .exports
            .into_iter()
            .find(|e| e.share == share)
            .unwrap()
            .planned_fsid
    }

    fn emhttp_sets_fsids(f: &FakeRoot) -> impl FnMut(&str) -> Result<()> + '_ {
        move |body| {
            let share = body
                .split('&')
                .find_map(|kv| kv.strip_prefix("shareName="))
                .unwrap();
            let fsid = body
                .split('&')
                .find_map(|kv| kv.strip_prefix("shareExportNFSFsid="))
                .unwrap();
            let path = f.path().join("exports");
            let text = fs::read_to_string(&path).unwrap();
            let out: String = text
                .lines()
                .map(|l| {
                    if l.starts_with(&format!("\"/mnt/user/{share}\"")) {
                        let (head, rest) = l.split_once(" -fsid=").unwrap();
                        let rest = rest.split_once(',').unwrap().1;
                        format!("{head} -fsid={fsid},{rest}\n")
                    } else {
                        format!("{l}\n")
                    }
                })
                .collect();
            fs::write(path, out).unwrap();
            Ok(())
        }
    }

    #[test]
    fn duplicate_fsids_are_reported_with_server_identity() {
        let f = fake("");
        let r = report_in(&paths(&f)).unwrap();
        assert_eq!(r.server_id, "0781-5571-AAAA");
        assert_eq!(
            r.duplicates,
            vec![FsidDuplicate {
                fsid: "106".into(),
                paths: vec!["/mnt/user/backups".into(), "/mnt/user/pbs".into()],
            }]
        );
        let disk = r.exports.iter().find(|e| e.path == "/mnt/disk1").unwrap();
        assert_eq!(disk.planned_fsid, "");
    }

    #[test]
    fn assignment_is_deterministic_per_server_and_avoids_reserved() {
        let shares: BTreeSet<String> = ["backups", "data", "pbs"].map(String::from).into();
        let none = BTreeSet::new();
        let a = plan_fsids("willow-guid", &shares, &none);
        assert_eq!(a, plan_fsids("willow-guid", &shares, &none));
        assert_ne!(a, plan_fsids("maple-guid", &shares, &none));
        let distinct: BTreeSet<_> = a.values().collect();
        assert_eq!(distinct.len(), 3);
        let taken: BTreeSet<u32> = [a["data"]].into();
        let b = plan_fsids("willow-guid", &shares, &taken);
        assert_ne!(b["data"], a["data"]);
        assert!(b.values().all(|v| *v >= FSID_BASE));
    }

    #[test]
    fn rerun_after_apply_changes_nothing() {
        let f = fake("");
        let mut post = emhttp_sets_fsids(&f);
        let first = set_in(&paths(&f), &args(None, false, false), &mut post).unwrap();
        assert_eq!(first.applied.len(), 2);
        let mut post = emhttp_sets_fsids(&f);
        let second = set_in(&paths(&f), &args(None, false, false), &mut post).unwrap();
        assert!(second.changes.is_empty());
        assert!(report_in(&paths(&f)).unwrap().duplicates.is_empty());
    }

    #[test]
    fn mounted_export_is_refused_without_force() {
        let f = fake("10.0.0.17:/mnt/user/pbs:0x00000001\n10.0.0.9:/mnt/user/backups:0x00000000\n");
        let mut post = emhttp_sets_fsids(&f);
        let out = set_in(&paths(&f), &args(None, false, false), &mut post).unwrap();
        assert_eq!(out.applied.len(), 1);
        assert!(out.applied[0].starts_with("backups:"));

        let f = fake("10.0.0.17:/mnt/user/pbs:0x00000001\n");
        let mut post = emhttp_sets_fsids(&f);
        let out = set_in(&paths(&f), &args(Some("pbs"), false, false), &mut post).unwrap();
        assert_eq!(out.changes[0].mounted_by, vec!["10.0.0.17".to_string()]);
        assert!(out.changes[0].refused.contains("10.0.0.17"));
        assert!(out.applied.is_empty());

        let mut post = emhttp_sets_fsids(&f);
        let out = set_in(&paths(&f), &args(Some("pbs"), true, false), &mut post).unwrap();
        assert_eq!(out.applied.len(), 1);
        assert_eq!(planned(&f, "pbs"), out.changes[0].to);
    }

    #[test]
    fn nfsv4_clients_block_every_export() {
        let f = fake("");
        f.write(
            "clients/7/info",
            "clientid: 0x1\naddress: \"10.0.0.5:801\"\n",
        );
        let out = set_in(&paths(&f), &args(None, false, true), &mut |_| Ok(())).unwrap();
        assert!(
            out.changes
                .iter()
                .all(|c| c.mounted_by == ["nfsv4:10.0.0.5"])
        );
        assert!(out.changes.iter().all(|c| !c.refused.is_empty()));
    }

    #[test]
    fn dry_run_plans_but_never_posts() {
        let f = fake("");
        let mut posted = false;
        let out = set_in(&paths(&f), &args(None, false, true), &mut |_| {
            posted = true;
            Ok(())
        })
        .unwrap();
        assert!(!posted);
        assert!(!out.executed);
        assert_eq!(out.changes.len(), 2);
        assert!(out.applied.is_empty());
        assert_eq!(
            fs::read_to_string(f.path().join("exports")).unwrap(),
            EXPORTS
        );
    }

    #[test]
    fn write_emhttp_ignored_is_an_error() {
        let f = fake("");
        let err = set_in(
            &paths(&f),
            &args(Some("pbs"), false, false),
            &mut |_| Ok(()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("live fsid is Some(\"106\")"), "{err}");
    }

    #[test]
    fn form_keeps_export_and_security() {
        let f = fake("");
        let mut body = String::new();
        let result = set_in(&paths(&f), &args(Some("pbs"), false, false), &mut |b| {
            body = b.to_string();
            Ok(())
        });
        assert!(result.is_err());
        assert!(body.contains("shareExportNFS=e&shareSecurityNFS=private"));
        assert!(body.contains("changeShareSecurityNFS=Apply"));
        assert!(body.ends_with("csrf_token=TOK"));
    }
}
