//! `unraid.share.detail` / `unraid.share.update` — a user share's storage
//! placement as Unraid 7's Share settings page shows it: primary storage,
//! secondary storage and mover action, with the bytes the share holds on each
//! pool and on the array.
//!
//! emhttp stores placement as three cfg fields, mapped here both ways:
//!
//! | primary | secondary | mover action       | useCache | cachePool | cachePool2 |
//! |---------|-----------|--------------------|----------|-----------|------------|
//! | array   | none      | none               | no       | (kept)    | (kept)     |
//! | pool    | none      | none               | only     | pool      | ""         |
//! | pool    | array     | primaryToSecondary | yes      | pool      | ""         |
//! | pool    | array     | secondaryToPrimary | prefer   | pool      | ""         |
//! | pool    | pool2     | either             | yes/prefer | pool    | pool2      |
//!
//! Writes go through [`PrivilegedOp::SetShareCache`], the verified
//! `cmdEditShare` path, which re-checks as root that the dropped disks and
//! pools are still empty right before writing.
//!
//! `/mnt/user` combines every disk and pool, so files on a location the
//! placement no longer names stay visible there, but the mover only moves
//! between the primary and secondary: they are left where they are. Such a
//! placement is refused with a plan: point the mover at that location, run it,
//! and apply the placement once the location is empty.

use std::collections::BTreeMap;
use std::fs::DirEntry;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
use crate::docker_adopt::privileged::{self, PrivilegedOp};
use crate::share_cache::{self, SHARES_INI, ShareCacheRequest};
use crate::smb_share_write::validate_share_name;

/// emhttp's per-disk state: `type="Data"` for array disks, `"Cache"` for pools.
const DISKS_INI: &str = "/var/local/emhttp/disks.ini";
const MNT: &str = "/mnt";
const MOUNTS: &str = "/proc/mounts";
pub const ARRAY: &str = "array";
pub const NONE: &str = "none";
const TO_SECONDARY: &str = "primaryToSecondary";
const TO_PRIMARY: &str = "secondaryToPrimary";
const PAUSE_OPEN_FILES: &str = "pause clients holding the share's files open (e.g. Time Machine backups; the mover skips open files)";

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Placement {
    #[orca(description = "`array` or a pool name.")]
    pub primary: String,
    #[orca(description = "`none`, `array` or a pool name.")]
    pub secondary: String,
    #[orca(description = "`none`, `primaryToSecondary` or `secondaryToPrimary`.")]
    pub mover_action: String,
}

impl Placement {
    pub fn from_settings(use_cache: &str, pool: &str, pool2: &str) -> Self {
        let secondary = if pool2.is_empty() { ARRAY } else { pool2 };
        let (primary, secondary, mover) = match use_cache {
            "only" => (pool, NONE, NONE),
            "yes" => (pool, secondary, TO_SECONDARY),
            "prefer" => (pool, secondary, TO_PRIMARY),
            _ => (ARRAY, NONE, NONE),
        };
        Self {
            primary: primary.into(),
            secondary: secondary.into(),
            mover_action: mover.into(),
        }
    }

    /// `(useCache, cachePool, cachePool2)`; `None` leaves a field as it is.
    fn to_settings(
        &self,
        pools: &[String],
    ) -> Result<(&'static str, Option<String>, Option<String>)> {
        let known_pool = |p: &str| -> Result<()> {
            // Pools are found by their mounts, and every pool unmounts with the array.
            if pools.is_empty() {
                bail!("the array is not started: no pool is mounted");
            }
            if !pools.iter().any(|x| x == p) {
                bail!("unknown pool '{p}' (pools: {})", pools.join(", "));
            }
            Ok(())
        };
        if self.primary == ARRAY {
            if self.secondary != NONE || self.mover_action != NONE {
                bail!("primary 'array' takes secondary 'none' and moverAction 'none'");
            }
            return Ok(("no", None, None));
        }
        known_pool(&self.primary)?;
        let pool = Some(self.primary.clone());
        if self.secondary == NONE {
            if self.mover_action != NONE {
                bail!("secondary 'none' takes moverAction 'none'");
            }
            return Ok(("only", pool, Some(String::new())));
        }
        let pool2 = if self.secondary == ARRAY {
            String::new()
        } else if self.secondary == self.primary {
            bail!("secondary must differ from primary");
        } else {
            known_pool(&self.secondary)?;
            self.secondary.clone()
        };
        let mode = match self.mover_action.as_str() {
            TO_SECONDARY => "yes",
            TO_PRIMARY => "prefer",
            m => bail!("a secondary needs moverAction {TO_SECONDARY} or {TO_PRIMARY}, not '{m}'"),
        };
        Ok((mode, pool, Some(pool2)))
    }

    /// The locations the share may hold files on.
    fn locations(&self) -> Vec<&str> {
        [self.primary.as_str(), self.secondary.as_str()]
            .into_iter()
            .filter(|l| *l != NONE)
            .collect()
    }
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocationUsage {
    #[orca(description = "A pool name, or `array` for all array disks together.")]
    pub location: String,
    pub bytes: u64,
    pub files: u64,
    #[orca(description = "The walk hit its time limit: `bytes` and `files` are a lower bound.")]
    pub truncated: bool,
}

/// Array disk names and pool names. `disks.ini` lists every device of a
/// multi-device pool as `type="Cache"` (`cache`, `cache2`, ...), so a pool is a
/// `Cache` entry that is also mounted at `<mnt>/<name>`.
fn read_disks(host: &Host) -> Result<(Vec<String>, Vec<String>)> {
    let read =
        |p: &Path| std::fs::read_to_string(p).map_err(|e| anyhow!("read {}: {e}", p.display()));
    let mounts = plugin_toolkit::storage::mount_table::parse_linux_proc_mounts(&read(host.mounts)?);
    let mounted = |name: &str| {
        let at = host.mnt.join(name);
        mounts.iter().any(|m| Path::new(&m.mountpoint) == at)
    };
    let (mut array, mut pools) = (Vec::new(), Vec::new());
    for (name, kv) in share_cache::parse_ini(&read(host.disks_ini)?)
        .into_iter()
        .skip(1)
    {
        match kv.get("type").map(String::as_str) {
            Some("Data") => array.push(name),
            Some("Cache") if mounted(&name) => pools.push(name),
            _ => {}
        }
    }
    Ok((array, pools))
}

/// How long one walk of a share's files may run before it is abandoned.
const WALK_LIMIT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// Every file's bytes, for `share.detail`.
    Full,
    /// Stop at the first file: enough to know a location is not empty.
    FirstFile,
}

#[derive(Debug, Clone, Copy)]
struct Walker {
    walk: Walk,
    deadline: Instant,
    now: fn() -> Instant,
}

impl Walker {
    fn new(walk: Walk) -> Self {
        Self {
            walk,
            deadline: Instant::now() + WALK_LIMIT,
            now: Instant::now,
        }
    }

    /// Past the deadline a `Full` walk marks `counts` truncated; a
    /// `FirstFile` walk fails.
    fn out_of_time(&self, dir: &Path, counts: &mut Tally) -> Result<bool> {
        if (self.now)() < self.deadline {
            return Ok(false);
        }
        if self.walk == Walk::FirstFile {
            bail!("walking {} took longer than {WALK_LIMIT:?}", dir.display());
        }
        counts.truncated = true;
        Ok(true)
    }
}

/// `None` for a path removed since it was listed.
fn unless_vanished<T>(r: std::io::Result<T>, what: &str, path: &Path) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("{what} {}: {e}", path.display()),
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    bytes: u64,
    files: u64,
    truncated: bool,
}

/// Apparent bytes and regular-file count under `root`, symlinks not
/// followed. Anything missing, or removed mid-walk, holds nothing. Pending
/// directories sit on an explicit stack, so tree depth never grows the
/// thread's stack.
/// A `Full` walk past its deadline stops with what it counted so far; a
/// `FirstFile` walk fails, since "no file found" would not be an answer.
fn tally(root: &Path, w: Walker) -> Result<Tally> {
    let mut counts = Tally::default();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        if w.out_of_time(&dir, &mut counts)? {
            break;
        }
        if let Some(entries) = unless_vanished(std::fs::read_dir(&dir), "read", &dir)? {
            tally_entries(&dir, entries, w, &mut counts, &mut dirs)?;
        }
        if counts.truncated || (w.walk == Walk::FirstFile && counts.files > 0) {
            break;
        }
    }
    Ok(counts)
}

/// Adds `dir`'s files to `counts` and pushes its subdirectories onto `dirs`.
fn tally_entries(
    dir: &Path,
    entries: impl IntoIterator<Item = std::io::Result<DirEntry>>,
    w: Walker,
    counts: &mut Tally,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    for entry in entries {
        if w.out_of_time(dir, counts)? {
            break;
        }
        let Some(entry) = unless_vanished(entry, "read", dir)? else {
            continue;
        };
        let path = entry.path();
        let Some(meta) = unless_vanished(std::fs::symlink_metadata(&path), "stat", &path)? else {
            continue;
        };
        if meta.is_dir() {
            dirs.push(path);
            continue;
        }
        counts.bytes += meta.len();
        counts.files += 1;
        if w.walk == Walk::FirstFile {
            break;
        }
    }
    Ok(())
}

/// What `share` holds on `location`, summed over `disks` (all array disks for
/// `array`, else the pool itself).
fn usage_of(
    mnt: &Path,
    share: &str,
    location: &str,
    disks: &[String],
    w: Walker,
) -> Result<LocationUsage> {
    let mut usage = LocationUsage {
        location: location.into(),
        bytes: 0,
        files: 0,
        truncated: false,
    };
    for disk in disks {
        let t = tally(&mnt.join(disk).join(share), w)?;
        usage.bytes += t.bytes;
        usage.files += t.files;
        usage.truncated |= t.truncated;
        if w.walk == Walk::FirstFile && usage.files > 0 {
            break;
        }
    }
    Ok(usage)
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShareDetail {
    pub share: String,
    pub placement: Placement,
    pub use_cache: String,
    pub cache_pool: String,
    pub cache_pool2: String,
    pub usage: Vec<LocationUsage>,
    #[orca(
        description = "A location's walk hit its time limit: its `bytes` and `files` are a lower bound."
    )]
    pub truncated: bool,
}

/// Where emhttp's files live; one value per host, a temp tree in tests.
struct Host<'a> {
    shares_ini: &'a Path,
    disks_ini: &'a Path,
    mounts: &'a Path,
    mnt: &'a Path,
}

fn live() -> Host<'static> {
    Host {
        shares_ini: Path::new(SHARES_INI),
        disks_ini: Path::new(DISKS_INI),
        mounts: Path::new(MOUNTS),
        mnt: Path::new(MNT),
    }
}

/// A share's placement settings and the disks and pools it may sit on.
struct Share {
    placement: Placement,
    use_cache: String,
    cache_pool: String,
    cache_pool2: String,
    array: Vec<String>,
    pools: Vec<String>,
}

impl Share {
    fn disks_of(&self, location: &str) -> Vec<String> {
        if location == ARRAY {
            self.array.clone()
        } else {
            vec![location.to_string()]
        }
    }
}

fn share_in(host: &Host, share: &str) -> Result<Share> {
    validate_share_name(share)?;
    let text = std::fs::read_to_string(host.shares_ini)
        .map_err(|e| anyhow!("read {}: {e}", host.shares_ini.display()))?;
    let sections = share_cache::parse_ini(&text);
    let kv: &BTreeMap<String, String> = sections
        .iter()
        .skip(1)
        .find(|(s, _)| s == share)
        .map(|(_, kv)| kv)
        .ok_or_else(|| anyhow!("no share '{share}' in {}", host.shares_ini.display()))?;
    let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
    let (use_cache, cache_pool, cache_pool2) =
        (get("useCache"), get("cachePool"), get("cachePool2"));
    let (array, pools) = read_disks(host)?;
    Ok(Share {
        placement: Placement::from_settings(&use_cache, &cache_pool, &cache_pool2),
        use_cache,
        cache_pool,
        cache_pool2,
        array,
        pools,
    })
}

fn detail_in(host: &Host, share: &str) -> Result<ShareDetail> {
    detail_with(host, share, Walker::new(Walk::Full))
}

fn detail_with(host: &Host, share: &str, w: Walker) -> Result<ShareDetail> {
    let s = share_in(host, share)?;
    let usage = s
        .pools
        .iter()
        .map(String::as_str)
        .chain([ARRAY])
        .map(|loc| usage_of(host.mnt, share, loc, &s.disks_of(loc), w))
        .collect::<Result<Vec<LocationUsage>>>()?;
    Ok(ShareDetail {
        truncated: usage.iter().any(|u| u.truncated),
        share: share.into(),
        placement: s.placement,
        use_cache: s.use_cache,
        cache_pool: s.cache_pool,
        cache_pool2: s.cache_pool2,
        usage,
    })
}

/// Refuse when any of `disks` under `/mnt` holds a file of `share`; the
/// privileged write re-checks this right before applying a placement.
pub(crate) fn require_empty(share: &str, disks: &[String]) -> Result<()> {
    require_empty_in(Path::new(MNT), share, disks)
}

fn require_empty_in(mnt: &Path, share: &str, disks: &[String]) -> Result<()> {
    validate_share_name(share)?;
    let w = Walker::new(Walk::FirstFile);
    for disk in disks {
        if disk.is_empty() || disk.contains('/') || disk.starts_with('.') {
            bail!("invalid disk name '{disk}'");
        }
        if tally(&mnt.join(disk).join(share), w)?.files > 0 {
            bail!(
                "'{share}' has files on {disk}, which the new placement does not use; nothing was changed"
            );
        }
    }
    Ok(())
}

/// Headroom past [`WALK_LIMIT`] for the work around the walk itself.
const WALK_SLACK: Duration = Duration::from_secs(15);

/// Locations with a walk still running on a blocking thread, including walks
/// the caller stopped waiting for: a timed-out walk's thread stays blocked on
/// the wedged disk, so a new walk of it is refused rather than piling up.
static WALKING: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Holds `location` in [`WALKING`] until the walk's thread returns.
struct Walking(String);

impl Walking {
    fn claim(location: &str) -> Result<Self> {
        let mut walking = WALKING.lock().unwrap_or_else(|e| e.into_inner());
        if !walking.insert(location.to_string()) {
            bail!("a previous walk of {location} is still running (disk may be unresponsive)");
        }
        Ok(Self(location.to_string()))
    }
}

impl Drop for Walking {
    fn drop(&mut self) {
        WALKING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// The share's files are walked on a blocking thread. A `stat` hung on a
/// wedged disk never reaches the walk's own deadline check, so the caller
/// stops waiting after [`WALK_LIMIT`] plus slack regardless.
pub(crate) async fn off_reactor<T: Send + 'static>(
    location: &str,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let walking = Walking::claim(location)?;
    within(WALK_LIMIT + WALK_SLACK, async {
        tokio::task::spawn_blocking(move || {
            let _walking = walking;
            f()
        })
        .await?
    })
    .await
}

async fn within<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| anyhow!("walking the share's files did not finish within {limit:?}"))?
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidShareDetailArgs {
    #[orca(description = "User share name (`/mnt/user/<share>`).")]
    pub share: String,
}

#[orca_tool(
    id = "01a2924d-bf16-7138-8644-7369e3b414b3",
    domain = "unraid",
    verb = "share.detail",
    description = "A share's primary and secondary storage, mover action, and the bytes it holds on each pool and on the array."
)]
async fn unraid_share_detail(args: UnraidShareDetailArgs, _ctx: &ToolCtx) -> Result<ShareDetail> {
    let share = args.share.clone();
    off_reactor(&share, move || detail_in(&live(), &args.share)).await
}

#[orca_struct(args)]
#[derive(Clone)]
#[serde(rename_all = "camelCase")]
pub struct UnraidShareUpdateArgs {
    #[orca(description = "User share name (`/mnt/user/<share>`).")]
    #[arg(long)]
    pub share: String,
    #[orca(
        description = "`array` or a pool name; the current primary when omitted. Giving `primary` without `secondary`/`moverAction` sets them to none."
    )]
    #[arg(long)]
    #[serde(default)]
    pub primary: Option<String>,
    #[orca(
        description = "`none`, `array` or a pool name. When omitted: `none` if `primary` is given, else the current secondary."
    )]
    #[arg(long)]
    #[serde(default)]
    pub secondary: Option<String>,
    #[orca(
        description = "`none`, `primaryToSecondary` or `secondaryToPrimary`. When omitted: `none` if `primary` is given, else the current mover action."
    )]
    #[arg(long)]
    #[serde(default)]
    pub mover_action: Option<String>,
    #[orca(
        description = "Minimum free space, in KiB, a disk must keep for new files to land on it; left as it is when omitted."
    )]
    #[arg(long)]
    #[serde(default)]
    pub floor_kib: Option<u64>,
    #[orca(description = "Only report what would change.")]
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ShareUpdateOutput {
    #[orca(description = "The share's placement before this call.")]
    pub current: Placement,
    #[orca(description = "The placement the call applies (or would).")]
    pub target: Placement,
    #[orca(description = "The cfg fields set (or that would be).")]
    pub changes: Vec<String>,
    #[orca(description = "Why the placement was not applied: files would be left behind.")]
    pub blocked: Option<String>,
    #[orca(description = "The calls that apply the placement safely, when blocked.")]
    pub plan: Vec<String>,
    #[orca(description = "What applying the placement reported; empty when it was not applied.")]
    pub applied: String,
    #[orca(
        description = "The placement was applied by this call; false for a dry run or when blocked."
    )]
    pub executed: bool,
}

/// The steps that empty `stranded` into the target before applying it.
fn safe_plan(args: &UnraidShareUpdateArgs, stranded: &str, target: &Placement) -> Vec<String> {
    let share = &args.share;
    let staging = if stranded == ARRAY {
        format!(
            "primary={} secondary={ARRAY} moverAction={TO_PRIMARY}",
            target.primary
        )
    } else {
        format!(
            "primary={} secondary={} moverAction={TO_SECONDARY}",
            stranded, target.primary
        )
    };
    vec![
        format!("unraid.share.update share={share} {staging}"),
        format!("{PAUSE_OPEN_FILES}, then unraid.mover.run"),
        "unraid.mover.status (repeat until active=false)".into(),
        format!("unraid.share.detail share={share} (until {stranded} shows files=0)"),
        same_update(args),
    ]
}

#[derive(Debug)]
struct Planned {
    current: Placement,
    target: Placement,
    req: ShareCacheRequest,
    op: PrivilegedOp,
    blocked: Option<String>,
    plan: Vec<String>,
}

/// The update, re-run as given.
fn same_update(args: &UnraidShareUpdateArgs) -> String {
    let mut call = format!("unraid.share.update share={}", args.share);
    // With a primary given, an omitted secondary or mover action means `none`.
    let implied_none = |v: &str| args.primary.is_some() && v == NONE;
    let fields = [
        ("primary", args.primary.as_deref()),
        ("secondary", args.secondary.as_deref()),
        ("moverAction", args.mover_action.as_deref()),
    ];
    for (key, value) in fields {
        if let Some(v) = value.filter(|v| !implied_none(v)) {
            call += &format!(" {key}={v}");
        }
    }
    if let Some(f) = args.floor_kib {
        call += &format!(" floorKib={f}");
    }
    call
}

impl UnraidShareUpdateArgs {
    fn changes_placement(&self) -> bool {
        self.primary.is_some() || self.secondary.is_some() || self.mover_action.is_some()
    }

    fn target(&self, current: &Placement) -> Placement {
        let or_current = |arg: &Option<String>, cur: &str| {
            arg.clone()
                .unwrap_or_else(|| if self.primary.is_some() { NONE } else { cur }.into())
        };
        Placement {
            primary: self
                .primary
                .clone()
                .unwrap_or_else(|| current.primary.clone()),
            secondary: or_current(&self.secondary, &current.secondary),
            mover_action: or_current(&self.mover_action, &current.mover_action),
        }
    }
}

/// `mover_active` refuses any change: a placement flipped mid-move leaves the
/// mover working against settings it did not start with.
fn plan_in(host: &Host, args: &UnraidShareUpdateArgs, mover_active: bool) -> Result<Planned> {
    let share = share_in(host, &args.share)?;
    let current = share.placement.clone();
    let target = args.target(&current);
    let (use_cache, pool, pool2, dropped) = if args.changes_placement() {
        let (use_cache, pool, pool2) = target.to_settings(&share.pools)?;
        let allowed = target.locations();
        let dropped: Vec<&str> = share
            .pools
            .iter()
            .map(String::as_str)
            .chain([ARRAY])
            .filter(|loc| !allowed.contains(loc))
            .collect();
        (Some(use_cache), pool, pool2, dropped)
    } else {
        (None, None, None, Vec::new())
    };
    let req = ShareCacheRequest::new(&args.share, use_cache, pool.as_deref(), args.floor_kib)?
        .with_cache_pool2(pool2.as_deref())?;
    let op = PrivilegedOp::SetShareCache {
        share: args.share.clone(),
        use_cache: use_cache.map(str::to_string),
        cache_pool: pool,
        cache_pool2: pool2,
        floor_kib: args.floor_kib,
        require_empty: dropped.iter().flat_map(|loc| share.disks_of(loc)).collect(),
    };
    if mover_active {
        return Ok(Planned {
            current,
            target,
            req,
            op,
            blocked: Some("the mover is running".into()),
            plan: vec![
                "unraid.mover.status (repeat until active=false)".into(),
                same_update(args),
            ],
        });
    }
    let w = Walker::new(Walk::FirstFile);
    let mut stranded = Vec::new();
    for loc in dropped {
        if usage_of(host.mnt, &args.share, loc, &share.disks_of(loc), w)?.files > 0 {
            stranded.push(loc);
        }
    }
    let (blocked, plan) = match stranded.as_slice() {
        [] => (None, Vec::new()),
        [one] => (
            Some(format!(
                "'{}' has files on {one}, which the target placement does not use",
                args.share
            )),
            safe_plan(args, one, &target),
        ),
        many => bail!(
            "'{}' has files on {}; move them onto one location before changing placement",
            args.share,
            many.join(", ")
        ),
    };
    Ok(Planned {
        current,
        target,
        req,
        op,
        blocked,
        plan,
    })
}

#[orca_tool(
    id = "01a2924d-bf16-7428-bd15-e4ed932fa205",
    domain = "unraid",
    verb = "share.update",
    role = "admin",
    execute_gated = false,
    reaches = ["privileged.apply"],
    description = "Set a share's primary storage, secondary storage and mover action, live through emhttp. Refused with a plan when files would be left behind."
)]
async fn unraid_share_update(
    args: UnraidShareUpdateArgs,
    ctx: &ToolCtx,
) -> Result<ShareUpdateOutput> {
    require_admin("unraid.share.update", ctx.caller().as_ref())?;
    let a = args.clone();
    let p = off_reactor(&args.share, move || {
        plan_in(&live(), &a, crate::mover::status()?.active)
    })
    .await?;
    let executed = !args.dry_run && p.blocked.is_none();
    let applied = if executed {
        let runner =
            privileged::runner().ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
        runner.run(&p.op).await?
    } else {
        String::new()
    };
    Ok(ShareUpdateOutput {
        changes: p
            .req
            .cfg_updates()
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect(),
        current: p.current,
        target: p.target,
        blocked: p.blocked,
        plan: p.plan,
        applied,
        executed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    const DISKS: &str = "\
[\"parity\"]
type=\"Parity\"
[\"disk1\"]
type=\"Data\"
[\"disk2\"]
type=\"Data\"
[\"cache\"]
type=\"Cache\"
[\"cache2\"]
type=\"Cache\"
[\"nvme\"]
type=\"Cache\"
[\"flash\"]
type=\"Flash\"
";

    const SHARES: &str = "\
[\"tm\"]
name=\"tm\"
useCache=\"only\"
cachePool=\"cache\"
cachePool2=\"\"
";

    fn fake() -> FakeRoot {
        let f = FakeRoot::new("placement");
        let mnt = f.path().join("mnt");
        let m = mnt.display();
        f.write("shares.ini", SHARES)
            .write("disks.ini", DISKS)
            .write(
                "mounts",
                &format!(
                    "/dev/md1p1 {m}/disk1 xfs rw 0 0\n/dev/md2p1 {m}/disk2 xfs rw 0 0\n\
                     /dev/sdb1 {m}/cache btrfs rw 0 0\n/dev/nvme0n1p1 {m}/nvme xfs rw 0 0\n"
                ),
            )
            .mkdir("mnt");
        f
    }

    fn with_host<T>(f: &FakeRoot, go: impl FnOnce(&Host) -> T) -> T {
        let p = f.path();
        let (s, d, mo, m) = (
            p.join("shares.ini"),
            p.join("disks.ini"),
            p.join("mounts"),
            p.join("mnt"),
        );
        go(&Host {
            shares_ini: &s,
            disks_ini: &d,
            mounts: &mo,
            mnt: &m,
        })
    }

    fn update(primary: &str, secondary: &str, mover: &str) -> UnraidShareUpdateArgs {
        UnraidShareUpdateArgs {
            share: "tm".into(),
            primary: Some(primary.into()),
            secondary: Some(secondary.into()),
            mover_action: Some(mover.into()),
            floor_kib: None,
            dry_run: true,
        }
    }

    fn placement(p: &str, s: &str, m: &str) -> Placement {
        Placement {
            primary: p.into(),
            secondary: s.into(),
            mover_action: m.into(),
        }
    }

    #[test]
    fn settings_map_to_placement_and_back() {
        let pools = vec!["cache".to_string(), "nvme".to_string()];
        let cases = [
            ("no", "", "", placement(ARRAY, NONE, NONE)),
            ("only", "cache", "", placement("cache", NONE, NONE)),
            ("yes", "cache", "", placement("cache", ARRAY, TO_SECONDARY)),
            ("prefer", "cache", "", placement("cache", ARRAY, TO_PRIMARY)),
            (
                "yes",
                "cache",
                "nvme",
                placement("cache", "nvme", TO_SECONDARY),
            ),
        ];
        for (mode, pool, pool2, want) in cases {
            assert_eq!(Placement::from_settings(mode, pool, pool2), want, "{mode}");
            let (m, p, p2) = want.to_settings(&pools).unwrap();
            assert_eq!(m, mode);
            if mode != "no" {
                assert_eq!(p.as_deref(), Some(pool));
                assert_eq!(p2.as_deref(), Some(pool2));
            }
        }
    }

    #[test]
    fn invalid_placements_are_refused() {
        let pools = vec!["cache".to_string()];
        let e = |p: Placement| p.to_settings(&pools).unwrap_err().to_string();
        assert!(e(placement(ARRAY, "cache", NONE)).contains("primary 'array'"));
        assert!(e(placement("ssd", NONE, NONE)).contains("unknown pool 'ssd'"));
        assert!(e(placement("cache", NONE, TO_SECONDARY)).contains("secondary 'none'"));
        assert!(e(placement("cache", ARRAY, NONE)).contains("needs moverAction"));
        assert!(e(placement("cache", "cache", TO_SECONDARY)).contains("differ"));
    }

    #[test]
    fn detail_counts_bytes_per_pool_and_across_the_array() {
        let f = fake();
        f.write("mnt/cache/tm/a/b.band", "12345")
            .write("mnt/cache/tm/c", "1")
            .write("mnt/disk1/tm/x", "123")
            .write("mnt/disk2/tm/y/z", "12")
            .write("mnt/disk1/other/q", "999");
        let d = with_host(&f, |h| detail_in(h, "tm")).unwrap();
        assert_eq!(d.placement, placement("cache", NONE, NONE));
        let u = |loc: &str, bytes, files| LocationUsage {
            location: loc.into(),
            bytes,
            files,
            truncated: false,
        };
        assert_eq!(
            d.usage,
            vec![u("cache", 6, 2), u("nvme", 0, 0), u(ARRAY, 5, 2)]
        );
    }

    #[test]
    fn a_multi_device_pool_member_slot_is_not_a_pool() {
        let f = fake();
        let e = with_host(&f, |h| plan_in(h, &update("cache2", NONE, NONE), false)).unwrap_err();
        assert!(
            e.to_string()
                .contains("unknown pool 'cache2' (pools: cache, nvme)"),
            "{e}"
        );
    }

    #[test]
    fn a_stopped_array_is_reported_rather_than_an_unknown_pool() {
        let f = fake();
        f.write("mounts", "");
        let e = with_host(&f, |h| plan_in(h, &update("cache", NONE, NONE), false)).unwrap_err();
        assert!(e.to_string().contains("array is not started"), "{e}");
    }

    #[test]
    fn a_file_removed_mid_walk_is_skipped() {
        let f = fake();
        f.write("mnt/cache/tm/keep", "12")
            .write("mnt/cache/tm/gone", "123");
        let dir = f.path().join("mnt/cache/tm");
        let listed: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        std::fs::remove_file(dir.join("gone")).unwrap();
        let (mut counts, mut dirs) = (Tally::default(), Vec::new());
        tally_entries(
            &dir,
            listed,
            Walker::new(Walk::Full),
            &mut counts,
            &mut dirs,
        )
        .unwrap();
        assert_eq!((counts.bytes, counts.files, dirs.len()), (2, 1, 0));
    }

    #[test]
    fn the_strand_check_stops_at_the_first_file() {
        let f = fake();
        f.write("mnt/disk1/tm/a/1", "1")
            .write("mnt/disk1/tm/b", "1")
            .write("mnt/disk2/tm/c", "1");
        let mnt = f.path().join("mnt");
        let disks = ["disk1".to_string(), "disk2".to_string()];
        let u = usage_of(&mnt, "tm", ARRAY, &disks, Walker::new(Walk::FirstFile)).unwrap();
        assert_eq!(u.files, 1);
        let u = usage_of(&mnt, "tm", ARRAY, &disks, Walker::new(Walk::Full)).unwrap();
        assert_eq!(u.files, 3);
    }

    #[test]
    fn a_first_file_walk_past_its_deadline_fails() {
        let f = fake();
        f.write("mnt/cache/tm/a", "1");
        let w = Walker {
            walk: Walk::FirstFile,
            deadline: Instant::now(),
            now: Instant::now,
        };
        let e = tally(&f.path().join("mnt/cache/tm"), w).unwrap_err();
        assert!(e.to_string().contains("took longer than"), "{e}");
    }

    /// A clock that reads one second later on every call.
    fn ticking() -> Instant {
        use std::sync::OnceLock;
        use std::sync::atomic::{AtomicU64, Ordering};
        static START: OnceLock<Instant> = OnceLock::new();
        static TICKS: AtomicU64 = AtomicU64::new(0);
        *START.get_or_init(Instant::now)
            + Duration::from_secs(TICKS.fetch_add(1, Ordering::Relaxed))
    }

    #[test]
    fn a_full_walk_past_its_deadline_returns_partial_usage() {
        let f = fake();
        f.write("mnt/cache/tm/a", "1")
            .write("mnt/cache/tm/b", "22")
            .write("mnt/cache/tm/c", "333");
        let w = Walker {
            walk: Walk::Full,
            deadline: ticking() + Duration::from_secs(4),
            now: ticking,
        };
        let u = usage_of(&f.path().join("mnt"), "tm", "cache", &["cache".into()], w).unwrap();
        assert!(u.truncated && u.files < 3, "{u:?}");
        let w = Walker {
            walk: Walk::Full,
            deadline: Instant::now(),
            now: Instant::now,
        };
        with_host(&f, |h| {
            let d = detail_with(h, "tm", w).unwrap();
            assert!(d.truncated, "{d:?}");
            assert!(d.usage.iter().all(|u| u.truncated && u.files == 0), "{d:?}");
        });
    }

    #[test]
    fn a_pool_only_change_does_not_ask_the_array_to_stay_empty() {
        let f = fake();
        let p = with_host(&f, |h| {
            plan_in(h, &update("nvme", ARRAY, TO_PRIMARY), false)
        })
        .unwrap();
        let v = plugin_toolkit::serde_json::to_value(&p.op).unwrap();
        assert_eq!(
            v["payload"]["require_empty"],
            plugin_toolkit::serde_json::json!(["cache"])
        );
    }

    #[test]
    fn the_root_recheck_refuses_a_file_that_arrived_after_planning() {
        let f = fake();
        let mnt = f.path().join("mnt");
        let disks = ["cache".to_string(), "nvme".to_string()];
        require_empty_in(&mnt, "tm", &disks).unwrap();
        f.write("mnt/nvme/tm/late", "1");
        let e = require_empty_in(&mnt, "tm", &disks).unwrap_err();
        assert!(e.to_string().contains("'tm' has files on nvme"), "{e}");
        let e = require_empty_in(&mnt, "tm", &["../x".to_string()]).unwrap_err();
        assert!(e.to_string().contains("invalid disk name"), "{e}");
    }

    #[test]
    fn detail_refuses_an_unknown_share() {
        let f = fake();
        let e = with_host(&f, |h| detail_in(h, "media")).unwrap_err();
        assert!(e.to_string().contains("no share 'media'"), "{e}");
    }

    #[test]
    fn array_only_with_files_on_the_pool_returns_the_safe_plan() {
        let f = fake();
        f.write("mnt/cache/tm/band", "1234");
        let p = with_host(&f, |h| plan_in(h, &update(ARRAY, NONE, NONE), false)).unwrap();
        assert_eq!(
            p.blocked.as_deref(),
            Some("'tm' has files on cache, which the target placement does not use")
        );
        assert_eq!(
            p.plan,
            [
                "unraid.share.update share=tm primary=cache secondary=array moverAction=primaryToSecondary",
                "pause clients holding the share's files open (e.g. Time Machine backups; the mover skips open files), then unraid.mover.run",
                "unraid.mover.status (repeat until active=false)",
                "unraid.share.detail share=tm (until cache shows files=0)",
                "unraid.share.update share=tm primary=array",
            ]
        );
    }

    #[test]
    fn staging_and_final_steps_apply_once_nothing_is_stranded() {
        let f = fake();
        f.write("mnt/cache/tm/band", "1234");
        let p = with_host(&f, |h| {
            plan_in(h, &update("cache", ARRAY, TO_SECONDARY), false)
        })
        .unwrap();
        assert!(p.blocked.is_none());
        assert_eq!(
            p.req.cfg_updates(),
            vec![
                ("shareUseCache", "yes".to_string()),
                ("shareCachePool", "cache".to_string()),
                ("shareCachePool2", String::new()),
            ]
        );
        std::fs::remove_file(f.path().join("mnt/cache/tm/band")).unwrap();
        f.write("mnt/disk1/tm/band", "1234");
        let p = with_host(&f, |h| plan_in(h, &update(ARRAY, NONE, NONE), false)).unwrap();
        assert!(p.blocked.is_none() && p.plan.is_empty());
        assert_eq!(
            p.req.cfg_updates(),
            vec![("shareUseCache", "no".to_string())]
        );
        let v = plugin_toolkit::serde_json::to_value(&p.op).unwrap();
        assert_eq!(v["op"], "set_share_cache");
        assert_eq!(v["payload"]["use_cache"], "no");
        assert_eq!(
            v["payload"]["require_empty"],
            plugin_toolkit::serde_json::json!(["cache", "nvme"])
        );
    }

    #[test]
    fn moving_off_the_array_stages_through_the_target_pool() {
        let f = fake();
        f.write("shares.ini", &SHARES.replace("\"only\"", "\"no\""))
            .write("mnt/disk2/tm/f", "1");
        let p = with_host(&f, |h| plan_in(h, &update("nvme", NONE, NONE), false)).unwrap();
        assert_eq!(
            p.plan[0],
            "unraid.share.update share=tm primary=nvme secondary=array moverAction=secondaryToPrimary"
        );
        assert_eq!(p.plan[4], "unraid.share.update share=tm primary=nvme");
    }

    #[test]
    fn files_on_several_dropped_locations_are_refused() {
        let f = fake();
        f.write("mnt/cache/tm/a", "1").write("mnt/nvme/tm/b", "1");
        let e = with_host(&f, |h| plan_in(h, &update(ARRAY, NONE, NONE), false)).unwrap_err();
        assert!(e.to_string().contains("files on cache, nvme"), "{e}");
    }

    #[test]
    fn a_running_mover_blocks_every_update() {
        let f = fake();
        let p = with_host(&f, |h| {
            plan_in(h, &update("cache", ARRAY, TO_SECONDARY), true)
        })
        .unwrap();
        assert_eq!(p.blocked.as_deref(), Some("the mover is running"));
        assert_eq!(
            p.plan,
            [
                "unraid.mover.status (repeat until active=false)",
                "unraid.share.update share=tm primary=cache secondary=array moverAction=primaryToSecondary",
            ]
        );
    }

    #[test]
    fn a_deep_tree_walks_on_a_small_stack() {
        let f = fake();
        let rel = format!("mnt/cache/tm{}", "/d".repeat(400));
        f.write(&format!("{rel}/leaf"), "1");
        let root = f.path().join("mnt/cache/tm");
        let t = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || tally(&root, Walker::new(Walk::Full)).unwrap())
            .unwrap()
            .join()
            .unwrap();
        assert_eq!((t.bytes, t.files), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_walk_still_answers_at_the_limit() {
        let e = within(WALK_LIMIT, std::future::pending::<Result<()>>())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("did not finish within"), "{e}");
    }

    #[tokio::test]
    async fn a_walk_still_running_refuses_another_of_the_same_location() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let first = tokio::spawn(off_reactor("stuck-share", move || {
            wait.recv().ok();
            Ok(())
        }));
        while !WALKING.lock().unwrap().contains("stuck-share") {
            tokio::task::yield_now().await;
        }
        let e = off_reactor("stuck-share", || Ok(())).await.unwrap_err();
        assert!(
            e.to_string()
                .contains("a previous walk of stuck-share is still running"),
            "{e}"
        );
        off_reactor("other-share", || Ok(())).await.unwrap();
        release.send(()).unwrap();
        first.await.unwrap().unwrap();
        off_reactor("stuck-share", || Ok(())).await.unwrap();
    }

    #[test]
    fn the_floor_is_set_on_its_own_without_touching_placement() {
        let f = fake();
        f.write("mnt/disk1/tm/stray", "1");
        let args = UnraidShareUpdateArgs {
            share: "tm".into(),
            primary: None,
            secondary: None,
            mover_action: None,
            floor_kib: Some(1024),
            dry_run: true,
        };
        let p = with_host(&f, |h| plan_in(h, &args, false)).unwrap();
        assert!(p.blocked.is_none());
        assert_eq!(p.target, p.current);
        assert_eq!(
            p.req.cfg_updates(),
            vec![("shareFloor", "1024".to_string())]
        );
        let v = plugin_toolkit::serde_json::to_value(&p.op).unwrap();
        assert_eq!(v["payload"]["floor_kib"], 1024);
        assert_eq!(
            v["payload"]["use_cache"],
            plugin_toolkit::serde_json::Value::Null
        );
        assert_eq!(
            v["payload"]["require_empty"],
            plugin_toolkit::serde_json::json!([])
        );
        assert_eq!(
            same_update(&args),
            "unraid.share.update share=tm floorKib=1024"
        );
    }

    #[test]
    fn omitted_placement_fields_keep_the_current_ones() {
        let f = fake();
        f.write("shares.ini", &SHARES.replace("\"only\"", "\"yes\""));
        let args = UnraidShareUpdateArgs {
            share: "tm".into(),
            primary: None,
            secondary: None,
            mover_action: Some(TO_PRIMARY.into()),
            floor_kib: Some(0),
            dry_run: true,
        };
        let p = with_host(&f, |h| plan_in(h, &args, false)).unwrap();
        assert_eq!(p.target, placement("cache", ARRAY, TO_PRIMARY));
        assert_eq!(
            p.req.cfg_updates(),
            vec![
                ("shareUseCache", "prefer".to_string()),
                ("shareCachePool", "cache".to_string()),
                ("shareCachePool2", String::new()),
                ("shareFloor", "0".to_string()),
            ]
        );
    }

    #[test]
    fn update_requires_admin_even_for_a_dry_run() {
        for role in [Some("user"), None] {
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_share_update(
                update(ARRAY, NONE, NONE),
                &ctx,
            ))
            .unwrap_err();
            assert!(e.to_string().contains("unraid.share.update: "), "{e}");
        }
    }
}
