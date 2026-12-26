//! `unraid.docker.{status,set_icon,adopt}` — make containers on this Unraid
//! host dockerMan-managed (not "3rd Party" in the Docker tab).
//!
//! The plugin runs on the Unraid host, so these verbs drive the local docker
//! CLI and dockerMan's own PHP renderer. Effects that need root (templates on
//! `/boot`, the autostart file, `rebuild_container`, volume copies) go through
//! [`privileged`]; docker-only steps run unprivileged.
//!
//! `adopt` and `set_icon` refuse unless the command dockerMan renders from
//! the template reproduces the live container (the fidelity gate): every
//! difference is either an intended consequence of moving under dockerMan
//! (reported in `intendedChanges`) or blocks execute. Secret-looking env
//! values are masked in everything returned. Both write orca's ownership
//! labels and convert anonymous volumes to labeled ones ([`ownership`]).
//!
//! The mutating verbs set `execute_gated = false` and own their `execute`
//! opt-in so the dry run can return the template, fidelity diff and step list
//! rather than the central gate's generic plan. Opting out of the gate also
//! opts out of its role check, so [`authorize_execute`] requires an admin
//! caller identity before anything is applied.

pub mod host;
pub mod inspect;
pub mod orphans;
pub mod ownership;
pub mod privileged;
pub mod redact;
pub mod safefs;
pub mod spec;
pub mod template;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{self, Value};

use host::HostOps;
use inspect::{
    ContainerInspect, ICON_LABEL, ImageInspect, MANAGED_LABEL, VolumeInspect, live_spec,
};
use orphans::ComposeLeftovers;
use ownership::Conversion;
use privileged::{PrivilegedOp, PrivilegedRunner};
use redact::Redactor;
use spec::{Delta, DiffMode, MountKind, MountSpec, RunSpec};
use template::Template;

/// Value of [`MANAGED_LABEL`] on a dockerMan-rendered container.
const MANAGED_BY_DOCKERMAN: &str = "dockerman";

/// Container, volume and repo names: `^[A-Za-z0-9][A-Za-z0-9_.-]*$`.
pub fn validate_name(what: &str, name: &str) -> Result<()> {
    let mut b = name.bytes();
    let ok = b.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-')
        && name.len() <= 128;
    if !ok {
        bail!("invalid {what} '{name}': must match ^[A-Za-z0-9][A-Za-z0-9_.-]*$");
    }
    Ok(())
}

fn icon_base(arg: Option<String>) -> Result<String> {
    let base = arg.unwrap_or_else(|| template::DEFAULT_ICON_BASE.to_string());
    let extra: Vec<String> = std::env::var(template::ICON_HOSTS_ENV)
        .unwrap_or_default()
        .split(',')
        .map(str::to_string)
        .collect();
    template::validate_icon_base(&base, &extra).map_err(|e| anyhow!(e))?;
    Ok(base)
}

/// Fail closed: applying changes needs an identified admin caller.
pub fn authorize_execute(tool: &str, caller: Option<&CallerIdentity>) -> Result<()> {
    plugin_toolkit::authz::require_caller_admin(&format!("{tool}: execute"), caller)
}

// ── steps ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Prove the root path works before changing anything.
    Probe,
    Stop,
    CopyVolume {
        volume: String,
        suffix: String,
        to: String,
    },
    SaveInspect {
        json: String,
    },
    WriteTemplate {
        xml: String,
    },
    SetAutostart {
        on: bool,
    },
    Rebuild,
    EnsureState {
        running: bool,
    },
    VerifyManaged {
        running: bool,
        icon: Option<String>,
        image_id: String,
        expect: Box<RunSpec>,
        mode: DiffMode,
    },
    ClearIconCache,
    RefreshIcons,
    RemoveVolume {
        volume: String,
    },
    RemoveOwnAnonymousVolumes {
        candidates: Vec<String>,
    },
    /// Refuse to rebuild over copies if the container started since.
    EnsureStopped,
    /// Create an empty volume carrying `labels`; refuses one that exists.
    CreateVolume {
        volume: String,
        labels: BTreeMap<String, String>,
    },
    /// Copy anonymous volume `from` into the labeled volume `to`.
    CopyIntoVolume {
        from: String,
        to: String,
    },
    /// Move a staged copy to where the template mounts it. Runs right
    /// before `Rebuild`; an exposed copy is never rolled back.
    ExposeCopy {
        suffix: String,
    },
    RemoveNetwork {
        network: String,
    },
    RetireStack {
        project: String,
        dir: String,
        to: String,
    },
}

impl Step {
    pub fn action(&self) -> &'static str {
        match self {
            Step::Probe => "probe-root",
            Step::Stop => "stop",
            Step::CopyVolume { .. } => "copy-volume",
            Step::SaveInspect { .. } => "save-inspect",
            Step::WriteTemplate { .. } => "write-template",
            Step::SetAutostart { .. } => "set-autostart",
            Step::Rebuild => "rebuild",
            Step::EnsureState { .. } => "ensure-state",
            Step::VerifyManaged { .. } => "verify-managed",
            Step::ClearIconCache => "clear-icon-cache",
            Step::RefreshIcons => "refresh-icons",
            Step::RemoveVolume { .. } => "remove-volume",
            Step::RemoveOwnAnonymousVolumes { .. } => "remove-own-anonymous-volumes",
            Step::EnsureStopped => "ensure-stopped",
            Step::CreateVolume { .. } => "create-volume",
            Step::CopyIntoVolume { .. } => "copy-into-volume",
            Step::ExposeCopy { .. } => "expose-copy",
            Step::RemoveNetwork { .. } => "remove-network",
            Step::RetireStack { .. } => "retire-stack",
        }
    }

    fn change(&self, name: &str, run_id: &str) -> PlannedChange {
        let (target, detail) = match self {
            Step::Probe => ("root".to_string(), None),
            Step::Stop => (name.to_string(), None),
            Step::CopyVolume { volume, to, .. } => (
                volume.clone(),
                Some(format!(
                    "copy into a root-only stage for {to}; verify entries, bytes and manifest \
                     digest"
                )),
            ),
            Step::SaveInspect { .. } => (template::inspect_backup_path(name, run_id), None),
            Step::WriteTemplate { .. } => (
                template::template_path(name),
                Some(format!(
                    "an existing template is first copied to {}",
                    template::backup_path(name, run_id)
                )),
            ),
            Step::SetAutostart { on } => (
                host::AUTOSTART_FILE.to_string(),
                Some(format!("{} {name}", if *on { "add" } else { "remove" })),
            ),
            Step::Rebuild => (
                name.to_string(),
                Some(format!("{} {name}", host::REBUILD_SCRIPT)),
            ),
            Step::EnsureState { running } => (
                name.to_string(),
                Some(if *running { "running" } else { "stopped" }.to_string()),
            ),
            Step::VerifyManaged { icon, image_id, .. } => (
                name.to_string(),
                Some(format!(
                    "{MANAGED_LABEL}={MANAGED_BY_DOCKERMAN}, image {image_id}, matches the rendered command{}",
                    icon.as_ref()
                        .map(|i| format!(", {ICON_LABEL}={i}"))
                        .unwrap_or_default()
                )),
            ),
            Step::ClearIconCache => (
                format!("{name}-icon.png"),
                Some(host::ICON_CACHES.join(", ")),
            ),
            Step::RefreshIcons => (
                "dockerMan".to_string(),
                Some("DockerTemplates::getAllInfo(true)".to_string()),
            ),
            Step::RemoveVolume { volume } => (
                volume.clone(),
                Some(
                    "only once the copy verified, the container runs and the volume still \
                     matches the copy's manifest"
                        .to_string(),
                ),
            ),
            Step::RemoveOwnAnonymousVolumes { candidates } => (
                format!("[{}]", candidates.join(", ")),
                Some(
                    "only those no container mounts after the rebuild and that still match \
                     their copy's manifest"
                        .to_string(),
                ),
            ),
            Step::EnsureStopped => (
                name.to_string(),
                Some("still stopped since its volumes were copied".to_string()),
            ),
            Step::CreateVolume { volume, labels } => (
                volume.clone(),
                Some(format!("labels {}", label_list(labels))),
            ),
            Step::CopyIntoVolume { from, to } => (
                to.clone(),
                Some(format!(
                    "copy {from} into it while {name} is stopped; verify entries, bytes and \
                     manifest digest"
                )),
            ),
            Step::ExposeCopy { suffix } => (
                format!("{}/{name}/{suffix}", host::APPDATA),
                Some("move the staged copy here".to_string()),
            ),
            Step::RemoveNetwork { network } => (
                network.clone(),
                Some("only if no container uses it".to_string()),
            ),
            Step::RetireStack { dir, to, .. } => (dir.clone(), Some(format!("move to {to}"))),
        };
        PlannedChange {
            target,
            action: self.action().to_string(),
            detail,
        }
    }
}

fn label_list(labels: &BTreeMap<String, String>) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether volume `name` exists, by exact name.
async fn volume_exists(ops: &dyn HostOps, name: &str) -> Result<bool> {
    let out = ops
        .docker(&["volume", "ls", "-q", "--filter", &format!("name={name}")])
        .await?;
    Ok(out.lines().any(|l| l.trim() == name))
}

async fn inspect_volume(ops: &dyn HostOps, name: &str) -> Result<VolumeInspect> {
    let out = ops.docker(&["volume", "inspect", name]).await?;
    let all: Vec<VolumeInspect> =
        serde_json::from_str(&out).context("decode docker volume inspect")?;
    all.into_iter()
        .find(|v| v.name == name)
        .ok_or_else(|| anyhow!("volume {name} not found"))
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why `volume` may not be removed: no verified copy of it was recorded this
/// run, or its content (re-read as root) no longer matches that copy.
async fn changed_since_copy(
    ops: &dyn HostOps,
    cx: &ApplyCtx,
    volume: &str,
    xattrs: bool,
) -> Result<Option<String>> {
    let Some(copied) = lock(&cx.state).manifests.get(volume).cloned() else {
        return Ok(Some("no verified copy of it was recorded".to_string()));
    };
    let now = ops
        .privileged(&PrivilegedOp::ManifestVolume {
            volume: volume.to_string(),
            xattrs,
        })
        .await?;
    Ok(match privileged::manifest_digest(&now) {
        Some(d) if d == copied => None,
        Some(d) => Some(format!(
            "changed since it was copied (manifest {} then, {} now)",
            &copied[..12],
            &d[..12]
        )),
        None => Some(format!("its manifest could not be read: {now}")),
    })
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StepOutcome {
    pub action: String,
    pub target: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

async fn run_step(ops: &dyn HostOps, step: &Step, cx: &ApplyCtx) -> Result<String> {
    let name = cx.name.as_str();
    let name_s = cx.name.clone();
    match step {
        Step::Probe => ops.privileged(&PrivilegedOp::Ping).await,
        Step::Stop => {
            ops.docker(&["stop", name]).await?;
            // Left unrecorded, EnsureStopped refuses to rebuild; failing here
            // instead would skip restarting the container on rollback.
            if let Ok(c) = ops.inspect_container(name).await {
                lock(&cx.state).stopped = Some(run_times(&c));
            }
            Ok("stopped".into())
        }
        Step::CopyVolume { volume, suffix, .. } => {
            ops.privileged(&PrivilegedOp::CopyVolume {
                name: name_s,
                volume: volume.clone(),
                dest_suffix: suffix.clone(),
                nonce: cx.nonce.clone(),
            })
            .await
        }
        Step::ExposeCopy { suffix } => {
            ops.privileged(&PrivilegedOp::ExposeCopy {
                name: name_s,
                dest_suffix: suffix.clone(),
                nonce: cx.nonce.clone(),
            })
            .await
        }
        Step::SaveInspect { json } => {
            ops.privileged(&PrivilegedOp::SaveInspect {
                name: name_s,
                json: json.clone(),
                backup_id: cx.run_id.clone(),
            })
            .await
        }
        Step::WriteTemplate { xml } => {
            ops.privileged(&PrivilegedOp::WriteTemplate {
                name: name_s,
                xml: xml.clone(),
                backup_id: cx.run_id.clone(),
            })
            .await
        }
        Step::SetAutostart { on } => {
            ops.privileged(&PrivilegedOp::SetAutostart {
                name: name_s,
                on: *on,
            })
            .await
        }
        Step::Rebuild => {
            ops.privileged(&PrivilegedOp::Rebuild { name: name_s })
                .await
        }
        Step::EnsureState { running } => {
            let now = ops.inspect_container(name).await?.state.running;
            match (now, *running) {
                (false, true) => ops.docker(&["start", name]).await.map(|_| "started".into()),
                (true, false) => ops.docker(&["stop", name]).await.map(|_| "stopped".into()),
                _ => Ok("unchanged".into()),
            }
        }
        Step::VerifyManaged {
            running,
            icon,
            image_id,
            expect,
            mode,
        } => {
            let c = ops.inspect_container(name).await?;
            let managed = c.label(MANAGED_LABEL).unwrap_or_default();
            if managed != MANAGED_BY_DOCKERMAN {
                bail!("{MANAGED_LABEL} is {managed:?}, expected {MANAGED_BY_DOCKERMAN:?}");
            }
            if *running && c.state.status != "running" {
                bail!("container is {}, expected running", c.state.status);
            }
            if &c.image != image_id {
                bail!("container runs image {}, expected {image_id}", c.image);
            }
            if let Some(want) = icon {
                let got = c.label(ICON_LABEL).unwrap_or_default();
                if got != want {
                    bail!("{ICON_LABEL} is {got:?}, expected {want:?}");
                }
            }
            let img = ops.inspect_image(&c.image).await?;
            let (got, _) = live_spec(&c, &img);
            let d: Vec<String> = spec::diff(expect, &got, *mode)
                .into_iter()
                .filter(|d| !d.intended)
                .map(|d| d.msg)
                .collect();
            if !d.is_empty() {
                bail!(
                    "recreated container differs from the rendered command: {}",
                    d.join("; ")
                );
            }
            Ok(format!("{MANAGED_LABEL}={managed}, {}", c.state.status))
        }
        Step::ClearIconCache => {
            ops.privileged(&PrivilegedOp::ClearIconCache { name: name_s })
                .await
        }
        Step::RefreshIcons => ops.privileged(&PrivilegedOp::RefreshIcons).await,
        Step::RemoveVolume { volume } => {
            if !ops.inspect_container(name).await?.state.running {
                return Ok(format!("kept {volume}: container is not running"));
            }
            if let Some(why) = changed_since_copy(ops, cx, volume, false).await? {
                return Ok(format!("kept {volume}: {why}"));
            }
            ops.docker(&["volume", "rm", volume])
                .await
                .map(|_| format!("removed {volume}"))
        }
        Step::RemoveOwnAnonymousVolumes { candidates } => {
            let all = ops.inspect_all().await?;
            let free = orphans::unmounted(candidates, &all);
            let mut removed = Vec::new();
            let mut gone = Vec::new();
            let mut changed = Vec::new();
            let walked: Result<()> = async {
                for v in &free {
                    // dockerMan's rebuild may already have removed them.
                    if !volume_exists(ops, v).await? {
                        gone.push(v.clone());
                    } else if let Some(why) = changed_since_copy(ops, cx, v, true).await? {
                        changed.push(format!("{v} ({why})"));
                    } else {
                        ops.docker(&["volume", "rm", v]).await?;
                        removed.push(v.clone());
                    }
                }
                Ok(())
            }
            .await;
            if let Err(e) = walked {
                bail!("{e:#}; already removed [{}]", removed.join(", "));
            }
            let kept: Vec<&str> = candidates
                .iter()
                .filter(|c| !free.contains(c))
                .map(String::as_str)
                .collect();
            Ok(format!(
                "removed [{}]; already gone [{}]; kept (still mounted) [{}]; kept (not \
                 proven unchanged) [{}]",
                removed.join(", "),
                gone.join(", "),
                kept.join(", "),
                changed.join(", ")
            ))
        }
        Step::EnsureStopped => {
            let c = ops.inspect_container(name).await?;
            if c.state.running {
                bail!("{name} started after its volumes were copied; not rebuilding over the copy");
            }
            // Not running now does not mean it never ran: a start and stop
            // since the copy moves StartedAt/FinishedAt.
            let at_stop = lock(&cx.state).stopped.clone();
            let now = run_times(&c);
            match at_stop {
                None => bail!("{name}'s stopped state was never recorded; not rebuilding"),
                Some(t) if t != now => bail!(
                    "{name} ran after its volumes were copied (started {}, finished {}; \
                     {} and {} when stopped); not rebuilding over the copy",
                    now.0,
                    now.1,
                    t.0,
                    t.1
                ),
                Some(_) => {}
            }
            let mut sources: BTreeSet<String> = lock(&cx.state).manifests.keys().cloned().collect();
            sources.extend(cx.conversions.iter().map(|c| c.old.clone()));
            for v in &sources {
                let xattrs = cx.conversions.iter().any(|c| &c.old == v);
                if let Some(why) = changed_since_copy(ops, cx, v, xattrs).await? {
                    bail!("volume {v} {why}; not rebuilding over the copy");
                }
            }
            Ok(format!(
                "stopped since the copy; [{}] unchanged",
                sources.into_iter().collect::<Vec<_>>().join(", ")
            ))
        }
        Step::CreateVolume { volume, labels } => {
            if volume_exists(ops, volume).await? {
                bail!("volume {volume} already exists");
            }
            let mut args: Vec<String> = vec!["volume".into(), "create".into()];
            for (k, v) in labels {
                args.push("--label".into());
                args.push(format!("{k}={v}"));
            }
            args.push(volume.clone());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ops.docker(&args).await?;
            // `docker volume create` succeeds on an existing name, so the
            // volume is only this run's if it has exactly these labels and
            // nothing in it.
            let v = inspect_volume(ops, volume).await?;
            if &v.labels() != labels {
                bail!(
                    "volume {volume} has labels [{}], not the requested ones; it is not this run's",
                    label_list(&v.labels())
                );
            }
            let empty = ops
                .privileged(&PrivilegedOp::VolumeEmpty {
                    volume: volume.clone(),
                })
                .await?;
            if empty != privileged::VOLUME_EMPTY {
                bail!("volume {volume} is not empty; it is not this run's");
            }
            lock(&cx.state)
                .created
                .push((volume.clone(), v.created_at.clone()));
            Ok(format!(
                "created {volume} at {} with {}",
                v.created_at,
                label_list(labels)
            ))
        }
        Step::CopyIntoVolume { from, to } => {
            ops.privileged(&PrivilegedOp::CopyIntoVolume {
                name: name_s,
                from: from.clone(),
                to: to.clone(),
            })
            .await
        }
        Step::RemoveNetwork { network } => {
            let users = orphans::network_users(network, &ops.inspect_all().await?);
            if !users.is_empty() {
                return Ok(format!("kept {network}: used by [{}]", users.join(", ")));
            }
            ops.docker(&["network", "rm", network])
                .await
                .map(|_| format!("removed {network}"))
        }
        Step::RetireStack { project, dir, to } => {
            ops.privileged(&PrivilegedOp::RetireStack {
                name: name_s,
                project: project.clone(),
                dir: dir.clone(),
                to: to.clone(),
                run_id: cx.run_id.clone(),
            })
            .await
        }
    }
}

/// What the apply path needs to roll back or explain a failure.
pub struct ApplyCtx {
    pub tool: &'static str,
    pub name: String,
    /// This run's id: names the template backup and saved inspect.
    pub run_id: String,
    /// This run's copy-stage nonce; never shown.
    pub nonce: String,
    pub was_running: bool,
    pub autostart_before: bool,
    pub had_template: bool,
    /// The live container before anything changed, for recovery commands.
    pub original: RunSpec,
    /// Anonymous volumes this run converts, named in recovery commands.
    pub conversions: Vec<Conversion>,
    pub redactor: Redactor,
    pub state: std::sync::Mutex<ApplyState>,
}

/// What the apply path learns as it goes.
#[derive(Debug, Default)]
pub struct ApplyState {
    /// Source volume -> its manifest digest when it was copied.
    pub manifests: BTreeMap<String, String>,
    /// `(volume, CreatedAt)` of each volume this run created.
    pub created: Vec<(String, String)>,
    /// The container's `(StartedAt, FinishedAt)` once stopped: as planned
    /// when it was already stopped, else as `Stop` left it.
    pub stopped: Option<(String, String)>,
}

impl ApplyState {
    pub fn new(c: &ContainerInspect) -> Self {
        ApplyState {
            stopped: (!c.state.running).then(|| run_times(c)),
            ..Default::default()
        }
    }
}

fn run_times(c: &ContainerInspect) -> (String, String) {
    (c.state.started_at.clone(), c.state.finished_at.clone())
}

impl ApplyCtx {
    fn recovery(&self) -> String {
        let name = &self.name;
        let tpl = template::template_path(name);
        let mut r = format!(
            "The original container config is saved at {}.",
            template::inspect_backup_path(name, &self.run_id)
        );
        if self.had_template {
            r.push_str(&format!(
                " To return to the previous template: cp {} {tpl} && {} {name}.",
                template::backup_path(name, &self.run_id),
                host::REBUILD_SCRIPT
            ));
        }
        r.push_str(&format!(
            " To recreate the original container: docker rm -f {name} && {} (masked secret \
             values are in the saved inspect).",
            spec::docker_run_command(&self.original)
        ));
        for c in &self.conversions {
            r.push_str(&format!(
                " Data for {} is in volume {}; use -v {}:{} in place of the {} mount.",
                c.target, c.new, c.new, c.target, c.old
            ));
        }
        r
    }
}

/// Run `steps` in order. A failure before `Rebuild` rolls back what this run
/// did (template, autostart, copies, the stop); a failure after it names a
/// concrete recovery. A partial apply never reads as success.
pub async fn apply(ops: &dyn HostOps, cx: &ApplyCtx, steps: &[Step]) -> Result<Vec<StepOutcome>> {
    let name = cx.name.as_str();
    let mut done: Vec<StepOutcome> = Vec::new();
    let mut rebuilt = false;
    let mut stopped = false;
    let mut template_written = false;
    let mut autostart_changed = false;
    let mut copies: Vec<String> = Vec::new();
    let mut exposed: Vec<String> = Vec::new();
    for step in steps {
        let change = step.change(name, &cx.run_id);
        // Marked before running: a failed rebuild leaves the container in an
        // unknown state, so it is reported with recovery, not rolled back.
        // A failed copy discards its own stage and WriteTemplate replaces the
        // file by rename, so both are marked only once they succeeded.
        match step {
            Step::SetAutostart { .. } if !rebuilt => autostart_changed = true,
            Step::Rebuild => rebuilt = true,
            _ => {}
        }
        let res = run_step(ops, step, cx).await;
        let err = match res {
            Ok(detail) => {
                if step == &Step::Stop {
                    stopped = true;
                }
                if matches!(step, Step::WriteTemplate { .. }) {
                    template_written = true;
                }
                match step {
                    Step::CopyVolume { suffix, .. } => copies.push(suffix.clone()),
                    Step::ExposeCopy { suffix } => exposed.push(suffix.clone()),
                    _ => {}
                }
                if let Step::CopyVolume { volume: v, .. } | Step::CopyIntoVolume { from: v, .. } =
                    step
                    && let Some(d) = privileged::manifest_digest(&detail)
                {
                    lock(&cx.state).manifests.insert(v.clone(), d);
                }
                done.push(StepOutcome {
                    action: change.action,
                    target: change.target,
                    ok: true,
                    detail: Some(cx.redactor.text(&detail)),
                });
                continue;
            }
            Err(e) => e,
        };
        let applied: Vec<String> = done
            .iter()
            .map(|o| format!("{} {}", o.action, o.target))
            .collect();
        let head = format!(
            "{} failed at `{} {}`: {err:#}. Already applied: [{}]",
            cx.tool,
            change.action,
            change.target,
            applied.join("; ")
        );
        if rebuilt {
            bail!(
                "{}",
                cx.redactor.text(&format!("{head}. {}", cx.recovery()))
            );
        }
        let mut rolled = Vec::new();
        let mut note = |what: String, r: Result<String>| {
            rolled.push(match r {
                Ok(_) => what,
                Err(e) => format!("{what} FAILED ({e:#})"),
            });
        };
        if template_written {
            let r = ops
                .privileged(&PrivilegedOp::RestoreTemplate {
                    name: name.into(),
                    backup_id: cx.run_id.clone(),
                })
                .await;
            note("restore template".into(), r);
        }
        if autostart_changed {
            let r = ops
                .privileged(&PrivilegedOp::SetAutostart {
                    name: name.into(),
                    on: cx.autostart_before,
                })
                .await;
            note("restore autostart".into(), r);
        }
        for suffix in &exposed {
            note(
                format!(
                    "left exposed copy {}/{name}/{suffix} in place",
                    host::APPDATA
                ),
                Ok(String::new()),
            );
        }
        for suffix in copies.iter().filter(|c| !exposed.contains(c)) {
            let r = ops
                .privileged(&PrivilegedOp::RemoveCopy {
                    name: name.into(),
                    dest_suffix: suffix.clone(),
                    nonce: cx.nonce.clone(),
                })
                .await;
            note(format!("remove copy {suffix}"), r);
        }
        let created = lock(&cx.state).created.clone();
        for (v, at) in &created {
            let r = match inspect_volume(ops, v).await {
                Ok(now) if &now.created_at == at => ops.docker(&["volume", "rm", v]).await,
                Ok(_) => Err(anyhow!("it is no longer the volume this run created; kept")),
                Err(e) => Err(e),
            };
            note(format!("remove volume {v}"), r);
        }
        if stopped && cx.was_running {
            let r = ops.docker(&["start", name]).await;
            note("start container".into(), r);
        }
        bail!(
            "{}",
            cx.redactor
                .text(&format!("{head}. Rolled back: [{}]", rolled.join("; ")))
        );
    }
    Ok(done)
}

// ── adopt planning (pure) ────────────────────────────────────────────────────

/// Host state an adopt or set_icon is planned against.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub container: ContainerInspect,
    pub container_raw: Value,
    /// The image the container runs (by id).
    pub image: ImageInspect,
    pub image_raw: Value,
    /// What the container's `Config.Image` tag resolves to now.
    pub tag_image_id: Option<String>,
    /// Every container on the host, including `container`.
    pub all: Vec<ContainerInspect>,
    /// `docker volume inspect` of the container's volumes.
    pub volumes: BTreeMap<String, VolumeInspect>,
    /// Volumes that already exist under a name an anonymous volume would
    /// convert to.
    pub conversion_targets: BTreeMap<String, VolumeInspect>,
    /// The container's anonymous volumes the root path found empty.
    pub empty_volumes: BTreeSet<String>,
    /// Anonymous volumes whose emptiness was not probed (a non-admin
    /// caller), so their `volume-nocopy` is decided at execute.
    pub empty_unknown: BTreeSet<String>,
    pub existing_template: Option<String>,
    /// `(file, <Name>)` of every template in templates-user.
    pub templates: Vec<(String, Option<String>)>,
    pub autostart: Vec<String>,
    /// This run's id (`YYYYMMDD-HHMMSS-<hex>`): backup names, retire date.
    pub run_id: String,
    /// This run's copy-stage nonce; never shown.
    pub nonce: String,
    /// Log options the docker daemon applies by default.
    pub daemon_log_opts: BTreeMap<String, String>,
    pub stacks_roots: Vec<PathBuf>,
    /// Stacks roots root may not move directories out of, and why.
    pub stacks_root_problems: BTreeMap<PathBuf, String>,
    /// Content of the compose file in the container's compose working dir.
    pub compose_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AdoptOpts {
    pub repo: Option<String>,
    pub icon_base: String,
    pub migrate_volumes: bool,
    pub autostart: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub volume: String,
    pub suffix: String,
    pub to: String,
}

#[derive(Debug, Clone)]
pub struct AdoptPlan {
    pub template: Template,
    pub template_xml: String,
    /// The live container as a spec, before intended changes.
    pub live: RunSpec,
    /// The spec the recreated container must have.
    pub target: RunSpec,
    pub baked_env: BTreeSet<String>,
    /// Live facets the template cannot carry; any entry blocks execute.
    pub unsupported: Vec<String>,
    /// Deliberate differences between live and target.
    pub intended: Vec<String>,
    pub blockers: Vec<String>,
    pub migrations: Vec<Migration>,
    pub conversions: Vec<Conversion>,
    /// Ownership labels the recreated container carries.
    pub labels: BTreeMap<String, String>,
    pub compose: Option<ComposeLeftovers>,
    pub autostart: bool,
    pub was_running: bool,
    pub steps: Vec<Step>,
}

/// B1: the container must run the image its tag resolves to now, or a
/// rebuild would silently switch images.
pub fn image_blocker(s: &Snapshot) -> Option<String> {
    let tag = &s.container.config.image;
    match &s.tag_image_id {
        None => Some(format!(
            "image tag {tag} no longer resolves to a local image; the container runs {}",
            s.container.image
        )),
        Some(id) if id != &s.container.image => Some(format!(
            "image tag {tag} now points at {id} but the container runs {}; a rebuild would \
             switch images — recreate it on the current image first, or retag",
            s.container.image
        )),
        _ => None,
    }
}

/// L2: no other template may claim this container's name or file.
pub fn template_collisions(name: &str, templates: &[(String, Option<String>)]) -> Vec<String> {
    let file = format!("my-{name}.xml");
    let mut out = Vec::new();
    for (f, n) in templates {
        if f == &file {
            continue;
        }
        if f.eq_ignore_ascii_case(&file) {
            out.push(format!(
                "template file {f} collides with {file} case-insensitively"
            ));
        } else if n.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(name)) {
            out.push(format!("template {f} also declares <Name>{name}</Name>"));
        }
    }
    out
}

fn autostart_steps(
    steps: &mut Vec<Step>,
    in_autostart: bool,
    want_running: bool,
    autostart: bool,
    rebuild: impl FnOnce(&mut Vec<Step>),
) {
    // rebuild_container leaves the container running exactly when it is
    // listed, so membership is set to the wanted state across the rebuild
    // and to the wanted autostart after it.
    if in_autostart != want_running {
        steps.push(Step::SetAutostart { on: want_running });
    }
    rebuild(steps);
    if autostart != want_running {
        steps.push(Step::SetAutostart { on: autostart });
    }
}

pub fn plan_adopt(s: &Snapshot, o: &AdoptOpts) -> AdoptPlan {
    let c = &s.container;
    let name = c.short_name();
    let (live, mut unsupported) = live_spec(c, &s.image);
    let mut target = live.clone();
    let mut intended = Vec::new();
    let mut blockers = Vec::new();

    if c.label(MANAGED_LABEL) == Some(MANAGED_BY_DOCKERMAN) && s.existing_template.is_some() {
        blockers.push(format!(
            "{name} is already dockerMan-managed with a template; use unraid.docker.set_icon"
        ));
    }
    blockers.extend(image_blocker(s));
    blockers.extend(template_collisions(name, &s.templates));

    let mut compose = orphans::compose_leftovers(
        c,
        &s.all,
        s.run_id.get(..8).unwrap_or_default(),
        &s.stacks_roots,
        s.compose_file.as_deref(),
    );
    if let Some(l) = compose.as_mut()
        && let Some((dir, _)) = &l.retire
        && let Some(why) = dir.parent().and_then(|p| s.stacks_root_problems.get(p))
    {
        l.keep_reason = Some(format!("not retiring {}: {why}", dir.display()));
        l.retire = None;
    }
    let compose_moving = compose.as_ref().is_some_and(|l| l.network.is_some());
    unsupported.extend(inspect::unmodelled(
        &s.container_raw,
        &s.image_raw,
        compose_moving,
    ));
    if let Some(l) = &compose {
        if let Some(net) = &l.network {
            target.network = "bridge".to_string();
            intended.push(format!("network {net} -> bridge"));
        }
        blockers.extend(l.network_blocker.clone());
        intended.push(format!("compose project {} labels dropped", l.project));
    }

    let mut migrations = Vec::new();
    if o.migrate_volumes {
        let vols: Vec<_> = c.volumes().collect();
        let names: Vec<String> = vols
            .iter()
            .map(|m| m.name.clone().unwrap_or_default())
            .collect();
        let suffixes = orphans::appdata_suffixes(name, c.compose_project(), &names);
        for (m, suffix) in vols.iter().zip(suffixes) {
            let volume = m.name.clone().unwrap_or_default();
            blockers.extend(inspect::local_volume_problems(
                &volume,
                s.volumes.get(&volume),
                &m.source,
            ));
            let others = inspect::mounted_by_others(&volume, name, &s.all);
            if !others.is_empty() {
                blockers.push(format!(
                    "volume {volume} is also mounted by [{}]",
                    others.join(", ")
                ));
            }
            let to = format!("{}/{name}/{suffix}", host::APPDATA);
            let overlapping = orphans::binds_overlapping(Path::new(&to), &s.all);
            if !overlapping.is_empty() {
                blockers.push(format!(
                    "{to} overlaps existing bind mounts [{}]",
                    overlapping.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
            let old = target
                .mounts
                .iter()
                .find(|x| {
                    x.kind == MountKind::Volume && x.source == volume && x.target == m.destination
                })
                .cloned();
            if let Some(old) = old {
                target.mounts.remove(&old);
                target.mounts.insert(MountSpec {
                    kind: MountKind::Bind,
                    source: to.clone(),
                    ..old
                });
            }
            intended.push(format!("volume {volume} -> {to}"));
            migrations.push(Migration { volume, suffix, to });
        }
    }

    let migrated: Vec<String> = migrations.iter().map(|m| m.volume.clone()).collect();
    let (conversions, conversion_blockers) = ownership::plan_conversions(
        c,
        &s.volumes,
        &s.conversion_targets,
        &s.empty_volumes,
        &s.all,
        &migrated,
    );
    blockers.extend(conversion_blockers);
    for cv in &conversions {
        convert_mount(&mut target, cv);
        intended.push(format!(
            "anonymous volume {} at {} -> volume {}",
            cv.old, cv.target, cv.new
        ));
    }
    let labels = ownership::container_labels(name);
    intended.extend(ownership::label_changes(
        &format!("container {name}"),
        &live.labels,
        &labels,
    ));
    target.labels.extend(labels.clone());

    let icon = match &o.repo {
        Some(repo) => template::icon_url(&o.icon_base, repo),
        None => s
            .existing_template
            .as_deref()
            .and_then(template::extract_icon)
            .or_else(|| c.label(ICON_LABEL).map(str::to_string))
            .unwrap_or_default(),
    };
    let template = Template::from_spec(&target, &icon, &labeled_volumes(&conversions));
    let template_xml = template.render();

    let was_running = c.state.running;
    let in_autostart = s.autostart.iter().any(|n| n == name);
    let autostart = o.autostart.unwrap_or(in_autostart || was_running);

    let mut steps = vec![Step::Probe];
    if (!migrations.is_empty() || !conversions.is_empty()) && was_running {
        steps.push(Step::Stop);
    }
    for m in &migrations {
        steps.push(Step::CopyVolume {
            volume: m.volume.clone(),
            suffix: m.suffix.clone(),
            to: m.to.clone(),
        });
    }
    conversion_steps(&mut steps, &conversions);
    steps.push(Step::SaveInspect {
        json: s.container_raw.to_string(),
    });
    steps.push(Step::WriteTemplate {
        xml: template_xml.clone(),
    });
    autostart_steps(&mut steps, in_autostart, was_running, autostart, |st| {
        for m in &migrations {
            st.push(Step::ExposeCopy {
                suffix: m.suffix.clone(),
            });
        }
        if !migrations.is_empty() || !conversions.is_empty() {
            st.push(Step::EnsureStopped);
        }
        st.push(Step::Rebuild)
    });
    steps.push(Step::EnsureState {
        running: was_running,
    });
    steps.push(Step::VerifyManaged {
        running: was_running,
        icon: (!icon.is_empty()).then(|| icon.clone()),
        image_id: c.image.clone(),
        expect: Box::new(target.clone()),
        mode: DiffMode::Adopt,
    });
    if !icon.is_empty() {
        steps.push(Step::ClearIconCache);
        steps.push(Step::RefreshIcons);
    }
    for m in &migrations {
        steps.push(Step::RemoveVolume {
            volume: m.volume.clone(),
        });
    }
    let anon: Vec<String> = orphans::own_anonymous_volumes(c, &s.volumes)
        .into_iter()
        .filter(|v| !migrations.iter().any(|m| &m.volume == v))
        .collect();
    if !anon.is_empty() {
        steps.push(Step::RemoveOwnAnonymousVolumes { candidates: anon });
    }
    if let Some(l) = &compose {
        if let Some(net) = &l.network {
            steps.push(Step::RemoveNetwork {
                network: net.clone(),
            });
        }
        if let Some((from, to)) = &l.retire {
            steps.push(Step::RetireStack {
                project: l.project.clone(),
                dir: from.display().to_string(),
                to: to.display().to_string(),
            });
        }
    }

    AdoptPlan {
        template,
        template_xml,
        live,
        target,
        baked_env: inspect::baked_env(&s.image),
        unsupported,
        intended,
        blockers,
        migrations,
        conversions,
        labels,
        compose,
        autostart,
        was_running,
        steps,
    }
}

/// Point `spec`'s mount of `cv.old` at `cv.new`.
fn convert_mount(spec: &mut RunSpec, cv: &Conversion) {
    let old = spec
        .mounts
        .iter()
        .find(|m| m.kind == MountKind::Volume && m.source == cv.old && m.target == cv.target)
        .cloned();
    if let Some(old) = old {
        spec.mounts.remove(&old);
        spec.mounts.insert(MountSpec {
            source: cv.new.clone(),
            ..old
        });
    }
}

fn labeled_volumes(conversions: &[Conversion]) -> BTreeMap<String, template::LabeledVolume> {
    conversions
        .iter()
        .map(|c| (c.new.clone(), c.mount()))
        .collect()
}

/// Create each converted volume (unless re-used) and copy into it; the
/// container must already be stopped.
fn conversion_steps(steps: &mut Vec<Step>, conversions: &[Conversion]) {
    for cv in conversions {
        if !cv.reuse {
            steps.push(Step::CreateVolume {
                volume: cv.new.clone(),
                labels: cv.labels.clone(),
            });
        }
        steps.push(Step::CopyIntoVolume {
            from: cv.old.clone(),
            to: cv.new.clone(),
        });
    }
}

/// The rendered command as a spec comparable to a live one: image-baked env
/// dropped, and the daemon's default log options filled in, as the new
/// container will get them.
pub fn rendered_spec(
    rendered: &str,
    baked: &BTreeSet<String>,
    daemon_log_opts: &BTreeMap<String, String>,
) -> Result<RunSpec, String> {
    let mut got = spec::parse_command(rendered)?.without_baked_env(baked);
    if got.log_driver == spec::DEFAULT_LOG_DRIVER {
        for (k, v) in daemon_log_opts {
            got.log_opts.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Ok(got)
}

/// Compare `target` with what dockerMan rendered. Returns the rendered spec
/// (when it parsed) and every delta, unsupported facets first.
pub fn fidelity(
    target: &RunSpec,
    unsupported: &[String],
    baked: &BTreeSet<String>,
    daemon_log_opts: &BTreeMap<String, String>,
    rendered: &str,
    mode: DiffMode,
) -> (Option<RunSpec>, Vec<Delta>) {
    let mut out: Vec<Delta> = unsupported
        .iter()
        .map(|u| Delta {
            msg: format!("unsupported: {u}"),
            intended: false,
        })
        .collect();
    match rendered_spec(rendered, baked, daemon_log_opts) {
        Ok(got) => {
            out.extend(spec::diff(target, &got, mode));
            (Some(got), out)
        }
        Err(e) => {
            out.push(Delta {
                msg: format!("could not parse rendered command: {e}"),
                intended: false,
            });
            (None, out)
        }
    }
}

/// The rendered command for display: secret env, label and log-opt values
/// masked.
pub fn mask_command(cmd: &str, r: &Redactor) -> String {
    let Ok(words) = spec::shell_split(cmd.trim()) else {
        return r.text(cmd);
    };
    let mut out = Vec::with_capacity(words.len());
    let mut env_next = false;
    let mut label_next = false;
    let mut log_next = false;
    for w in words {
        let masked = if log_next {
            redact::mask_kv(&w)
        } else if let Some(kv) = w.strip_prefix("--log-opt=") {
            format!("--log-opt={}", redact::mask_kv(kv))
        } else if label_next || w.starts_with("--label=") {
            let prefix = if label_next { "" } else { "--label=" };
            let body = w.strip_prefix("--label=").unwrap_or(&w);
            match body.split_once('=') {
                Some((k, v)) => format!("{prefix}{k}={}", redact::mask_label(k, v)),
                None => w.clone(),
            }
        } else if env_next || w.starts_with("--env=") {
            let body = w.strip_prefix("--env=").unwrap_or(&w);
            match body.split_once('=') {
                Some((k, v)) => {
                    let prefix = if w.starts_with("--env=") {
                        "--env="
                    } else {
                        ""
                    };
                    format!("{prefix}{k}={}", redact::mask(k, v))
                }
                None => w.clone(),
            }
        } else {
            w.clone()
        };
        env_next = w == "-e" || w == "--env";
        label_next = w == "-l" || w == "--label";
        log_next = w == "--log-opt";
        out.push(spec::shell_quote(&masked));
    }
    r.text(&out.join(" "))
}

fn redactor_for(c: &ContainerInspect, extra: &[&RunSpec]) -> Redactor {
    let mut r = Redactor::default();
    for kv in c.config.env.iter().flatten() {
        let (k, v) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
        r.add(k, v);
    }
    for (k, v) in c.config.labels.iter().flatten() {
        r.add_label(k, v);
    }
    for (k, v) in c.host_config.log_config.config.iter().flatten() {
        r.add(k, v);
    }
    r.add_cmd(c.config.cmd.as_deref().unwrap_or_default());
    for s in extra {
        r.add_spec(s);
    }
    r
}

/// Blocker when the root path cannot be used: none configured, or a
/// side-effect-free Ping through it fails. Only an admin caller's call
/// pings, so nobody else reaches root; theirs is checked at execute.
async fn root_path_blocker(runner: Option<&dyn PrivilegedRunner>, admin: bool) -> Option<String> {
    let runner = match runner {
        None => return Some(privileged::missing_runner_blocker()),
        Some(r) => r,
    };
    if !admin {
        return None;
    }
    match runner.run(&PrivilegedOp::Ping).await {
        Ok(_) => None,
        Err(e) => Some(format!(
            "root path {} failed a ping (argyle-labs/orca#762 seam): {e:#}",
            runner.kind()
        )),
    }
}

/// Note for a caller whose dry run did not ping the root path.
pub const ROOT_UNCHECKED_NOTE: &str =
    "root path not checked: it is reached for an admin caller only, and is checked at execute";

// ── tools ────────────────────────────────────────────────────────────────────

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidDockerStatusArgs {
    #[orca(description = "Base URL orca icons live under, for `orcaIcon` detection.")]
    #[arg(long)]
    #[serde(default, alias = "icon_base")]
    pub icon_base: Option<String>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DockerContainerStatus {
    pub name: String,
    pub state: String,
    pub has_template: bool,
    #[orca(
        description = "Value of `net.unraid.docker.managed` (`dockerman` when Unraid-managed)."
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<String>,
    #[orca(description = "Template `<Icon>`, falling back to the container's icon label.")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[orca(description = "The icon is an orca icon served from `iconBase`.")]
    pub orca_icon: bool,
    #[orca(description = "The container is in Unraid's docker autostart list.")]
    pub autostart: bool,
    #[orca(description = "Docker volumes mounted by the container (stored outside appdata).")]
    pub volumes_outside_appdata: Vec<String>,
    #[orca(description = "Ownership labels the container lacks.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_labels: Vec<String>,
    #[orca(description = "Label coverage of each docker volume the container mounts.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeLabelStatus>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VolumeLabelStatus {
    pub name: String,
    #[orca(description = "Container path it is mounted at.")]
    pub target: String,
    pub anonymous: bool,
    #[orca(description = "Ownership labels the volume lacks.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_labels: Vec<String>,
}

#[orca_struct]
#[orca(description = "How many resources on the host carry every ownership label.")]
#[derive(Debug, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct LabelCoverage {
    pub containers: usize,
    pub containers_labeled: usize,
    pub volumes: usize,
    pub volumes_labeled: usize,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DockerStatusOutput {
    pub containers: Vec<DockerContainerStatus>,
    pub dangling_volumes: usize,
    pub dangling_images: usize,
    pub label_coverage: LabelCoverage,
}

pub fn label_coverage(
    containers: &[DockerContainerStatus],
    volumes: &BTreeMap<String, VolumeInspect>,
) -> LabelCoverage {
    LabelCoverage {
        containers: containers.len(),
        containers_labeled: containers
            .iter()
            .filter(|c| c.missing_labels.is_empty())
            .count(),
        volumes: volumes.len(),
        volumes_labeled: volumes
            .values()
            .filter(|v| ownership::missing(&v.labels(), ownership::VOLUME_KEYS).is_empty())
            .count(),
    }
}

pub fn container_status(
    c: &ContainerInspect,
    template_xml: Option<&str>,
    autostart: &[String],
    icon_base: &str,
    volumes: &BTreeMap<String, VolumeInspect>,
) -> DockerContainerStatus {
    let name = c.short_name().to_string();
    let icon = template_xml
        .and_then(template::extract_icon)
        .or_else(|| c.label(ICON_LABEL).map(str::to_string));
    DockerContainerStatus {
        state: c.state.status.clone(),
        has_template: template_xml.is_some(),
        managed: c.label(MANAGED_LABEL).map(str::to_string),
        orca_icon: icon
            .as_deref()
            .is_some_and(|i| template::is_orca_icon(icon_base, i)),
        icon,
        autostart: autostart.contains(&name),
        volumes_outside_appdata: c
            .volumes()
            .filter(|m| !Path::new(&m.source).starts_with(host::APPDATA))
            .filter_map(|m| m.name.clone())
            .collect(),
        missing_labels: ownership::missing(
            &c.config.labels.clone().unwrap_or_default(),
            ownership::CONTAINER_KEYS,
        ),
        volumes: c
            .volumes()
            .filter_map(|m| {
                let n = m.name.clone()?;
                let v = volumes.get(&n);
                Some(VolumeLabelStatus {
                    anonymous: v.is_some_and(VolumeInspect::is_anonymous),
                    missing_labels: ownership::missing(
                        &v.map(VolumeInspect::labels).unwrap_or_default(),
                        ownership::VOLUME_KEYS,
                    ),
                    target: m.destination.clone(),
                    name: n,
                })
            })
            .collect(),
        name,
    }
}

#[orca_tool(
    id = "01a2924d-bf1b-704e-b2c8-84ef05722357",
    domain = "unraid",
    verb = "docker.status",
    description = "Per-container Unraid adoption state on this host: template, managed label, icon, autostart, docker volumes and orca ownership-label coverage, plus host-wide dangling and label-coverage counts."
)]
async fn unraid_docker_status(
    args: UnraidDockerStatusArgs,
    _ctx: &ToolCtx,
) -> Result<DockerStatusOutput> {
    let base = icon_base(args.icon_base)?;
    let autostart = host::read_autostart();
    let volumes = host::inspect_volumes().await?;
    let mut containers: Vec<DockerContainerStatus> = host::inspect_all()
        .await?
        .iter()
        .map(|c| {
            let xml = std::fs::read_to_string(template::template_path(c.short_name())).ok();
            container_status(c, xml.as_deref(), &autostart, &base, &volumes)
        })
        .collect();
    containers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(DockerStatusOutput {
        label_coverage: label_coverage(&containers, &volumes),
        containers,
        dangling_volumes: host::dangling_volumes().await?.len(),
        dangling_images: host::dangling_images().await?.len(),
    })
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DockerChange {
    pub dry_run: bool,
    pub tool: String,
    pub name: String,
    #[orca(description = "True when execute would proceed: no fidelity diff and no blockers.")]
    pub ready: bool,
    #[orca(
        description = "What the call applies (on a dry run, what execute would apply), including what it cannot."
    )]
    pub summary: String,
    #[orca(description = "Path of the container's dockerMan template.")]
    pub template_path: String,
    #[orca(description = "The template to be written; secret values masked.")]
    pub template_xml: String,
    #[orca(description = "The `docker create` command dockerMan renders; secret values masked.")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_command: Option<String>,
    #[orca(description = "Live vs rendered differences that block. Must be empty.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fidelity_diff: Vec<String>,
    #[orca(description = "Differences that are the point of the change.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intended_changes: Vec<String>,
    #[orca(description = "Reasons the change cannot be applied. Must be empty.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
    #[orca(description = "Every orca ownership label written, per container and volume.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<LabelWrite>,
    #[orca(
        description = "The root path used, template settings not applied, and whether there is nothing to apply."
    )]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[orca(description = "The ordered steps, when `dryRun`.")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<ExecutionPlan>,
    #[orca(description = "Per-step results, when applied.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<StepOutcome>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LabelWrite {
    #[orca(description = "`container` or `volume`.")]
    pub kind: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
}

/// The labels the recreated container `name` and each converted volume get.
pub fn label_writes(
    name: &str,
    labels: &BTreeMap<String, String>,
    conversions: &[Conversion],
) -> Vec<LabelWrite> {
    (!labels.is_empty())
        .then(|| LabelWrite {
            kind: "container".to_string(),
            name: name.to_string(),
            labels: labels.clone(),
        })
        .into_iter()
        .chain(conversions.iter().map(|c| LabelWrite {
            kind: "volume".to_string(),
            name: c.new.clone(),
            labels: c.labels.clone(),
        }))
        .collect()
}

/// The conversions whose `volume-nocopy` waits for execute, as a note.
pub fn nocopy_note(s: &Snapshot, conversions: &[Conversion]) -> Option<String> {
    let unknown: Vec<&str> = conversions
        .iter()
        .filter(|c| s.empty_unknown.contains(&c.old))
        .map(|c| c.old.as_str())
        .collect();
    (!unknown.is_empty()).then(|| {
        format!(
            "whether [{}] are empty (volume-nocopy) is decided at execute: the probe runs as \
             root, for an admin caller only",
            unknown.join(", ")
        )
    })
}

/// What the labels and conversions add to a summary: `, write …, convert …`.
fn ownership_summary(labels: &BTreeMap<String, String>, conversions: &[Conversion]) -> String {
    let mut out = String::new();
    if !labels.is_empty() {
        out.push_str(", write orca's ownership labels");
    }
    if !conversions.is_empty() {
        out.push_str(&format!(
            ", convert anonymous volumes [{}] to labeled volumes",
            conversions
                .iter()
                .map(|c| c.old.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

/// set_icon's summary, naming only what it applies and what it cannot.
pub fn set_icon_summary(
    name: &str,
    url: &str,
    unchanged: bool,
    labels: &BTreeMap<String, String>,
    conversions: &[Conversion],
    not_applied: &[String],
) -> String {
    let mut out = if unchanged {
        format!("{name} already has icon {url} and what the template can carry; nothing to change")
    } else {
        format!(
            "set {name}'s icon to {url}{} and rebuild",
            ownership_summary(labels, conversions)
        )
    };
    if !not_applied.is_empty() {
        out.push_str(&format!("; not applied: {}", not_applied.join("; ")));
    }
    out
}

fn execution_plan<A: Serialize>(
    tool: &str,
    args: &A,
    name: &str,
    run_id: &str,
    summary: String,
    steps: &[Step],
) -> Result<ExecutionPlan> {
    let inputs = serde_json::to_value(args)?;
    Ok(ExecutionPlan::generic(tool, inputs.into()).detailed(
        summary,
        steps.iter().map(|s| s.change(name, run_id)).collect(),
    ))
}

/// Inspect `name` (S13: refusing an id-prefix match) and its images.
/// `probe_empty` runs the root emptiness probe of its anonymous volumes;
/// only an admin caller may reach root, so a dry run by anyone else leaves
/// them in `empty_unknown`.
async fn snapshot(name: &str, probe_empty: bool) -> Result<Snapshot> {
    let (container, container_raw) = host::inspect_container_raw(name).await?;
    if container.short_name() != name {
        bail!(
            "`{name}` resolved to container {:?}; pass the exact container name",
            container.short_name()
        );
    }
    let (image, image_raw) = host::inspect_image_raw(&container.image).await?;
    let tag_image_id = host::inspect_image_raw(&container.config.image)
        .await
        .ok()
        .map(|(i, _)| i.id);
    let mut volumes = BTreeMap::new();
    for m in container.volumes() {
        if let Some(n) = &m.name
            && let Ok(v) = host::inspect_volume(n).await
        {
            volumes.insert(n.clone(), v);
        }
    }
    let mut conversion_targets = BTreeMap::new();
    let mut empty_volumes = BTreeSet::new();
    let mut empty_unknown = BTreeSet::new();
    let runner = privileged::runner();
    for m in container.volumes() {
        let Some(old) = m
            .name
            .as_ref()
            .filter(|n| volumes.get(*n).is_some_and(VolumeInspect::is_anonymous))
        else {
            continue;
        };
        let new = ownership::converted_name(name, &m.destination);
        if let Ok(v) = host::inspect_volume(&new).await {
            conversion_targets.insert(new, v);
        }
        if !probe_empty {
            empty_unknown.insert(old.clone());
        } else if let Some(r) = &runner
            && r.run(&PrivilegedOp::VolumeEmpty {
                volume: old.clone(),
            })
            .await
            .is_ok_and(|e| e == privileged::VOLUME_EMPTY)
        {
            empty_volumes.insert(old.clone());
        }
    }
    let compose_file = container
        .label(inspect::COMPOSE_WORKING_DIR)
        .and_then(|d| host::compose_file(Path::new(d)));
    Ok(Snapshot {
        image,
        image_raw,
        tag_image_id,
        all: host::inspect_all().await?,
        volumes,
        conversion_targets,
        empty_volumes,
        empty_unknown,
        existing_template: std::fs::read_to_string(template::template_path(name)).ok(),
        templates: host::list_templates(),
        autostart: host::read_autostart(),
        run_id: privileged::new_run_id(),
        nonce: host::random_suffix(),
        daemon_log_opts: std::fs::read_to_string(host::DOCKER_CFG)
            .map(|c| host::daemon_log_opts(&c))
            .unwrap_or_default(),
        stacks_root_problems: stacks_root_problems(&orphans::stacks_roots()),
        stacks_roots: orphans::stacks_roots(),
        compose_file,
        container,
        container_raw,
    })
}

/// Why root may not retire stacks from each root: the root, or a
/// pre-existing `<root>-retired`, is not a root-owned, non-group/world-
/// writable directory.
fn stacks_root_problems(roots: &[PathBuf]) -> BTreeMap<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    roots
        .iter()
        .filter_map(|r| {
            let md = std::fs::metadata(r).ok()?;
            if let Some(w) = safefs::root_owned_problem(r, md.uid(), md.mode()) {
                return Some((r.clone(), w));
            }
            let retired = PathBuf::from(format!("{}-retired", r.display()));
            let md = std::fs::symlink_metadata(&retired).ok()?;
            let why = if !md.is_dir() {
                Some(format!(
                    "pre-existing {} is not a real directory; remove it",
                    retired.display()
                ))
            } else {
                safefs::root_owned_problem(&retired, md.uid(), md.mode())
                    .map(|w| format!("pre-existing {w}"))
            };
            why.map(|w| (r.clone(), w))
        })
        .collect()
}

fn split_deltas(deltas: Vec<Delta>, r: &Redactor) -> (Vec<String>, Vec<String>) {
    let (intended, blocking): (Vec<_>, Vec<_>) = deltas.into_iter().partition(|d| d.intended);
    (
        blocking.into_iter().map(|d| r.text(&d.msg)).collect(),
        intended.into_iter().map(|d| r.text(&d.msg)).collect(),
    )
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidDockerSetIconArgs {
    #[orca(description = "Container whose template gets the icon.")]
    #[arg(long)]
    pub name: String,
    #[orca(description = "argyle-labs repo whose `assets/icon-256.png` becomes the icon.")]
    #[arg(long)]
    pub repo: String,
    #[orca(description = "https base URL the repo lives under; its host must be allowlisted.")]
    #[arg(long)]
    #[serde(default, alias = "icon_base")]
    pub icon_base: Option<String>,
    #[orca(description = "Apply. Omitted, returns the plan and changes nothing.")]
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// Steps for set_icon, given the patched template, what dockerMan renders
/// from it (`expect`) and the anonymous volumes it converts.
pub fn set_icon_steps(
    s: &Snapshot,
    xml: &str,
    url: &str,
    expect: RunSpec,
    conversions: &[Conversion],
) -> Vec<Step> {
    let c = &s.container;
    let was_running = c.state.running;
    let in_autostart = s.autostart.iter().any(|n| n == c.short_name());
    let mut steps = vec![Step::Probe];
    if !conversions.is_empty() && was_running {
        steps.push(Step::Stop);
    }
    conversion_steps(&mut steps, conversions);
    steps.push(Step::SaveInspect {
        json: s.container_raw.to_string(),
    });
    steps.push(Step::WriteTemplate {
        xml: xml.to_string(),
    });
    autostart_steps(&mut steps, in_autostart, was_running, in_autostart, |st| {
        if !conversions.is_empty() {
            st.push(Step::EnsureStopped);
        }
        st.push(Step::Rebuild)
    });
    steps.push(Step::EnsureState {
        running: was_running,
    });
    steps.push(Step::VerifyManaged {
        running: was_running,
        icon: Some(url.to_string()),
        image_id: c.image.clone(),
        expect: Box::new(expect),
        mode: DiffMode::SetIcon,
    });
    steps.push(Step::ClearIconCache);
    steps.push(Step::RefreshIcons);
    if !conversions.is_empty() {
        steps.push(Step::RemoveOwnAnonymousVolumes {
            candidates: conversions.iter().map(|c| c.old.clone()).collect(),
        });
    }
    steps
}

/// Blockers specific to set_icon (B2 and B1).
pub fn set_icon_blockers(s: &Snapshot) -> Vec<String> {
    let mut b = Vec::new();
    let managed = s.container.label(MANAGED_LABEL).unwrap_or_default();
    if managed != MANAGED_BY_DOCKERMAN {
        b.push(format!(
            "{} is not dockerMan-managed ({MANAGED_LABEL}={managed:?}); adopt it with unraid.docker.adopt",
            s.container.short_name()
        ));
    }
    b.extend(image_blocker(s));
    b
}

#[orca_tool(
    id = "01a2924d-bf1b-73a9-938f-93b61dfb433b",
    domain = "unraid",
    verb = "docker.set_icon",
    role = "admin",
    execute_gated = false,
    reaches = ["privileged.apply"],
    description = "Point a dockerMan-managed container's template at an argyle-labs repo icon, give it orca's ownership labels and convert its anonymous volumes to labeled ones, rebuild it (keeping its running/stopped state and autostart) and refresh both icon caches. Refuses unless the patched template reproduces the live container; changes nothing when it already has all of that."
)]
pub(crate) async fn unraid_docker_set_icon(
    args: UnraidDockerSetIconArgs,
    ctx: &ToolCtx,
) -> Result<DockerChange> {
    const TOOL: &str = "unraid.docker.set_icon";
    validate_name("container name", &args.name)?;
    validate_name("repo", &args.repo)?;
    let base = icon_base(args.icon_base.clone())?;
    let admin = authorize_execute(TOOL, ctx.relay_caller().as_ref());
    let is_admin = admin.is_ok();
    if args.execute {
        admin?;
    }
    let name = args.name.as_str();
    let path = template::template_path(name);
    let s = snapshot(name, is_admin).await?;
    let current = s.existing_template.clone().ok_or_else(|| {
        anyhow!("{name} has no Unraid template at {path}; adopt it with unraid.docker.adopt")
    })?;
    let url = template::icon_url(&base, &args.repo);
    let with_icon = template::set_icon(&current, &url).map_err(|e| anyhow!("{path}: {e}"))?;

    let (live, mut unsupported) = live_spec(&s.container, &s.image);
    unsupported.extend(inspect::unmodelled(&s.container_raw, &s.image_raw, false));
    let baked = inspect::baked_env(&s.image);
    let mut blockers = set_icon_blockers(&s);
    let SetIconPatch {
        xml,
        target,
        conversions,
        labels,
        intended: patch_intended,
        blockers: patch_blockers,
        not_applied,
    } = set_icon_patch(&s, &live, &with_icon);
    blockers.extend(patch_blockers.into_iter().map(|b| format!("{path}: {b}")));
    let unchanged = xml == current
        && conversions.is_empty()
        && patch_intended.is_empty()
        && s.container.label(ICON_LABEL) == Some(url.as_str());
    let runner = privileged::runner();
    blockers.extend(root_path_blocker(runner.as_deref(), is_admin).await);
    let (rendered_command, rendered, deltas) = match host::render_command(&xml).await {
        Ok(cmd) => {
            let (got, d) = fidelity(
                &target,
                &unsupported,
                &baked,
                &s.daemon_log_opts,
                &cmd,
                DiffMode::SetIcon,
            );
            (Some(cmd), got, d)
        }
        Err(e) => {
            blockers.push(format!("dockerMan could not render the template: {e:#}"));
            (None, None, Vec::new())
        }
    };
    let r = redactor_for(&s.container, &rendered.iter().collect::<Vec<_>>());
    let (fidelity_diff, intended) = split_deltas(deltas, &r);
    let old_icon = template::extract_icon(&current);
    let mut intended_changes: Vec<String> = (old_icon.as_deref() != Some(url.as_str()))
        .then(|| format!("icon {} -> {url}", old_icon.as_deref().unwrap_or("(none)")))
        .into_iter()
        .collect();
    intended_changes.extend(patch_intended.iter().map(|i| r.text(i)));
    intended_changes.extend(intended);
    let ready = blockers.is_empty() && fidelity_diff.is_empty() && rendered.is_some();
    let steps = if unchanged {
        Vec::new()
    } else {
        set_icon_steps(
            &s,
            &xml,
            &url,
            rendered.clone().unwrap_or(target.clone()),
            &conversions,
        )
    };

    let summary = set_icon_summary(name, &url, unchanged, &labels, &conversions, &not_applied);
    let mut out = DockerChange {
        dry_run: !args.execute,
        tool: TOOL.to_string(),
        name: name.to_string(),
        ready,
        summary: summary.clone(),
        template_path: path,
        template_xml: r.text(&redact::mask_template_xml(&xml)),
        rendered_command: rendered_command.as_deref().map(|c| mask_command(c, &r)),
        fidelity_diff,
        intended_changes,
        blockers: blockers.iter().map(|b| r.text(b)).collect(),
        labels: label_writes(name, &labels, &conversions),
        notes: runner
            .iter()
            .map(|x| format!("root path: {}", x.kind()))
            .chain(
                not_applied
                    .iter()
                    .map(|n| format!("{}: {n}", template::template_path(name))),
            )
            .chain(unchanged.then(|| "nothing to apply".to_string()))
            .chain((!is_admin).then(|| ROOT_UNCHECKED_NOTE.to_string()))
            .chain(nocopy_note(&s, &conversions))
            .collect(),
        plan: None,
        steps: Vec::new(),
    };
    if !args.execute {
        out.plan = Some(execution_plan(
            TOOL, &args, name, &s.run_id, summary, &steps,
        )?);
        return Ok(out);
    }
    if !ready {
        let mut why = out.blockers.clone();
        why.extend(out.fidelity_diff.iter().cloned());
        bail!("{TOOL}: refusing to execute: {}", why.join("; "));
    }
    let runner = runner.ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
    let cx = ApplyCtx {
        tool: TOOL,
        name: name.to_string(),
        run_id: s.run_id.clone(),
        nonce: s.nonce.clone(),
        was_running: s.container.state.running,
        autostart_before: s.autostart.iter().any(|n| n == name),
        had_template: true,
        original: live,
        conversions,
        redactor: r,
        state: std::sync::Mutex::new(ApplyState::new(&s.container)),
    };
    out.steps = apply(&host::LiveOps { runner }, &cx, &steps).await?;
    Ok(out)
}

/// What set_icon writes besides the icon.
pub struct SetIconPatch {
    pub xml: String,
    /// The live spec with the labels and converted mounts applied.
    pub target: RunSpec,
    pub conversions: Vec<Conversion>,
    pub labels: BTreeMap<String, String>,
    pub intended: Vec<String>,
    pub blockers: Vec<String>,
    /// What the template cannot take, and why; the icon is still set.
    pub not_applied: Vec<String>,
}

/// Add orca's ownership labels to the template's ExtraParams and turn each
/// anonymous volume's Path entry into a labeled `--mount`. A template whose
/// ExtraParams cannot be rewritten keeps the icon-only patch.
pub fn set_icon_patch(s: &Snapshot, live: &RunSpec, xml: &str) -> SetIconPatch {
    let name = s.container.short_name();
    let labels = ownership::container_labels(name);
    let mut xml = match template::set_labels(xml, &labels) {
        Ok(x) => x,
        Err(e) => {
            return SetIconPatch {
                xml: xml.to_string(),
                target: live.clone(),
                conversions: Vec::new(),
                labels: BTreeMap::new(),
                intended: Vec::new(),
                blockers: Vec::new(),
                not_applied: vec![format!(
                    "ownership labels and anonymous-volume conversions not applied: {e}"
                )],
            };
        }
    };
    let (planned, blockers) = ownership::plan_conversions(
        &s.container,
        &s.volumes,
        &s.conversion_targets,
        &s.empty_volumes,
        &s.all,
        &[],
    );
    let mut target = live.clone();
    target.labels.extend(labels.clone());
    let mut intended =
        ownership::label_changes(&format!("container {name}"), &live.labels, &labels);
    let mut conversions = Vec::new();
    let mut not_applied = Vec::new();
    for cv in planned {
        match template::path_to_mount(&xml, &cv.old, &cv.mount_arg()) {
            Ok(x) => {
                xml = x;
                convert_mount(&mut target, &cv);
                intended.push(format!(
                    "anonymous volume {} at {} -> volume {}",
                    cv.old, cv.target, cv.new
                ));
                conversions.push(cv);
            }
            Err(e) => not_applied.push(format!("anonymous volume {} not converted: {e}", cv.old)),
        }
    }
    SetIconPatch {
        xml,
        target,
        conversions,
        labels,
        intended,
        blockers,
        not_applied,
    }
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidDockerAdoptArgs {
    #[orca(description = "Container to adopt (exact name).")]
    #[arg(long)]
    pub name: String,
    #[orca(description = "argyle-labs repo whose `assets/icon-256.png` becomes the icon.")]
    #[arg(long)]
    #[serde(default)]
    pub repo: Option<String>,
    #[orca(
        description = "Copy each local docker volume into `/mnt/user/appdata/<name>/` and mount that instead; the old volumes are removed once the copy is verified and the recreated container runs."
    )]
    #[arg(long)]
    #[serde(default, alias = "migrate_volumes")]
    pub migrate_volumes: bool,
    #[orca(
        description = "Start with the array (Unraid autostart). Default: on if the container is running or already listed."
    )]
    #[arg(long)]
    #[serde(default)]
    pub autostart: Option<bool>,
    #[orca(description = "https base URL the repo lives under; its host must be allowlisted.")]
    #[arg(long)]
    #[serde(default, alias = "icon_base")]
    pub icon_base: Option<String>,
    #[orca(description = "Apply. Omitted, returns the plan and changes nothing.")]
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_tool(
    id = "01a2924d-bf1b-70e4-a075-0a1a1922c81a",
    domain = "unraid",
    verb = "docker.adopt",
    role = "admin",
    execute_gated = false,
    reaches = ["privileged.apply"],
    description = "Recreate a docker-run or compose container as an Unraid dockerMan container: write `my-<name>.xml`, prove dockerMan's rendered command reproduces the live container, rebuild through `rebuild_container`, then remove only what the container itself left behind. Refuses on any unexplained difference."
)]
pub(crate) async fn unraid_docker_adopt(
    args: UnraidDockerAdoptArgs,
    ctx: &ToolCtx,
) -> Result<DockerChange> {
    const TOOL: &str = "unraid.docker.adopt";
    validate_name("container name", &args.name)?;
    if let Some(r) = &args.repo {
        validate_name("repo", r)?;
    }
    let base = icon_base(args.icon_base.clone())?;
    let admin = authorize_execute(TOOL, ctx.relay_caller().as_ref());
    let is_admin = admin.is_ok();
    if args.execute {
        admin?;
    }
    let name = args.name.as_str();
    let s = snapshot(name, is_admin).await?;
    let mut plan = plan_adopt(
        &s,
        &AdoptOpts {
            repo: args.repo.clone(),
            icon_base: base,
            migrate_volumes: args.migrate_volumes,
            autostart: args.autostart,
        },
    );

    let mut blockers = plan.blockers.clone();
    let runner = privileged::runner();
    blockers.extend(root_path_blocker(runner.as_deref(), is_admin).await);
    for m in &plan.migrations {
        if host::is_nonempty_dir(Path::new(&m.to)) {
            blockers.push(format!("{} already has content", m.to));
        }
    }
    let (rendered_command, rendered, deltas) = match host::render_command(&plan.template_xml).await
    {
        Ok(cmd) => {
            let (got, d) = fidelity(
                &plan.target,
                &plan.unsupported,
                &plan.baked_env,
                &s.daemon_log_opts,
                &cmd,
                DiffMode::Adopt,
            );
            (Some(cmd), got, d)
        }
        Err(e) => {
            blockers.push(format!("dockerMan could not render the template: {e:#}"));
            (None, None, Vec::new())
        }
    };
    if let Some(got) = &rendered {
        for st in &mut plan.steps {
            if let Step::VerifyManaged { expect, .. } = st {
                **expect = got.clone();
            }
        }
    }
    let r = redactor_for(
        &s.container,
        &[&plan.target]
            .into_iter()
            .chain(rendered.iter())
            .collect::<Vec<_>>(),
    );
    let (fidelity_diff, intended) = split_deltas(deltas, &r);
    let mut intended_changes: Vec<String> = plan.intended.iter().map(|i| r.text(i)).collect();
    intended_changes.extend(intended);
    let mut notes = Vec::new();
    if let Some(l) = &plan.compose
        && let Some(why) = &l.keep_reason
    {
        notes.push(r.text(&format!("compose stack kept: {why}")));
    }
    notes.push(format!(
        "autostart {}",
        if plan.autostart { "on" } else { "off" }
    ));
    if let Some(r) = &runner {
        notes.push(format!("root path: {}", r.kind()));
    }
    if !is_admin {
        notes.push(ROOT_UNCHECKED_NOTE.to_string());
    }
    notes.extend(nocopy_note(&s, &plan.conversions));
    let ready = blockers.is_empty() && fidelity_diff.is_empty() && rendered.is_some();
    let summary = if ready {
        format!(
            "adopt {name} as an Unraid-managed container{}",
            ownership_summary(&plan.labels, &plan.conversions)
        )
    } else {
        format!("adopt {name}: NOT ready — see fidelityDiff/blockers")
    };

    let mut out = DockerChange {
        dry_run: !args.execute,
        tool: TOOL.to_string(),
        name: name.to_string(),
        ready,
        summary: summary.clone(),
        template_path: template::template_path(name),
        template_xml: r.text(&redact::mask_template_xml(&plan.template_xml)),
        rendered_command: rendered_command.as_deref().map(|c| mask_command(c, &r)),
        fidelity_diff,
        intended_changes,
        blockers: blockers.iter().map(|b| r.text(b)).collect(),
        labels: label_writes(name, &plan.labels, &plan.conversions),
        notes,
        plan: None,
        steps: Vec::new(),
    };
    if !args.execute {
        out.plan = Some(execution_plan(
            TOOL,
            &args,
            name,
            &s.run_id,
            summary,
            &plan.steps,
        )?);
        return Ok(out);
    }
    if !ready {
        let mut why = out.blockers.clone();
        why.extend(out.fidelity_diff.iter().cloned());
        bail!("{TOOL}: refusing to execute: {}", why.join("; "));
    }
    let runner = runner.ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
    let cx = ApplyCtx {
        tool: TOOL,
        name: name.to_string(),
        run_id: s.run_id.clone(),
        nonce: s.nonce.clone(),
        was_running: plan.was_running,
        autostart_before: s.autostart.iter().any(|n| n == name),
        had_template: s.existing_template.is_some(),
        original: plan.live.clone(),
        conversions: plan.conversions.clone(),
        redactor: r,
        state: std::sync::Mutex::new(ApplyState::new(&s.container)),
    };
    out.steps = apply(&host::LiveOps { runner }, &cx, &plan.steps).await?;
    Ok(out)
}

#[cfg(test)]
mod tests;
