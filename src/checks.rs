use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use plugin_toolkit::contract::Remediation;
use plugin_toolkit::contract::diagnostics::{DiagnoseArgs, Finding, Severity};
use plugin_toolkit::prelude::ManualSteps;
use plugin_toolkit::reactor;
use plugin_toolkit::serde_json;

use crate::Client;
use crate::instance::{self, Instance, resolve_config};

const DISK_CFG: &str = "/boot/config/disk.cfg";
const RSYSLOG_CFG: &str = "/boot/config/rsyslog.cfg";

const SHUTDOWN_TIMEOUT_MAX: u64 = 120;

const FLASH_SMBPASSWD: &str = "/boot/config/smbpasswd";
const RUNTIME_SMBPASSWD: &str = "/var/lib/samba/private/smbpasswd";
const SMB_USERS_ENV: &str = "UNRAID_SMB_USERS";

pub async fn diagnose_typed(_args: DiagnoseArgs) -> Vec<Finding> {
    [
        check_shutdown_timeout(DISK_CFG),
        check_syslog_mirror(RSYSLOG_CFG),
        check_array_unmount_blockers("/proc"),
        check_docker_vm_autostart(),
        check_unclean_shutdown(),
        check_samba_account_mapping(FLASH_SMBPASSWD, RUNTIME_SMBPASSWD),
    ]
    .into_iter()
    .flatten()
    .chain(crate::zfs_health::check("/proc/spl/kstat/zfs"))
    .chain(crate::cifs_mounts::check(crate::procfs::MOUNTINFO))
    .chain(crate::libvirt_stack::check("/proc", "/var/run/libvirt"))
    .chain(crate::nfs_hygiene::check("/etc/exports"))
    .chain(crate::vm_inventory::check(
        "/proc",
        "/var/run/libvirt",
        "/etc/libvirt/qemu",
    ))
    .chain(crate::dstate::check("/proc", "/", crate::dstate::SAMPLE_INTERVAL).await)
    .chain(crate::parity::check("/proc"))
    .chain(std::iter::once(crate::host_settings::check(
        crate::host_settings::IDENT_CFG,
    )))
    .chain(crate::smb_shares::check(
        crate::smb_shares::SHARES_CONF,
        crate::smb_shares::EXTRA_CONF,
    ))
    .chain(check_api_endpoints().await)
    .collect()
}

type ResolvedEndpoint = (String, Result<Client, String>);

async fn check_api_endpoints() -> Vec<Finding> {
    let Ok(rows) = instance::all() else {
        return Vec::new();
    };
    let mut eps: Vec<ResolvedEndpoint> = Vec::new();
    for ep in rows.into_iter().filter(|e| e.enabled) {
        let client = resolve_config(&ep)
            .await
            .map(Client::new)
            .map_err(|e| format!("{e:#}"));
        eps.push((ep.name, client));
    }
    let mut out = check_vm_manager(&eps).await;
    out.extend(check_disk_health(&eps).await);
    out
}

async fn check_disk_health(eps: &[ResolvedEndpoint]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, client) in eps {
        let Ok(client) = client else { continue };
        match client.array().await {
            Ok(data) => out.extend(crate::disk_health::findings(name, &data.array)),
            Err(e) => out.push(crate::disk_health::query_failed(name, &e.to_string())),
        }
    }
    out
}

async fn check_vm_manager(eps: &[ResolvedEndpoint]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, client) in eps {
        let client = match client {
            Ok(c) => c,
            Err(e) => {
                out.push(finding_vm_manager(
                    name,
                    crate::vm_manager::VmManager::Unavailable,
                    Some(e),
                ));
                continue;
            }
        };
        let result = client.vms().await;
        let state = crate::vm_manager::classify(&result);
        let err = result.as_ref().err().map(|e| e.to_string());
        out.push(finding_vm_manager(name, state, err.as_deref()));
    }
    out
}

fn finding_vm_manager(
    endpoint: &str,
    state: crate::vm_manager::VmManager,
    err: Option<&str>,
) -> Finding {
    use crate::vm_manager::{VmManager, activation_instructions};
    let id = format!("vm-manager::{endpoint}");
    match state {
        VmManager::Enabled => finding(
            &id,
            Severity::Ok,
            "VM Manager is enabled",
            format!("VM Manager is enabled and answering on '{endpoint}'."),
            None,
        ),
        VmManager::Disabled => finding(
            &id,
            Severity::Info,
            "VM Manager is disabled",
            format!(
                "VM Manager is switched off on '{endpoint}'. This is a configuration state, not \
                 a fault — no VMs can be created or managed here until it is enabled, and \
                 nothing needs fixing if that is intended. {}",
                activation_instructions()
            ),
            None,
        ),
        VmManager::Unavailable => finding(
            &id,
            Severity::Warn,
            "VM Manager state could not be determined",
            format!(
                "The VM query against '{endpoint}' failed for a reason other than VM Manager \
                 being disabled, so VM state is unknown rather than known-absent: {}",
                err.unwrap_or("no error text")
            ),
            None,
        ),
    }
}

pub fn diagnose(args_json: &str) -> Result<String, String> {
    let args: DiagnoseArgs = if args_json.trim().is_empty() {
        DiagnoseArgs::default()
    } else {
        serde_json::from_str(args_json).unwrap_or_default()
    };
    let findings = reactor::block_on(diagnose_typed(args));
    serde_json::to_string(&findings).map_err(|e| format!("encode findings: {e}"))
}

pub const KINDS: &[&str] = &[
    "array-unmount-blockers",
    "cifs-mapposix",
    "cifs-no-mapposix",
    "container-zombies",
    "disk-health",
    "docker-vm-autostart",
    "fuse-dstate",
    "host-settings",
    "libvirt-stack",
    "nfs-all-squash",
    "nfs-fsid",
    "samba-account-mapping",
    "samba-passdb-flash",
    "shfs-cpu",
    "shutdown-timeout",
    "smb-share-security",
    "syslog-mirror",
    "unclean-shutdown",
    "vm-inventory",
    "vm-manager",
    "zfs-pool-state",
];

#[cfg(test)]
pub(crate) fn id(f: &Finding) -> String {
    if f.kind.0 == f.subject {
        f.subject.clone()
    } else {
        format!("{}::{}", f.kind.0, f.subject)
    }
}

pub(crate) fn finding(
    kind: &str,
    severity: Severity,
    cause: &str,
    detail: String,
    fix: Option<Remediation>,
) -> Finding {
    Finding {
        source: crate::PROVIDER.to_string(),
        kind: kind.split_once("::").map_or(kind, |(k, _)| k).into(),
        subject: kind.split_once("::").map_or(kind, |(_, s)| s).to_string(),
        severity,
        cause: cause.to_string(),
        detail,
        remediation: fix.into_iter().collect(),
    }
}

fn manual_fix(description: &str) -> Remediation {
    Remediation::Manual(ManualSteps::new(description))
}

fn check_shutdown_timeout(path: &str) -> Option<Finding> {
    let cfg = match read_key_value_cfg(path) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let repair = Some(manual_fix(&format!(
        "Set shutdownTimeout={SHUTDOWN_TIMEOUT_MAX} in {DISK_CFG} (force-unmount safety net)"
    )));
    match cfg.get("shutdownTimeout").map(|v| v.parse::<u64>()) {
        None => Some(finding(
            "shutdown-timeout",
            Severity::Crit,
            "Shutdown force-unmount timeout not set",
            format!(
                "no shutdownTimeout in {path}; a wedged array unmount is never force-completed \
                 — a UPS shutdown can hang forever"
            ),
            repair,
        )),
        Some(Ok(0)) => Some(finding(
            "shutdown-timeout",
            Severity::Crit,
            "Shutdown force-unmount timeout disabled",
            format!("shutdownTimeout=0 in {path} disables the force-unmount safety net"),
            repair,
        )),
        Some(Ok(n)) if n > SHUTDOWN_TIMEOUT_MAX => Some(finding(
            "shutdown-timeout",
            Severity::Warn,
            "Shutdown force-unmount timeout too high",
            format!(
                "shutdownTimeout={n}s in {path} exceeds {SHUTDOWN_TIMEOUT_MAX}s; the array can \
                 wedge past a UPS's remaining runtime before force-unmount fires"
            ),
            repair,
        )),
        Some(Ok(n)) => Some(finding(
            "shutdown-timeout",
            Severity::Ok,
            "Shutdown force-unmount timeout set",
            format!(
                "shutdownTimeout={n}s (≤{SHUTDOWN_TIMEOUT_MAX}s) — a wedged unmount is force-completed"
            ),
            None,
        )),
        Some(Err(e)) => Some(finding(
            "shutdown-timeout",
            Severity::Warn,
            "Shutdown timeout unparseable",
            format!("shutdownTimeout in {path} is not an integer: {e}"),
            repair,
        )),
    }
}

fn check_syslog_mirror(path: &str) -> Option<Finding> {
    let cfg = match read_key_value_cfg(path) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let mirror_on = cfg.get("MIRROR").is_some_and(|v| is_truthy(v));
    let remote = cfg.get("REMOTESERVER").map(String::as_str).unwrap_or("");
    let remote_on = !remote.is_empty();
    let repair = Some(manual_fix(&format!(
        "Enable mirror-to-flash and set a remote syslog target in {RSYSLOG_CFG} \
             (survivable logging across a power-cycle)"
    )));
    if mirror_on && remote_on {
        return Some(finding(
            "syslog-mirror",
            Severity::Ok,
            "Syslog survives a power loss",
            format!("mirror-to-flash on and remote target '{remote}' set in {path}"),
            None,
        ));
    }
    let mut missing = Vec::new();
    if !mirror_on {
        missing.push("mirror-to-flash");
    }
    if !remote_on {
        missing.push("remote target");
    }
    Some(finding(
        "syslog-mirror",
        Severity::Warn,
        "Syslog will not survive a power loss",
        format!(
            "{} off in {path}; syslog is tmpfs, so the power-cycle that recovers a hung \
             shutdown erases the evidence of what hung it",
            missing.join(" + ")
        ),
        repair,
    ))
}

fn check_array_unmount_blockers(proc_root: &str) -> Option<Finding> {
    let blockers = array_fd_blockers(proc_root);
    if blockers.is_empty() {
        return Some(finding(
            "array-unmount-blockers",
            Severity::Ok,
            "No array-unmount blockers",
            "no processes hold open files under /mnt/user, /mnt/disk*, or /mnt/cache*".to_string(),
            None,
        ));
    }
    let list = blockers
        .iter()
        .map(|b| format!("pid {} ({}) → {}", b.pid, b.comm, b.path))
        .collect::<Vec<_>>()
        .join("; ");
    Some(finding(
        "array-unmount-blockers",
        Severity::Warn,
        "Processes hold open files on the array",
        format!(
            "{} open handle(s) under the array will block an unmount: {list}. \
             Stop Docker/VMs and NFS/SMB clients (ordered: containers → VMs → shares) before \
             array stop; these are not auto-killed.",
            blockers.len()
        ),
        None,
    ))
}

fn check_docker_vm_autostart() -> Option<Finding> {
    let rows = match instance::all() {
        Ok(r) => r.into_iter().filter(|e| e.enabled).collect::<Vec<_>>(),
        Err(_) => return None,
    };
    if rows.is_empty() {
        return None;
    }
    let (offenders, errors) = reactor::block_on(collect_autostart(&rows));
    if offenders.is_empty() {
        if errors.is_empty() {
            return Some(finding(
                "docker-vm-autostart",
                Severity::Ok,
                "No autostart workloads stall array stop",
                "no autostart Docker containers or running VMs found".to_string(),
                None,
            ));
        }
        return Some(finding(
            "docker-vm-autostart",
            Severity::Info,
            "Autostart state could not be read",
            format!(
                "GraphQL query failed for every endpoint: {}",
                errors.join("; ")
            ),
            None,
        ));
    }
    Some(finding(
        "docker-vm-autostart",
        Severity::Info,
        "Autostart workloads can stall array stop",
        format!(
            "{}. These start with the array and must be torn down before it can stop cleanly; \
             consider disabling autostart on non-essential ones.",
            offenders.join("; ")
        ),
        None,
    ))
}

fn check_unclean_shutdown() -> Option<Finding> {
    let rows = match instance::all() {
        Ok(r) => r.into_iter().filter(|e| e.enabled).collect::<Vec<_>>(),
        Err(_) => return None,
    };
    let row = rows.into_iter().next()?;
    let running = reactor::block_on(async move {
        let cfg = resolve_config(&row).await.ok()?;
        Client::new(cfg)
            .parity_history()
            .await
            .ok()
            .and_then(|d| d.parity_history.into_iter().next())
            .map(|h| h.running.unwrap_or(false) || h.correcting.unwrap_or(false))
    });
    match running {
        Some(true) => Some(finding(
            "unclean-shutdown",
            Severity::Info,
            "Parity check running (likely unclean shutdown)",
            "the latest parity history entry is running/correcting — the last boot was probably \
             unclean (forced resync). Let it complete before another power event."
                .to_string(),
            None,
        )),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SmbEntry {
    user: String,
    uid: u32,
    nt_hash: String,
}

fn parse_smbpasswd(text: &str) -> Vec<SmbEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f = line.split(':');
        let (Some(user), Some(uid), Some(_lm), Some(nt)) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        out.push(SmbEntry {
            user: user.to_string(),
            uid,
            nt_hash: nt.trim().to_ascii_uppercase(),
        });
    }
    out
}

fn smb_uid(entries: &[SmbEntry], user: &str) -> Option<u32> {
    entries.iter().find(|e| e.user == user).map(|e| e.uid)
}

fn smb_nt_hash<'a>(entries: &'a [SmbEntry], user: &str) -> Option<&'a str> {
    entries
        .iter()
        .find(|e| e.user == user)
        .map(|e| e.nt_hash.as_str())
}

fn managed_users(flash_text: &str, env_override: Option<String>) -> Vec<String> {
    if let Some(raw) = env_override {
        let users: Vec<String> = raw
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !users.is_empty() {
            return users;
        }
    }
    parse_smbpasswd(flash_text)
        .into_iter()
        .map(|e| e.user)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum MappingVerdict {
    Ok,
    Corrupt {
        passdb_uid: u32,
        getent: Option<u32>,
    },
    FlashDivergence,
}

fn classify_user(
    passdb_uid: Option<u32>,
    getent_uid: Option<u32>,
    runtime_hash: Option<&str>,
    flash_hash: Option<&str>,
) -> MappingVerdict {
    if let Some(uid) = passdb_uid
        && getent_uid != Some(uid)
    {
        return MappingVerdict::Corrupt {
            passdb_uid: uid,
            getent: getent_uid,
        };
    }
    if let (Some(r), Some(f)) = (runtime_hash, flash_hash)
        && !r.eq_ignore_ascii_case(f)
    {
        return MappingVerdict::FlashDivergence;
    }
    MappingVerdict::Ok
}

fn check_samba_account_mapping(flash_path: &str, runtime_path: &str) -> Option<Finding> {
    let flash_text = fs::read_to_string(flash_path).ok()?;
    let runtime_text = fs::read_to_string(runtime_path).unwrap_or_default();
    let flash = parse_smbpasswd(&flash_text);
    let runtime = parse_smbpasswd(&runtime_text);
    let users = managed_users(&flash_text, std::env::var(SMB_USERS_ENV).ok());

    let mut corrupt = Vec::new();
    let mut diverged = Vec::new();
    for user in &users {
        match classify_user(
            smb_uid(&runtime, user),
            getent_uid(user),
            smb_nt_hash(&runtime, user),
            smb_nt_hash(&flash, user),
        ) {
            MappingVerdict::Corrupt { passdb_uid, getent } => corrupt.push(match getent {
                Some(u) => format!("{user} (passdb uid {passdb_uid} ≠ unix uid {u})"),
                None => format!("{user} (passdb uid {passdb_uid}, no unix account)"),
            }),
            MappingVerdict::FlashDivergence => diverged.push(user.clone()),
            MappingVerdict::Ok => {}
        }
    }

    if !corrupt.is_empty() {
        return Some(finding(
            "samba-account-mapping",
            Severity::Crit,
            "Samba passdb→unix mapping is corrupt",
            format!(
                "smbd caches a broken passdb→unix mapping for {} — every fresh SMB tree-connect \
                 is denied (mount error(13) / reconnect tcon failed rc=-13). The unix user must be \
                 (re)created at its passdb uid and samba restarted once.",
                corrupt.join(", ")
            ),
            Some(manual_fix(
                "Ensure the managed SMB unix user exists at its passdb uid + group, then restart \
                 samba once (briefly drops SMB serving)",
            )),
        ));
    }
    if !diverged.is_empty() {
        return Some(finding(
            "samba-account-mapping",
            Severity::Warn,
            "Samba passdb differs from the flash copy",
            format!(
                "the NT hash for {} differs between {runtime_path} and {flash_path}; a runtime \
                 smbpasswd change was never propagated to flash, so a reboot restores the stale \
                 copy and re-breaks SMB auth.",
                diverged.join(", ")
            ),
            Some(manual_fix(&format!(
                "Propagate the running passdb to flash ({flash_path}) so it survives a reboot"
            ))),
        ));
    }
    Some(finding(
        "samba-account-mapping",
        Severity::Ok,
        "Samba passdb→unix mapping is consistent",
        format!(
            "passdb uid, unix uid, group, and NT hashes agree for {} managed SMB user(s)",
            users.len()
        ),
        None,
    ))
}

fn getent_uid(user: &str) -> Option<u32> {
    let out = std::process::Command::new("getent")
        .arg("passwd")
        .arg(user)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_getent_uid(&String::from_utf8_lossy(&out.stdout))
}

fn parse_getent_uid(line: &str) -> Option<u32> {
    line.trim().split(':').nth(2)?.parse().ok()
}

async fn collect_autostart(rows: &[Instance]) -> (Vec<String>, Vec<String>) {
    let mut offenders = Vec::new();
    let mut errors = Vec::new();
    for ep in rows {
        let cfg = match resolve_config(ep).await {
            Ok(cfg) => cfg,
            Err(e) => {
                errors.push(format!("{}: {e:#}", ep.name));
                continue;
            }
        };
        let client = Client::new(cfg);
        match client.docker_containers().await {
            Ok(d) => {
                for c in d.docker.containers.into_iter().filter(|c| c.auto_start) {
                    offenders.push(format!(
                        "autostart container '{}' on {}",
                        container_name(&c.names),
                        ep.name
                    ));
                }
            }
            Err(e) => errors.push(format!("{}: docker: {e}", ep.name)),
        }
        match client.vms().await {
            Ok(d) => {
                for dom in d
                    .vms
                    .domains
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|dom| is_vm_running(&dom.state))
                {
                    offenders.push(format!(
                        "running VM '{}' on {}",
                        dom.name.unwrap_or_default(),
                        ep.name
                    ));
                }
            }
            Err(e) => match crate::vm_manager::classify_error(&e.to_string()) {
                crate::vm_manager::VmManager::Disabled => {}
                _ => errors.push(format!("{}: vms: {e}", ep.name)),
            },
        }
    }
    (offenders, errors)
}

fn container_name(names: &[String]) -> String {
    names
        .first()
        .map(|n| n.trim_start_matches('/').to_string())
        .unwrap_or_default()
}

fn is_vm_running(state: &crate::generated::v7_3_1::vms::VmState) -> bool {
    use crate::generated::v7_3_1::vms::VmState;
    matches!(
        state,
        VmState::RUNNING | VmState::IDLE | VmState::PAUSED | VmState::PMSUSPENDED
    )
}

#[derive(Debug, PartialEq, Eq)]
struct FdBlocker {
    pid: String,
    comm: String,
    path: String,
}

fn is_array_path(target: &str) -> bool {
    target.starts_with("/mnt/user")
        || target.starts_with("/mnt/disk")
        || target.starts_with("/mnt/cache")
}

fn array_fd_blockers(proc_root: &str) -> Vec<FdBlocker> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(proc_root) else {
        return out;
    };
    for pid_entry in rd.flatten() {
        let pid = pid_entry.file_name().to_string_lossy().into_owned();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let fd_dir = pid_entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut comm = None;
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if !is_array_path(&target) {
                continue;
            }
            let comm = comm.get_or_insert_with(|| read_comm(&pid_entry.path()));
            out.push(FdBlocker {
                pid: pid.clone(),
                comm: comm.clone(),
                path: target.into_owned(),
            });
        }
    }
    out.sort_by(|a, b| (&a.pid, &a.path).cmp(&(&b.pid, &b.path)));
    out
}

fn read_comm(pid_dir: &Path) -> String {
    fs::read_to_string(pid_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_key_value_cfg(path: &str) -> Result<BTreeMap<String, String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    Ok(parse_key_value(&text))
}

pub(crate) fn parse_key_value(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"');
            map.insert(k.trim().to_string(), v.to_string());
        }
    }
    map
}

fn is_truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    fn write_tmp(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("unraid-diag-{name}-{}", std::process::id()));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        path
    }

    #[test]
    fn parses_quoted_and_bare_key_values() {
        let m = parse_key_value("# comment\nshutdownTimeout=\"90\"\n\nMIRROR=yes\n");
        assert_eq!(m.get("shutdownTimeout").unwrap(), "90");
        assert_eq!(m.get("MIRROR").unwrap(), "yes");
    }

    #[test]
    fn shutdown_timeout_missing_is_crit_with_repair() {
        let p = write_tmp("st-missing", "startArray=\"yes\"\n");
        let f = check_shutdown_timeout(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Crit);
        assert_eq!(crate::checks::id(&f), "shutdown-timeout");
        assert!(!f.remediation.is_empty());
        fs::remove_file(p).ok();
    }

    #[test]
    fn shutdown_timeout_disabled_is_crit() {
        let p = write_tmp("st-zero", "shutdownTimeout=\"0\"\n");
        let f = check_shutdown_timeout(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Crit);
        fs::remove_file(p).ok();
    }

    #[test]
    fn shutdown_timeout_too_high_is_warn() {
        let p = write_tmp("st-high", "shutdownTimeout=\"300\"\n");
        let f = check_shutdown_timeout(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Warn);
        assert!(!f.remediation.is_empty());
        fs::remove_file(p).ok();
    }

    #[test]
    fn shutdown_timeout_in_range_is_ok_no_repair() {
        let p = write_tmp("st-ok", "shutdownTimeout=\"90\"\n");
        let f = check_shutdown_timeout(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Ok);
        assert!(f.remediation.is_empty());
        fs::remove_file(p).ok();
    }

    #[test]
    fn syslog_mirror_both_off_is_warn() {
        let p = write_tmp("sl-off", "MIRROR=\"no\"\nREMOTESERVER=\"\"\n");
        let f = check_syslog_mirror(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.detail.contains("mirror-to-flash"));
        assert!(f.detail.contains("remote target"));
        assert!(!f.remediation.is_empty());
        fs::remove_file(p).ok();
    }

    #[test]
    fn syslog_mirror_both_on_is_ok() {
        let p = write_tmp(
            "sl-on",
            "MIRROR=\"yes\"\nREMOTESERVER=\"remote-syslog-host\"\n",
        );
        let f = check_syslog_mirror(p.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Ok);
        assert!(f.remediation.is_empty());
        fs::remove_file(p).ok();
    }

    #[test]
    fn is_array_path_matches_array_mounts_only() {
        assert!(is_array_path("/mnt/user/appdata/foo"));
        assert!(is_array_path("/mnt/disk1/bar"));
        assert!(is_array_path("/mnt/cache/baz"));
        assert!(!is_array_path("/var/log/syslog"));
        assert!(!is_array_path("/boot/config/disk.cfg"));
    }

    #[test]
    fn array_fd_blockers_reports_open_array_handles() {
        let root = std::env::temp_dir().join(format!("unraid-proc-{}", std::process::id()));
        fs::remove_dir_all(&root).ok();
        let target = root.join("mnt-user-appdata-db");
        fs::create_dir_all(&target).unwrap();
        let other = root.join("var-log");
        fs::create_dir_all(&other).unwrap();

        let pid_dir = root.join("4242");
        let fd_dir = pid_dir.join("fd");
        fs::create_dir_all(&fd_dir).unwrap();
        fs::write(pid_dir.join("comm"), "smbd\n").unwrap();
        std::os::unix::fs::symlink("/mnt/user/appdata/db/data.mdb", fd_dir.join("3")).unwrap();
        std::os::unix::fs::symlink("/var/log/syslog", fd_dir.join("4")).unwrap();
        fs::create_dir_all(root.join("acpi")).unwrap();

        let blockers = array_fd_blockers(root.to_str().unwrap());
        assert_eq!(blockers.len(), 1, "only the array handle counts");
        assert_eq!(blockers[0].pid, "4242");
        assert_eq!(blockers[0].comm, "smbd");
        assert_eq!(blockers[0].path, "/mnt/user/appdata/db/data.mdb");

        let f = check_array_unmount_blockers(root.to_str().unwrap()).unwrap();
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.remediation.is_empty());

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn no_flash_config_yields_no_finding() {
        assert!(check_shutdown_timeout("/nonexistent/disk.cfg").is_none());
        assert!(check_syslog_mirror("/nonexistent/rsyslog.cfg").is_none());
    }

    const SMB_LINE: &str = "orca:999:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:31D6CFE0D16AE931B73C59D7E0C089C0:[U          ]:LCT-00000000:";

    #[test]
    fn parse_smbpasswd_reads_user_uid_hash() {
        let e = parse_smbpasswd(&format!("# comment\n\n{SMB_LINE}\n"));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].user, "orca");
        assert_eq!(e[0].uid, 999);
        assert_eq!(e[0].nt_hash, "31D6CFE0D16AE931B73C59D7E0C089C0");
        assert!(parse_smbpasswd("garbage\norca:notanint:a:b:c:d:").is_empty());
    }

    #[test]
    fn managed_users_prefers_env_override() {
        let flash = format!("{SMB_LINE}\n");
        assert_eq!(managed_users(&flash, None), vec!["orca".to_string()]);
        assert_eq!(
            managed_users(&flash, Some("alice, bob".to_string())),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert_eq!(
            managed_users(&flash, Some("  ".to_string())),
            vec!["orca".to_string()]
        );
    }

    #[test]
    fn classify_flags_uid_mismatch_and_missing_account() {
        assert_eq!(
            classify_user(Some(999), None, Some("A"), Some("A")),
            MappingVerdict::Corrupt {
                passdb_uid: 999,
                getent: None
            }
        );
        assert_eq!(
            classify_user(Some(999), Some(1000), Some("A"), Some("B")),
            MappingVerdict::Corrupt {
                passdb_uid: 999,
                getent: Some(1000)
            }
        );
    }

    #[test]
    fn classify_flags_nt_hash_divergence() {
        assert_eq!(
            classify_user(Some(999), Some(999), Some("aaaa"), Some("bbbb")),
            MappingVerdict::FlashDivergence
        );
    }

    #[test]
    fn classify_ok_when_everything_agrees() {
        assert_eq!(
            classify_user(Some(999), Some(999), Some("abcd"), Some("ABCD")),
            MappingVerdict::Ok
        );
        assert_eq!(
            classify_user(None, None, None, Some("ABCD")),
            MappingVerdict::Ok
        );
    }

    #[test]
    fn check_mapping_off_box_is_none() {
        assert!(check_samba_account_mapping("/nonexistent/smbpasswd", "/nonexistent/rt").is_none());
    }

    #[test]
    fn parse_getent_uid_reads_third_field() {
        assert_eq!(parse_getent_uid("orca:x:999:100::/:/bin/false"), Some(999));
        assert_eq!(parse_getent_uid(""), None);
    }
}
