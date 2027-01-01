use std::fs;
use std::path::Path;
use std::time::Duration;

use plugin_toolkit::contract::diagnostics::{Finding, Severity};

use crate::checks::finding;

const CLK_TCK: u64 = 100;

pub(crate) const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

const SHFS_CPU_WARN_PCT: f64 = 90.0;

const IPMI_PATHS: &[&str] = &["dev/ipmi0", "dev/ipmi/0", "dev/ipmidev/0", "sys/class/ipmi"];

const FUSE_WAIT_SYMBOLS: &[&str] = &["fuse_", "request_wait_answer"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FuseWait {
    Yes,
    No,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcInfo {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub age_secs: u64,
    pub wchan: String,
    pub fuse: FuseWait,
    pub container: Option<String>,
}

pub(crate) fn parse_stat(text: &str) -> Option<(String, char, u64)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let state = rest.first()?.chars().next()?;
    let start = rest.get(19)?.parse().ok()?;
    Some((comm, state, start))
}

pub(crate) fn container_from_cgroup(text: &str) -> Option<String> {
    for line in text.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        for seg in path.split('/') {
            let id = seg
                .strip_prefix("docker-")
                .map(|s| s.trim_end_matches(".scope"))
                .unwrap_or(seg);
            if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(id[..12].to_string());
            }
        }
    }
    None
}

fn names_fuse_wait(s: &str) -> bool {
    FUSE_WAIT_SYMBOLS.iter().any(|sym| s.contains(sym))
}

pub(crate) fn classify(wchan: &str, stack: Option<&str>) -> FuseWait {
    if names_fuse_wait(wchan) || stack.is_some_and(names_fuse_wait) {
        return FuseWait::Yes;
    }
    let opaque = wchan.is_empty() || wchan == "0";
    if opaque && stack.is_none() {
        FuseWait::Unknown
    } else {
        FuseWait::No
    }
}

fn read_proc(pid_dir: &Path, uptime_secs: u64) -> Option<ProcInfo> {
    let pid: u32 = pid_dir.file_name()?.to_str()?.parse().ok()?;
    let (comm, state, start) = parse_stat(&fs::read_to_string(pid_dir.join("stat")).ok()?)?;
    if state != 'D' && state != 'Z' {
        return None;
    }
    let wchan = fs::read_to_string(pid_dir.join("wchan"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let stack = fs::read_to_string(pid_dir.join("stack")).ok();
    let container = fs::read_to_string(pid_dir.join("cgroup"))
        .ok()
        .and_then(|t| container_from_cgroup(&t));
    Some(ProcInfo {
        pid,
        comm,
        state,
        age_secs: uptime_secs.saturating_sub(start / CLK_TCK),
        fuse: classify(&wchan, stack.as_deref()),
        wchan,
        container,
    })
}

pub(crate) fn scan(proc_root: &str) -> Vec<ProcInfo> {
    let uptime = fs::read_to_string(Path::new(proc_root).join("uptime"))
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())
        .map_or(0, |f| f as u64);
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut out: Vec<ProcInfo> = rd
        .flatten()
        .filter_map(|e| read_proc(&e.path(), uptime))
        .collect();
    out.sort_by_key(|p| p.pid);
    out
}

pub(crate) fn persisted(first: &[ProcInfo], second: Vec<ProcInfo>) -> Vec<ProcInfo> {
    second
        .into_iter()
        .filter(|p| first.iter().any(|q| q.pid == p.pid && q.state == p.state))
        .collect()
}

fn describe(p: &ProcInfo) -> String {
    let ctr = p
        .container
        .as_deref()
        .map(|c| format!(", container {c}"))
        .unwrap_or_default();
    let wchan = if p.wchan.is_empty() { "?" } else { &p.wchan };
    format!(
        "pid {} ({}) wchan {wchan}, started {}s ago{ctr}",
        p.pid, p.comm, p.age_secs
    )
}

fn join(v: &[&ProcInfo]) -> String {
    v.iter().map(|p| describe(p)).collect::<Vec<_>>().join("; ")
}

pub(crate) fn shfs_ticks(proc_root: &str) -> u64 {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return 0;
    };
    rd.flatten()
        .filter_map(|e| fs::read_to_string(e.path().join("stat")).ok())
        .filter_map(|t| {
            let (comm, _, _) = parse_stat(&t)?;
            if comm != "shfs" {
                return None;
            }
            let rest: Vec<&str> = t.get(t.rfind(')')? + 1..)?.split_whitespace().collect();
            Some(rest.get(11)?.parse::<u64>().ok()? + rest.get(12)?.parse::<u64>().ok()?)
        })
        .sum()
}

pub(crate) fn find_bmc(root: &str) -> Option<String> {
    IPMI_PATHS
        .iter()
        .find(|p| Path::new(root).join(p).exists())
        .map(|p| format!("/{p}"))
}

pub(crate) async fn check(proc_root: &str, sys_root: &str, interval: Duration) -> Vec<Finding> {
    let (first, t1) = (scan(proc_root), shfs_ticks(proc_root));
    if first.is_empty() && t1 == 0 {
        return findings(&[], find_bmc(sys_root).as_deref());
    }
    plugin_toolkit::time::sleep(interval).await;
    let (second, t2) = (scan(proc_root), shfs_ticks(proc_root));
    let mut out = findings(&persisted(&first, second), find_bmc(sys_root).as_deref());
    out.extend(shfs_cpu(t2.saturating_sub(t1), interval));
    out
}

pub(crate) fn shfs_cpu(delta_ticks: u64, interval: Duration) -> Option<Finding> {
    let secs = interval.as_secs_f64();
    if secs <= 0.0 {
        return None;
    }
    let pct = delta_ticks as f64 / CLK_TCK as f64 / secs * 100.0;
    (pct >= SHFS_CPU_WARN_PCT).then(|| {
        finding(
            "shfs-cpu",
            Severity::Warn,
            "shfs is saturating CPU",
            format!(
                "shfs used {pct:.0}% CPU (100% = one core) over {secs:.0}s. shfs serves every \
                 /mnt/user access, so share I/O is throttled behind it; together with \
                 fuse-dstate this points at a wedged shfs."
            ),
            None,
        )
    })
}

pub(crate) fn findings(procs: &[ProcInfo], bmc: Option<&str>) -> Vec<Finding> {
    let d = |w: FuseWait| -> Vec<&ProcInfo> {
        procs
            .iter()
            .filter(|p| p.state == 'D' && p.fuse == w)
            .collect()
    };
    let (fuse, unknown) = (d(FuseWait::Yes), d(FuseWait::Unknown));
    let mut out = Vec::new();

    out.push(if fuse.is_empty() && unknown.is_empty() {
        finding(
            "fuse-dstate",
            Severity::Ok,
            "No processes blocked on FUSE/shfs",
            "no process stayed in uninterruptible sleep on a FUSE wait path across two samples"
                .to_string(),
            None,
        )
    } else if fuse.is_empty() {
        finding(
            "fuse-dstate",
            Severity::Info,
            "Processes in D state with an unknown wait channel",
            format!(
                "{} process(es) stayed in D state, but wchan is opaque and /proc/<pid>/stack is \
                 unreadable (root-only), so whether they wait on FUSE/shfs is unknown: {}.",
                unknown.len(),
                join(&unknown)
            ),
            None,
        )
    } else {
        let mut detail = format!(
            "{} process(es) stayed in D state on a FUSE wait path across two samples: {}. \
             This is the signature of a wedged shfs request or inode lock. SIGKILL cannot clear \
             D state; if they persist, the remedy is restarting shfs (array stop/start or \
             reboot), and they will block a clean unmount. Start age is a hint only, not time \
             spent in D.",
            fuse.len(),
            join(&fuse)
        );
        let mut ctrs: Vec<&str> = fuse.iter().filter_map(|p| p.container.as_deref()).collect();
        ctrs.sort_unstable();
        ctrs.dedup();
        if !ctrs.is_empty() {
            detail.push_str(&format!(
                " Docker cannot stop, kill or restart container(s) {} while these persist: the \
                 signal is queued but never delivered, so PID and StartedAt stay unchanged.",
                ctrs.join(", ")
            ));
        }
        detail.push_str(&match bmc {
            Some(dev) => format!(
                " A BMC/IPMI device is present ({dev}); use it for console access if the \
                 shutdown hangs."
            ),
            None => " No BMC/IPMI device was found, so a hung shutdown will need physical \
                     access to the machine; arrange that before attempting it."
                .to_string(),
        });
        if !unknown.is_empty() {
            detail.push_str(&format!(
                " {} more D-state process(es) have an unclassifiable wait channel: {}.",
                unknown.len(),
                join(&unknown)
            ));
        }
        finding(
            "fuse-dstate",
            Severity::Warn,
            "Processes blocked in uninterruptible sleep on FUSE/shfs",
            detail,
            None,
        )
    });

    let zombies: Vec<&ProcInfo> = procs
        .iter()
        .filter(|p| p.state == 'Z' && p.container.is_some())
        .collect();
    if !zombies.is_empty() {
        out.push(finding(
            "container-zombies",
            Severity::Info,
            "Zombie processes inside containers",
            format!(
                "{} defunct process(es) persisted in container cgroups: {}. If one is the \
                 container's main workload, Docker can still report the container as Up; probe \
                 the workload, not the container.",
                zombies.len(),
                join(&zombies)
            ),
            None,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    const CID: &str = "4f1c0e9a2b3d4f1c0e9a2b3d4f1c0e9a2b3d4f1c0e9a2b3d4f1c0e9a2b3d4f1c";

    fn fake() -> FakeRoot {
        let r = FakeRoot::new("dstate");
        r.write("uptime", "100000.00 0.00\n").mkdir("acpi");
        r
    }

    #[test]
    fn parse_stat_handles_parens_and_spaces_in_comm() {
        let r = fake();
        r.proc(7, "smbd -D (x)", 'D', 4200, &[]);
        let text = fs::read_to_string(r.path().join("7/stat")).unwrap();
        let (comm, state, start) = parse_stat(&text).unwrap();
        assert_eq!((comm.as_str(), state, start), ("smbd -D (x)", 'D', 4200));
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn container_id_from_v1_and_v2_cgroups() {
        assert_eq!(
            container_from_cgroup(&format!("12:memory:/docker/{CID}\n")).as_deref(),
            Some(&CID[..12])
        );
        assert_eq!(
            container_from_cgroup(&format!("0::/system.slice/docker-{CID}.scope\n")).as_deref(),
            Some(&CID[..12])
        );
        assert!(container_from_cgroup("0::/init.scope\n").is_none());
    }

    #[test]
    fn classifies_wait_channels() {
        assert_eq!(classify("fuse_lock_inode", None), FuseWait::Yes);
        assert_eq!(classify("request_wait_answer", None), FuseWait::Yes);
        assert_eq!(
            classify("0", Some("[<0>] request_wait_answer+0x1\n")),
            FuseWait::Yes
        );
        assert_eq!(classify("io_schedule", None), FuseWait::No);
        assert_eq!(classify("0", Some("[<0>] io_schedule\n")), FuseWait::No);
        assert_eq!(classify("0", None), FuseWait::Unknown);
        assert_eq!(classify("", None), FuseWait::Unknown);
    }

    #[test]
    fn persisting_fuse_dstate_warns_and_skips_running_and_non_fuse() {
        let r = fake();
        r.proc(
            101,
            "smbd",
            'D',
            1000 * CLK_TCK,
            &[("wchan", "fuse_lock_inode")],
        );
        r.proc(102, "du", 'D', 0, &[("wchan", "io_schedule")]);
        r.proc(103, "bash", 'S', 0, &[("wchan", "fuse_lock_inode")]);
        let f = plugin_toolkit::reactor::block_on(check(r.str(), "/nonexistent", Duration::ZERO));
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].severity,
            Severity::Warn,
            "capped at Warn regardless of age"
        );
        assert!(
            f[0].detail
                .contains("pid 101 (smbd) wchan fuse_lock_inode, started 99000s")
        );
        assert!(!f[0].detail.contains("pid 102"));
        assert!(!f[0].detail.contains("pid 103"));
    }

    #[test]
    fn transient_dstate_is_not_reported() {
        let r = fake();
        r.proc(201, "find", 'D', 0, &[("wchan", "fuse_readdir_uncached")]);
        let first = scan(r.str());
        r.proc(201, "find", 'S', 0, &[]);
        let f = findings(&persisted(&first, scan(r.str())), None);
        assert_eq!(f[0].severity, Severity::Ok);
    }

    #[test]
    fn unclassifiable_dstate_says_so() {
        let r = fake();
        r.proc(301, "find", 'D', 0, &[("wchan", "0")]);
        let f = plugin_toolkit::reactor::block_on(check(r.str(), "/nonexistent", Duration::ZERO));
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].detail.contains("unreadable"));
    }

    #[test]
    fn container_zombie_is_info_host_zombie_is_ignored() {
        let r = fake();
        r.proc(
            401,
            "syncthing",
            'Z',
            0,
            &[("cgroup", &format!("0::/docker/{CID}\n"))],
        );
        r.proc(402, "sh", 'Z', 0, &[("cgroup", "0::/user.slice\n")]);
        let f = plugin_toolkit::reactor::block_on(check(r.str(), "/nonexistent", Duration::ZERO));
        assert_eq!(f[0].severity, Severity::Ok);
        let z = f
            .iter()
            .find(|f| crate::checks::id(f) == "container-zombies")
            .unwrap();
        assert_eq!(z.severity, Severity::Info);
        assert!(z.detail.contains(&CID[..12]));
        assert!(!z.detail.contains("pid 402"));
    }

    #[test]
    fn fuse_finding_names_stuck_containers_and_bmc_state() {
        let r = fake();
        let cg = format!("0::/docker/{CID}\n");
        r.proc(
            501,
            "syncthing",
            'D',
            0,
            &[("wchan", "fuse_lock_inode"), ("cgroup", &cg)],
        );
        let none =
            &plugin_toolkit::reactor::block_on(check(r.str(), "/nonexistent", Duration::ZERO))[0];
        assert!(
            none.detail
                .contains(&format!("container(s) {}", &CID[..12]))
        );
        assert!(none.detail.contains("physical access"));

        let sys = FakeRoot::new("sys");
        sys.mkdir("sys/class/ipmi");
        assert_eq!(find_bmc(sys.str()).as_deref(), Some("/sys/class/ipmi"));
        let bmc = &plugin_toolkit::reactor::block_on(check(r.str(), sys.str(), Duration::ZERO))[0];
        assert!(
            bmc.detail
                .contains("BMC/IPMI device is present (/sys/class/ipmi)")
        );
    }

    #[test]
    fn shfs_ticks_sum_only_shfs_utime_and_stime() {
        let r = fake();
        let filler = |u: u64, st: u64| {
            format!(
                "{} {u} {st} {} 0 0 0\n",
                ["0"; 10].join(" "),
                ["0"; 6].join(" ")
            )
        };
        r.write("10/stat", &format!("10 (shfs) S {}", filler(300, 200)));
        r.write("11/stat", &format!("11 (shfs) S {}", filler(50, 0)));
        r.write("12/stat", &format!("12 (smbd) S {}", filler(9999, 9999)));
        assert_eq!(shfs_ticks(r.str()), 550);
    }

    #[test]
    fn shfs_cpu_warns_at_threshold_only() {
        let two = Duration::from_secs(2);
        let f = shfs_cpu(328, two).unwrap();
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.detail.contains("164%"));
        assert!(shfs_cpu(100, two).is_none(), "50% is below threshold");
        assert!(shfs_cpu(1000, Duration::ZERO).is_none());
    }

    #[test]
    fn missing_proc_root_is_clean() {
        let f = plugin_toolkit::reactor::block_on(check(
            "/nonexistent/proc",
            "/nonexistent",
            Duration::ZERO,
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Ok);
    }

    #[test]
    fn quiet_host_skips_the_second_sample() {
        let r = fake();
        r.proc(1, "init", 'S', 0, &[]);
        let t = std::time::Instant::now();
        let f = plugin_toolkit::reactor::block_on(check(
            r.str(),
            "/nonexistent",
            Duration::from_secs(60),
        ));
        assert!(t.elapsed() < Duration::from_secs(5), "must not wait");
        assert_eq!(f[0].severity, Severity::Ok);
    }
}
