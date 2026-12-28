//! Shared readers for kernel tables under `/proc`.

use plugin_toolkit::storage::{MountEntry, mount_table::parse_linux_mountinfo};

pub const MOUNTINFO: &str = "/proc/self/mountinfo";

/// Mount table at `path` (normally `/proc/self/mountinfo`); empty when unreadable.
pub fn read_mounts(path: &str) -> Vec<MountEntry> {
    std::fs::read_to_string(path)
        .map(|t| parse_linux_mountinfo(&t))
        .unwrap_or_default()
}
