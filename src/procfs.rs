//! Shared readers for kernel tables under `/proc`.

use plugin_toolkit::storage::{MountEntry, mount_table::parse_linux_proc_mounts};

/// Mount table at `path` (normally `/proc/mounts`); empty when unreadable.
pub fn read_mounts(path: &str) -> Vec<MountEntry> {
    std::fs::read_to_string(path)
        .map(|t| parse_linux_proc_mounts(&t))
        .unwrap_or_default()
}
