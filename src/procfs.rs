use plugin_toolkit::storage::{MountEntry, mount_table::parse_linux_mountinfo};

pub const MOUNTINFO: &str = "/proc/self/mountinfo";

pub fn read_mounts(path: &str) -> Vec<MountEntry> {
    std::fs::read_to_string(path)
        .map(|t| parse_linux_mountinfo(&t))
        .unwrap_or_default()
}
