use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::permissions::{PermInfo, PermissionsProvider};

const SHARE_ROOT: &str = "/mnt/user";

pub struct UnraidPermissions;

impl PermissionsProvider for UnraidPermissions {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn read(&self, path: &str) -> BoxFuture<'_, Option<PermInfo>> {
        let path = path.to_string();
        Box::pin(async move {
            if !under_share_root(&path) {
                return None;
            }
            stat_perm(&path)
        })
    }

    fn reference_peers(&self, path: &str) -> BoxFuture<'_, Vec<(String, PermInfo)>> {
        let path = path.to_string();
        Box::pin(async move { sibling_perms(&path) })
    }
}

fn sibling_perms(path: &str) -> Vec<(String, PermInfo)> {
    if !under_share_root(path) {
        return Vec::new();
    }
    let p = Path::new(path);
    let Some(parent) = p.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|sib| sib.as_path() != p)
        .filter(|sib| sib.is_dir())
        .filter_map(|sib| {
            let s = sib.to_string_lossy().to_string();
            stat_perm(&s).map(|info| (s, info))
        })
        .collect()
}

fn under_share_root(path: &str) -> bool {
    Path::new(path).starts_with(SHARE_ROOT)
}

fn stat_perm(path: &str) -> Option<PermInfo> {
    let meta = std::fs::metadata(path).ok()?;
    Some(PermInfo {
        mode: meta.permissions().mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_answers_for_share_root_paths() {
        assert!(sibling_perms("/tmp/x").is_empty(), "not under /mnt/user");
    }

    #[test]
    fn under_share_root_matches_children_only() {
        assert!(under_share_root("/mnt/user/photos"));
        assert!(under_share_root("/mnt/user"));
        assert!(!under_share_root("/mnt/user0/photos"));
        assert!(!under_share_root("/mnt/disk1/photos"));
    }
}
