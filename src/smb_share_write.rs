//! `unraid.smb.share.set` — set a user share's SMB security and user lists.
//!
//! Like NFS exports ([`crate::exports`]), an SMB share lives in two places that
//! must agree: `/boot/config/shares/<name>.cfg` (persistent intent) and the
//! live `[<name>]` section of `/etc/samba/smb-shares.conf`. This writes the cfg
//! first, then edits only the access keys of the existing section (every other
//! line is kept), then `smbcontrol smbd reload-config`. A share with no live
//! section is refused: rendering a whole section is Unraid's job.
//!
//! Execute-gated (dry-run by default). Both files are root-only to write.

use std::fs;
use std::process::Command;

use plugin_toolkit::prelude::*;

use crate::exports::UnraidExports;
use crate::smb_shares::SHARES_CONF;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Security {
    Public,
    Secure,
    Private,
}

impl Security {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "public" => Ok(Self::Public),
            "secure" => Ok(Self::Secure),
            "private" => Ok(Self::Private),
            _ => bail!("invalid security '{s}'; expected public, secure or private"),
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Secure => "secure",
            Self::Private => "private",
        }
    }
}

/// Samba user names as Unraid accepts them; rejects separators and
/// anything that could break out of a `key = value` line.
pub(crate) fn validate_user(u: &str) -> Result<()> {
    let ok = !u.is_empty()
        && u.len() <= 32
        && u.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'));
    if !ok {
        bail!("invalid user name '{u}'");
    }
    Ok(())
}

/// Share cfg keys for the requested access.
pub(crate) fn cfg_updates(
    sec: &Security,
    read: &[String],
    write: &[String],
) -> Vec<(&'static str, String)> {
    vec![
        ("shareSecurity", sec.as_str().to_string()),
        ("shareReadList", read.join(",")),
        ("shareWriteList", write.join(",")),
    ]
}

/// The access lines the `[share]` section gets, Unraid's mapping of each mode.
pub(crate) fn access_lines(sec: &Security, read: &[String], write: &[String]) -> Vec<String> {
    let mut v = Vec::new();
    match sec {
        Security::Public => {
            v.push("public = yes".into());
            v.push("writeable = yes".into());
        }
        Security::Secure => {
            v.push("public = yes".into());
            v.push("writeable = no".into());
            if !write.is_empty() {
                v.push(format!("write list = {}", write.join(",")));
            }
        }
        Security::Private => {
            let mut valid: Vec<&String> = read.iter().chain(write).collect();
            valid.sort();
            valid.dedup();
            v.push("public = no".into());
            v.push("writeable = no".into());
            let valid: Vec<&str> = valid.iter().map(|s| s.as_str()).collect();
            v.push(format!("valid users = {}", valid.join(",")));
            if !write.is_empty() {
                v.push(format!("write list = {}", write.join(",")));
            }
        }
    }
    v
}

const ACCESS_KEYS: &[&str] = &[
    "public",
    "guest ok",
    "writeable",
    "writable",
    "read only",
    "valid users",
    "write list",
    "read list",
];

/// Replace the access keys of `[share]` in `conf`, keeping every other line.
pub(crate) fn rewrite_section(conf: &str, share: &str, access: &[String]) -> Result<String> {
    let header = format!("[{share}]");
    let mut out: Vec<String> = Vec::new();
    let (mut found, mut inside) = (false, false);
    for line in conf.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == header;
            out.push(line.to_string());
            if inside {
                found = true;
                out.extend(access.iter().map(|a| format!("\t{a}")));
            }
            continue;
        }
        let key = t
            .split_once('=')
            .map(|(k, _)| k.trim().to_ascii_lowercase());
        if inside && key.is_some_and(|k| ACCESS_KEYS.contains(&k.as_str())) {
            continue;
        }
        out.push(line.to_string());
    }
    if !found {
        bail!("share '{share}' has no section in {SHARES_CONF}: enable SMB on it in Unraid first");
    }
    let mut s = out.join("\n");
    s.push('\n');
    Ok(s)
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidSmbShareSetArgs {
    /// User share name (`/mnt/user/<share>`).
    #[arg(long)]
    pub share: String,
    /// public | secure | private.
    #[arg(long)]
    pub security: String,
    /// Read-only users (private mode).
    #[arg(long)]
    #[serde(default)]
    pub read_list: Vec<String>,
    /// Users with write access (secure and private modes).
    #[arg(long)]
    #[serde(default)]
    pub write_list: Vec<String>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SmbShareSetOutput {
    pub share: String,
    pub security: String,
    /// The access lines now in the live section.
    pub access: Vec<String>,
}

/// Set an SMB share's security and user lists. Dry-run unless `execute: true`.
#[orca_tool(
    domain = "unraid",
    verb = "smb.share.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn unraid_smb_share_set(
    args: UnraidSmbShareSetArgs,
    _ctx: &ToolCtx,
) -> Result<SmbShareSetOutput> {
    crate::docker_adopt::validate_name("share name", &args.share)?;
    let sec = Security::parse(&args.security)?;
    for u in args.read_list.iter().chain(&args.write_list) {
        validate_user(u)?;
    }
    if sec == Security::Private && args.read_list.is_empty() && args.write_list.is_empty() {
        bail!("private needs at least one user in readList or writeList");
    }
    let access = access_lines(&sec, &args.read_list, &args.write_list);
    let conf = fs::read_to_string(SHARES_CONF).map_err(|e| anyhow!("read {SHARES_CONF}: {e}"))?;
    let next_conf = rewrite_section(&conf, &args.share, &access)?;

    let cfg = UnraidExports::cfg_path(&args.share);
    let text = fs::read_to_string(&cfg)
        .map_err(|e| anyhow!("{}", UnraidExports::cfg_read_error(&args.share, &cfg, &e)))?;
    let updates = cfg_updates(&sec, &args.read_list, &args.write_list);
    fs::write(&cfg, UnraidExports::write_cfg_keys(&text, &updates))
        .map_err(|e| anyhow!("write {}: {e}", cfg.display()))?;
    fs::write(SHARES_CONF, next_conf).map_err(|e| anyhow!("write {SHARES_CONF}: {e}"))?;
    let out = Command::new("smbcontrol")
        .args(["smbd", "reload-config"])
        .output()
        .map_err(|e| anyhow!("run smbcontrol: {e}"))?;
    if !out.status.success() {
        bail!(
            "smbcontrol smbd reload-config failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(SmbShareSetOutput {
        share: args.share,
        security: args.security,
        access,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb_shares::parse;

    const CONF: &str = "\
[global]
\tworkgroup = WORKGROUP
[data]
\tpath = /mnt/user/data
\tcomment =
\tbrowseable = yes
\t# Public
\tpublic = yes
\twriteable = yes
\tcase sensitive = auto
\tvfs objects = catia fruit streams_xattr
[media]
\tpath = /mnt/user/media
\tpublic = yes
\twriteable = yes
";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn private_section_keeps_unrelated_lines_and_parses_back_private() {
        let access = access_lines(&Security::Private, &s(&["ro"]), &s(&["scott"]));
        let out = rewrite_section(CONF, "data", &access).unwrap();
        assert!(out.contains("vfs objects = catia fruit streams_xattr"));
        assert!(out.contains("browseable = yes"));
        assert!(out.contains("valid users = ro,scott"));
        let shares = parse(&out);
        let data = shares.iter().find(|x| x.name == "data").unwrap();
        assert_eq!(data.mode(), "private");
        assert_eq!(data.write_list, ["scott"]);
        let media = shares.iter().find(|x| x.name == "media").unwrap();
        assert_eq!(media.mode(), "public", "other sections untouched");
    }

    #[test]
    fn secure_round_trips_through_the_reader() {
        let access = access_lines(&Security::Secure, &[], &s(&["scott"]));
        let out = rewrite_section(CONF, "media", &access).unwrap();
        let media = parse(&out).into_iter().find(|x| x.name == "media").unwrap();
        assert_eq!(media.mode(), "secure");
        assert_eq!(media.write_list, ["scott"]);
    }

    #[test]
    fn missing_section_is_refused() {
        let e = rewrite_section(CONF, "backups", &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("no section"));
    }

    #[test]
    fn cfg_keys_and_validation() {
        assert_eq!(
            cfg_updates(&Security::Secure, &[], &s(&["a", "b"])),
            [
                ("shareSecurity", "secure".to_string()),
                ("shareReadList", String::new()),
                ("shareWriteList", "a,b".to_string()),
            ]
        );
        assert!(Security::parse("open").is_err());
        assert!(validate_user("scott").is_ok());
        for bad in ["", "a b", "a,b", "a\nb", "a=b"] {
            assert!(validate_user(bad).is_err(), "{bad:?}");
        }
    }
}
