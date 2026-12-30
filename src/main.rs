//! Dynamic (subprocess) entrypoint for the unraid plugin.
//!
//! unraid exposes no tools of its own: every capability is a typed seam
//! composed on the [`Plugin`] builder — a `topology` collector, the `unit`
//! provider (containers, VMs, shares, host settings, parity, mover, NFS and
//! docker adoption as unit kinds and actions), a `diagnostics` provider, a
//! `ups` provider, a `permissions` provider, a `storage` provider (shares and
//! exports) and the `unraid-config` backup kind. The plugin is a `[[bin]]`,
//! owns no runtime, and reaches orca only through the socket.
//!
//! `unraid --privileged-op` is a separate one-shot mode: orca's privileged seam
//! (orca#762) runs it as root with one `{op, payload}` request on stdin; it
//! re-validates and runs that single op and prints a JSON reply.

plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::plugin::Plugin;

use unraid as _;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    use unraid::docker_adopt::privileged;
    if std::env::args().nth(1).as_deref() == Some(privileged::PRIVILEGED_FLAG) {
        let mut input = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
        let reply = plugin_toolkit::reactor::block_on(privileged::serve_one(&input));
        println!("{}", plugin_toolkit::serde_json::to_string(&reply)?);
        std::process::exit(if reply.ok { 0 } else { 1 });
    }
    Plugin::named("unraid")
        .topology(unraid::topology::UnraidTopology)
        .unit(unraid::unit_provider::UnraidUnitProvider)
        .diagnostics(unraid::registration::UnraidDiagnostics)
        .ups(unraid::registration::UnraidUps)
        .permissions(unraid::permissions::UnraidPermissions)
        .storage(unraid::exports::UnraidExports)
        .backend(
            unraid::registration::backup_backend_def(),
            Box::new(unraid::registration::backup_dispatcher),
        )
        .serve()
}
